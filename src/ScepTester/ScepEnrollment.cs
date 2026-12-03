using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ScepTester;

public static class ExitCodes
{
    public const int Success = 0;
    public const int Error = 1;
    public const int Rejected = 2;
    public const int Pending = 3;
}

/// <summary>
/// Runs one enrollment or renewal: builds and sends the request, polls while
/// the CA reports PENDING, and saves the issued certificate and key.
///
/// Every run gets its own folder, scep-&lt;date&gt;-&lt;time&gt;-&lt;CN&gt;, holding only
/// the result (issued.cer and issued.key, or issued.pfx). Everything else - the
/// server's capabilities, CA certificates, the CSR and every request and
/// response in the order they were exchanged - goes in its messages subfolder.
/// </summary>
public sealed class ScepEnrollment
{
    private const string MessagesFolderName = "messages";

    private readonly CliOptions _options;
    private readonly ScepHttpClient _client;
    private readonly SecureRandom _random = new();

    private string _outputFolder = "";
    private string _messagesFolder = "";
    private int _step;

    public ScepEnrollment(CliOptions options, ScepHttpClient client)
    {
        _options = options;
        _client = client;
    }

    public async Task<int> RunAsync()
    {
        var url = _options.Url!;

        foreach (var notice in _options.Notices)
        {
            ConsoleOutput.Warn(notice);
        }

        // --- Existing certificate (renewal) --------------------------------
        X509Certificate? existingCertificate = null;
        AsymmetricKeyParameter? existingKey = null;

        if (_options.IsRenewal)
        {
            (existingCertificate, existingKey) = LoadExistingCertificate();
            ConsoleOutput.Info($"Renewing certificate {existingCertificate.SubjectDN}");
            ConsoleOutput.Detail($"Serial {existingCertificate.SerialNumber.ToString(16).ToUpperInvariant()}, " +
                                 $"expires {existingCertificate.NotAfter.ToLocalTime():yyyy-MM-dd HH:mm}");
        }

        // --- Subject and SANs ----------------------------------------------
        var subject = _options.Subject != null
            ? new X509Name(true, _options.Subject)   // "CN=..,O=..,C=.." -> conventional DER order (C first)
            : existingCertificate!.SubjectDN;

        var subjectAltNames = _options.DnsNames.Count > 0
            ? _options.DnsNames.Select(name => new GeneralName(GeneralName.DnsName, name)).ToList()
            : existingCertificate != null ? SubjectAltNamesOf(existingCertificate) : new List<GeneralName>();

        CreateOutputFolder(subject);
        ConsoleOutput.Info($"Output folder: {_outputFolder}");

        // --- Server capabilities and CA/RA certificate --------------------
        var capabilities = await TryGetCapabilitiesAsync(url);
        var contentEncryptionOid = ChooseContentEncryption(capabilities);

        if (capabilities != null)
        {
            if (_options.IsRenewal && !capabilities.Contains("Renewal"))
                ConsoleOutput.Warn("The server doesn't list 'Renewal' in GetCACaps, so it may reject the RenewalReq.");
            if (!capabilities.Contains("POSTPKIOperation"))
                ConsoleOutput.Warn("The server doesn't list 'POSTPKIOperation' in GetCACaps; this tool only sends requests by POST.");
        }

        ConsoleOutput.Info("Fetching CA certificate(s)...");
        var caResponse = await _client.GetCaCert(url);
        SaveMessage("GetCACert", caResponse);
        var ca = ScepCaCertificates.FromGetCaCertResponse(caResponse);
        ConsoleOutput.Detail($"Encrypting requests to: {ca.Recipient.SubjectDN}");
        ConsoleOutput.Debug(_options.Verbose, $"GetCACert returned {ca.All.Count} certificate(s); issuer for polling: {ca.IssuerName}");

        // --- Keys ----------------------------------------------------------
        KeyPairInfo requestKey;
        if (_options.IsRenewal && _options.ReuseKey)
        {
            requestKey = KeyMaterial.FromCertificate(existingCertificate!, existingKey!);
            ConsoleOutput.Info($"Reusing the existing {requestKey.Description} key");
        }
        else
        {
            ConsoleOutput.Info($"Generating {DescribeRequestedKey()} key...");
            requestKey = KeyMaterial.Generate(_options, _random);
        }

        var signer = CreateSigner(subject, requestKey, existingCertificate, existingKey);

        // --- Request -------------------------------------------------------
        ConsoleOutput.Info("Generating CSR...");
        var csr = CsrBuilder.CreateCsr(subject, requestKey, subjectAltNames, _options.Challenge, _random);
        var csrBytes = csr.GetEncoded();
        SaveMessage("CSR", csrBytes);

        var requestedPublicKeyInfo = KeyMaterial.SubjectPublicKeyInfoBytes(requestKey.PublicKey);

        // RFC 8894 recommends deriving the transaction ID from the public key.
        var transactionId = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(requestedPublicKeyInfo));

        var messageType = _options.IsRenewal ? ScepMessageTypes.RenewalReq : ScepMessageTypes.PkcsReq;

        if (_options.Verbose)
        {
            var challenge = _options.Challenge ?? string.Empty;
            ConsoleOutput.Debug(true, $"challenge password length: {challenge.Length}");
            ConsoleOutput.Debug(true, $"challenge password bytes (UTF-8 hex): {Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(challenge))}");
            ConsoleOutput.Debug(true, $"signer: {signer.Certificate.SubjectDN} ({signer.SignatureAlgorithm})");
        }

        // The challenge password is optional for renewal. It always goes in the
        // CSR; the unencrypted outer copy is only sent with --outer-challenge.
        var outerChallenge = _options.OuterChallenge ? _options.Challenge : null;
        var exchange = new Exchange(
            url, ca, subject, signer, transactionId, messageType, csrBytes, contentEncryptionOid, requestedPublicKeyInfo);

        ConsoleOutput.Info($"Sending {ScepMessageTypes.Name(messageType)} (transaction {transactionId})...");
        var request = ScepMessageBuilder.Build(
            messageType, csrBytes, signer, ca.Recipient, transactionId, outerChallenge, contentEncryptionOid, _random);
        var result = await SendAsync(exchange, ScepMessageTypes.Name(messageType), request);

        // --- Polling -------------------------------------------------------
        if (result.Status == ScepStatus.Pending)
        {
            result = await PollAsync(exchange, result);
        }

        return Report(result, requestKey, transactionId);
    }

    /// <summary>Everything needed to send follow-up messages in the same transaction.</summary>
    private sealed record Exchange(
        string Url,
        ScepCaCertificates Ca,
        X509Name Subject,
        ScepSigner Signer,
        string TransactionId,
        string MessageType,
        byte[] CsrBytes,
        string ContentEncryptionOid,
        byte[] RequestedPublicKeyInfo);

    // ---- Output folder ------------------------------------------------------

    private void CreateOutputFolder(X509Name subject)
    {
        var commonNames = subject.GetValueList(X509Name.CN);
        var commonName = commonNames.Count > 0 ? commonNames[0]?.ToString() : null;

        var baseName = OutputFolderName(commonName, DateTime.Now);
        var folder = Path.GetFullPath(Path.Combine(_options.OutputParent, baseName));
        for (var n = 2; Directory.Exists(folder); n++)
        {
            folder = Path.GetFullPath(Path.Combine(_options.OutputParent, $"{baseName}-{n}"));
        }

        _outputFolder = folder;
        _messagesFolder = Path.Combine(folder, MessagesFolderName);
        Directory.CreateDirectory(_messagesFolder);
    }

    /// <summary>
    /// The run folder's name: scep-&lt;date&gt;-&lt;time&gt;-&lt;CN&gt;, with characters that
    /// aren't allowed in file names on Windows or Linux (and whitespace)
    /// replaced by '_', and the CN shortened to 60 characters.
    /// </summary>
    internal static string OutputFolderName(string? commonName, DateTime now)
    {
        // Windows' list is the stricter one; use it on every OS so folder
        // names are portable.
        const string invalidOnWindows = "<>:\"/\\|?*";

        var name = string.IsNullOrWhiteSpace(commonName) ? "request" : commonName;
        var safeName = new string(name
            .Select(c => char.IsControl(c) || char.IsWhiteSpace(c) || invalidOnWindows.Contains(c) ? '_' : c)
            .Take(60)
            .ToArray());

        return $"scep-{now:yyyyMMdd-HHmmss}-{safeName}";
    }

    /// <summary>
    /// Saves a file in the messages folder, numbered in the order things
    /// happened (01-GetCACaps.txt, 02-GetCACert.der, 03-CSR.der, ...).
    /// </summary>
    private string SaveMessage(string name, byte[] data, string extension = ".der")
    {
        _step++;
        var path = Path.Combine(_messagesFolder, $"{_step:00}-{name}{extension}");
        File.WriteAllBytes(path, data);
        return path;
    }

    private string RelativeToOutput(string path) => Path.GetRelativePath(_outputFolder, path);

    // ---- Signer and inputs --------------------------------------------------

    private ScepSigner CreateSigner(
        X509Name subject,
        KeyPairInfo requestKey,
        X509Certificate? existingCertificate,
        AsymmetricKeyParameter? existingKey)
    {
        if (existingCertificate != null)
        {
            // RenewalReq: signed by the certificate being renewed. The CA
            // encrypts its response to that certificate's key.
            var existing = KeyMaterial.FromCertificate(existingCertificate, existingKey!);
            WarnIfCannotDecrypt(existing.PrivateKey, "the existing certificate's");
            return new ScepSigner(existingCertificate, existing.PrivateKey, existing.SignatureAlgorithm);
        }

        if (_options.RsaTransport)
        {
            ConsoleOutput.Info("Generating RSA 2048 transport key to sign the request...");
            var transportKey = KeyMaterial.GenerateRsa(2048, _random);
            var transportCertificate = CsrBuilder.CreateSelfSigned(subject, transportKey, _random);
            return new ScepSigner(transportCertificate, transportKey.PrivateKey, transportKey.SignatureAlgorithm);
        }

        ConsoleOutput.Info("Building self-signed enrollment identity...");
        var selfSigned = CsrBuilder.CreateSelfSigned(subject, requestKey, _random);
        return new ScepSigner(selfSigned, requestKey.PrivateKey, requestKey.SignatureAlgorithm);
    }

    private static void WarnIfCannotDecrypt(AsymmetricKeyParameter key, string whose)
    {
        if (!KeyMaterial.IsRsa(key) && !KeyMaterial.IsEc(key))
        {
            ConsoleOutput.Warn($"The CA encrypts its response to {whose} key, which can't decrypt (only RSA and EC keys can). " +
                               "The certificate may be issued but this tool won't be able to read it.");
        }
    }

    private (X509Certificate Certificate, AsymmetricKeyParameter Key) LoadExistingCertificate()
    {
        var path = _options.RenewCertPath!;

        if (_options.RenewFromPfx)
        {
            return KeyMaterial.LoadPfx(path, _options.RenewPassword);
        }

        return (KeyMaterial.LoadCertificate(path), KeyMaterial.LoadPrivateKeyPem(_options.RenewKeyPath!));
    }

    private static List<GeneralName> SubjectAltNamesOf(X509Certificate certificate)
    {
        var extensionValue = certificate.GetExtensionValue(X509Extensions.SubjectAlternativeName);
        if (extensionValue == null)
        {
            return new List<GeneralName>();
        }

        var names = GeneralNames.GetInstance(Asn1Object.FromByteArray(extensionValue.GetOctets()));
        return names.GetNames().ToList();
    }

    private string DescribeRequestedKey() => _options.KeyType switch
    {
        KeyType.Rsa => $"RSA {_options.RsaKeySize}",
        KeyType.Ec => $"EC {_options.Curve}",
        KeyType.MlDsa => $"ML-DSA-{_options.MlDsaLevel}",
        _ => _options.KeyType.ToString()
    };

    // ---- Server capabilities ------------------------------------------------

    private async Task<HashSet<string>?> TryGetCapabilitiesAsync(string url)
    {
        try
        {
            var caps = await _client.GetCaps(url);
            SaveMessage("GetCACaps", System.Text.Encoding.UTF8.GetBytes(caps), ".txt");

            var set = new HashSet<string>(
                caps.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.OrdinalIgnoreCase);

            ConsoleOutput.Debug(_options.Verbose, $"GetCACaps: {string.Join(", ", set)}");
            return set;
        }
        catch (Exception ex) when (ex is ScepHttpException or HttpRequestException)
        {
            ConsoleOutput.Warn($"Couldn't read GetCACaps ({ex.Message}); assuming AES is supported.");
            return null;
        }
    }

    private static string ChooseContentEncryption(HashSet<string>? capabilities)
    {
        // "AES" in GetCACaps means AES-128-CBC (RFC 8894 section 3.5.2).
        if (capabilities == null || capabilities.Contains("AES"))
        {
            return CmsEnvelopedGenerator.Aes128Cbc;
        }

        ConsoleOutput.Warn("The server doesn't list AES in GetCACaps; encrypting with Triple DES instead.");
        return CmsEnvelopedGenerator.DesEde3Cbc;
    }

    // ---- Sending and polling ------------------------------------------------

    /// <summary>
    /// Saves the outgoing message, sends it, and saves the response - first as
    /// NN-CertRep.der, then renamed to NN-CertRep-&lt;status&gt;.der once parsed
    /// (it keeps the plain name if it can't be parsed).
    /// </summary>
    private async Task<ScepResponseParser.Result> SendAsync(Exchange exchange, string requestName, byte[] message)
    {
        var requestPath = SaveMessage(requestName, message);

        var response = await _client.PostPkiOperation(exchange.Url, message);
        var responsePath = SaveMessage("CertRep", response);

        var result = ScepResponseParser.Parse(response, exchange.Signer.PrivateKey, exchange.RequestedPublicKeyInfo);

        var namedPath = Path.Combine(
            Path.GetDirectoryName(responsePath)!,
            $"{Path.GetFileNameWithoutExtension(responsePath)}-{result.Status.Label()}.der");
        File.Move(responsePath, namedPath);

        ConsoleOutput.Detail($"Sent {RelativeToOutput(requestPath)}, response {RelativeToOutput(namedPath)} ({response.Length} bytes)");
        return result;
    }

    /// <summary>
    /// Polls until the CA stops answering PENDING or the timeout passes. By
    /// default this sends RFC 8894 CertPoll messages; with --poll-method resend
    /// it re-sends the original request instead. Either way the transaction ID
    /// and signing certificate stay the same, as RFC 8894 requires.
    /// </summary>
    private async Task<ScepResponseParser.Result> PollAsync(Exchange exchange, ScepResponseParser.Result result)
    {
        if (!_options.Poll)
        {
            return result;
        }

        var resend = _options.PollMethod == PollMethod.Resend;

        // CertPoll's messageData is IssuerAndSubject ::= SEQUENCE { issuer Name, subject Name };
        // a resent request carries the original CSR again.
        var pollMessageType = resend ? exchange.MessageType : ScepMessageTypes.CertPoll;
        var pollData = resend ? exchange.CsrBytes : new DerSequence(exchange.Ca.IssuerName, exchange.Subject).GetEncoded();
        var pollChallenge = resend && _options.OuterChallenge ? _options.Challenge : null;
        var pollName = resend ? $"{ScepMessageTypes.Name(exchange.MessageType)}-resend" : "CertPoll";

        var deadline = DateTime.UtcNow.AddSeconds(_options.PollTimeoutSeconds);
        var attempt = 0;

        while (result.Status == ScepStatus.Pending)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            var wait = TimeSpan.FromSeconds(Math.Min(_options.PollIntervalSeconds, Math.Max(1, remaining.TotalSeconds)));
            attempt++;
            ConsoleOutput.Info($"Request is pending approval. Polling ({pollName}) in {wait.TotalSeconds:0}s " +
                               $"(attempt {attempt}, giving up at {deadline.ToLocalTime():HH:mm:ss})...");
            await Task.Delay(wait);

            var poll = ScepMessageBuilder.Build(
                pollMessageType, pollData, exchange.Signer, exchange.Ca.Recipient, exchange.TransactionId,
                pollChallenge, exchange.ContentEncryptionOid, _random);

            result = await SendAsync(exchange, pollName, poll);
        }

        return result;
    }

    // ---- Results ------------------------------------------------------------

    private int Report(ScepResponseParser.Result result, KeyPairInfo requestKey, string transactionId)
    {
        switch (result.Status)
        {
            case ScepStatus.Success:
                SaveIssued(result, requestKey);
                return ExitCodes.Success;

            case ScepStatus.Failure:
                ConsoleOutput.CertRepStatus(result);
                return ExitCodes.Rejected;

            case ScepStatus.Pending:
                ConsoleOutput.Warn(_options.Poll
                    ? $"Still pending after {_options.PollTimeoutSeconds}s of polling (transaction {transactionId})."
                    : $"The request is pending approval (transaction {transactionId}); polling is off (--no-poll).");
                ConsoleOutput.ErrorDetail("The request stays queued on the CA. This tool can't resume polling later, " +
                                          "so once it's approved, collect the certificate from the CA, or re-run with a longer --poll-timeout.");
                return ExitCodes.Pending;

            case ScepStatus.DecryptFailed:
                ConsoleOutput.Error("The CA reported success, but its response couldn't be decrypted.");
                ConsoleOutput.ErrorDetail(result.DecryptError ?? "");
                if (!_options.RsaTransport && !KeyMaterial.IsRsa(requestKey.PrivateKey) && !_options.IsRenewal)
                {
                    ConsoleOutput.ErrorDetail("Try again with --rsa-transport.");
                }
                return ExitCodes.Error;

            case ScepStatus.NoMatchingCertificate:
                ConsoleOutput.Error("The CA reported success, but none of the certificates it returned is for the requested key.");
                foreach (var certificate in result.AllCertificates)
                {
                    ConsoleOutput.ErrorDetail($"Returned: {certificate.SubjectDN} (serial {certificate.SerialNumber.ToString(16).ToUpperInvariant()})");
                }
                ConsoleOutput.ErrorDetail("Nothing was saved. The full response is in the messages folder.");
                return ExitCodes.Error;

            default:
                ConsoleOutput.Error($"No issued certificate found in the response (status: {result.Status.Label()}).");
                return ExitCodes.Error;
        }
    }

    private void SaveIssued(ScepResponseParser.Result result, KeyPairInfo requestKey)
    {
        var certificate = result.Certificate!;

        ConsoleOutput.Success("Certificate issued successfully!");
        ConsoleOutput.Detail($"Subject: {certificate.SubjectDN}");
        ConsoleOutput.Detail($"Issuer : {certificate.IssuerDN}");
        ConsoleOutput.Detail($"Serial : {certificate.SerialNumber.ToString(16).ToUpperInvariant()}");
        ConsoleOutput.Detail($"Valid  : {certificate.NotBefore.ToLocalTime():yyyy-MM-dd} to {certificate.NotAfter.ToLocalTime():yyyy-MM-dd}");
        ConsoleOutput.Detail($"Key    : {requestKey.Description}");

        if (result.AllCertificates.Count > 1)
        {
            ConsoleOutput.Detail($"The response also contained {result.AllCertificates.Count - 1} CA certificate(s).");
        }

        File.WriteAllText(Path.Combine(_outputFolder, "issued.cer"), KeyMaterial.CertificateToPem(certificate));
        ConsoleOutput.Info($"Saved {Path.Combine(_outputFolder, "issued.cer")}");

        if (!string.IsNullOrEmpty(_options.PfxPassword))
        {
            var pfxPath = Path.Combine(_outputFolder, "issued.pfx");
            KeyMaterial.SavePfx(pfxPath, certificate, requestKey.PrivateKey, _options.PfxPassword, _random);
            ConsoleOutput.Info($"Saved {pfxPath} (certificate + private key, password-protected)");
        }
        else
        {
            // Unencrypted - fine for quick local testing, but don't leave it lying around.
            var keyPath = Path.Combine(_outputFolder, "issued.key");
            File.WriteAllText(keyPath, KeyMaterial.PrivateKeyToPem(requestKey.PrivateKey));
            ConsoleOutput.Warn($"Saved {keyPath} (private key, UNENCRYPTED - handle with care)");
        }
    }
}
