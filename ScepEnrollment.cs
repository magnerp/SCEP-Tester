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
/// </summary>
public sealed class ScepEnrollment
{
    private readonly CliOptions _options;
    private readonly ScepHttpClient _client;
    private readonly SecureRandom _random = new();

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
        var ca = ScepCaCertificates.FromGetCaCertResponse(await _client.GetCaCert(url));
        ConsoleOutput.Detail($"Encrypting requests to: {ca.Recipient.SubjectDN}");
        ConsoleOutput.Debug(_options.Verbose, $"GetCACert returned {ca.All.Count} certificate(s); issuer for polling: {ca.IssuerName}");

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
        var csr = CryptoService.CreateCsr(subject, requestKey, subjectAltNames, _options.Challenge, _random);
        var csrBytes = csr.GetEncoded();
        File.WriteAllBytes("csr.der", csrBytes);
        ConsoleOutput.Detail("Saved raw CSR (pre-envelope) to csr.der");

        var requestedPublicKeyInfo = KeyMaterial.SubjectPublicKeyInfoBytes(requestKey.PublicKey);

        // RFC 8894 recommends deriving the transaction ID from the public key.
        var transactionId = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(requestedPublicKeyInfo));

        var messageType = _options.IsRenewal ? ScepMessageTypes.RenewalReq : ScepMessageTypes.PkcsReq;
        // The challenge password is optional for renewal; send it only if given.
        var request = ScepMessageBuilder.Build(
            messageType, csrBytes, signer, ca.Recipient, transactionId, _options.Challenge, contentEncryptionOid, _random);

        File.WriteAllBytes("pkcsreq.der", request);
        ConsoleOutput.Detail("Saved outgoing request to pkcsreq.der");

        if (_options.Verbose)
        {
            var challenge = _options.Challenge ?? string.Empty;
            ConsoleOutput.Debug(true, $"challenge password length: {challenge.Length}");
            ConsoleOutput.Debug(true, $"challenge password bytes (UTF-8 hex): {Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(challenge))}");
            ConsoleOutput.Debug(true, $"signer: {signer.Certificate.SubjectDN} ({signer.SignatureAlgorithm})");
        }

        ConsoleOutput.Info($"Sending {ScepMessageTypes.Name(messageType)} (transaction {transactionId})...");
        var result = await SendAsync(url, request, signer, requestedPublicKeyInfo);

        // --- Polling -------------------------------------------------------
        if (result.Status == "PENDING")
        {
            result = await PollAsync(url, result, ca, subject, signer, transactionId, contentEncryptionOid, requestedPublicKeyInfo);
        }

        return Report(result, requestKey, transactionId);
    }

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
            var transportCertificate = CryptoService.CreateSelfSigned(subject, transportKey, _random);
            return new ScepSigner(transportCertificate, transportKey.PrivateKey, transportKey.SignatureAlgorithm);
        }

        ConsoleOutput.Info("Building self-signed enrollment identity...");
        var selfSigned = CryptoService.CreateSelfSigned(subject, requestKey, _random);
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

    private async Task<HashSet<string>?> TryGetCapabilitiesAsync(string url)
    {
        try
        {
            var caps = await _client.GetCaps(url);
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

    private async Task<ScepResponseParser.Result> SendAsync(
        string url, byte[] message, ScepSigner signer, byte[] requestedPublicKeyInfo)
    {
        var response = await _client.PostPkiOperation(url, message);
        File.WriteAllBytes("certrep.der", response);
        ConsoleOutput.Detail($"Response: {response.Length} bytes, saved to certrep.der");

        return ScepResponseParser.Parse(response, signer.PrivateKey, requestedPublicKeyInfo);
    }

    /// <summary>
    /// Sends CertPoll messages until the CA stops answering PENDING or the
    /// timeout passes. RFC 8894 requires the same transaction ID and signing
    /// certificate as the original request.
    /// </summary>
    private async Task<ScepResponseParser.Result> PollAsync(
        string url,
        ScepResponseParser.Result result,
        ScepCaCertificates ca,
        X509Name subject,
        ScepSigner signer,
        string transactionId,
        string contentEncryptionOid,
        byte[] requestedPublicKeyInfo)
    {
        if (!_options.Poll)
        {
            return result;
        }

        // CertPoll's messageData is IssuerAndSubject ::= SEQUENCE { issuer Name, subject Name }.
        var issuerAndSubject = new DerSequence(ca.IssuerName, subject).GetEncoded();
        var deadline = DateTime.UtcNow.AddSeconds(_options.PollTimeoutSeconds);
        var attempt = 0;

        while (result.Status == "PENDING")
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            var wait = TimeSpan.FromSeconds(Math.Min(_options.PollIntervalSeconds, Math.Max(1, remaining.TotalSeconds)));
            attempt++;
            ConsoleOutput.Info($"Request is pending approval. Polling in {wait.TotalSeconds:0}s " +
                               $"(attempt {attempt}, giving up at {deadline.ToLocalTime():HH:mm:ss})...");
            await Task.Delay(wait);

            var poll = ScepMessageBuilder.Build(
                ScepMessageTypes.CertPoll, issuerAndSubject, signer, ca.Recipient, transactionId, null, contentEncryptionOid, _random);

            result = await SendAsync(url, poll, signer, requestedPublicKeyInfo);
        }

        return result;
    }

    private int Report(ScepResponseParser.Result result, KeyPairInfo requestKey, string transactionId)
    {
        switch (result.Status)
        {
            case "SUCCESS":
                SaveIssued(result, requestKey);
                return ExitCodes.Success;

            case "FAILURE":
                ConsoleOutput.CertRepStatus(result);
                return ExitCodes.Rejected;

            case "PENDING":
                ConsoleOutput.Warn(_options.Poll
                    ? $"Still pending after {_options.PollTimeoutSeconds}s of polling (transaction {transactionId})."
                    : $"The request is pending approval (transaction {transactionId}); polling is off (--no-poll).");
                ConsoleOutput.Detail("The request stays queued on the CA. This tool can't resume polling later, " +
                                     "so once it's approved, collect the certificate from the CA, or re-run with a longer --poll-timeout.");
                return ExitCodes.Pending;

            case "DECRYPT_FAILED":
                ConsoleOutput.Error("The CA reported success, but its response couldn't be decrypted.");
                ConsoleOutput.Detail(result.DecryptError ?? "");
                if (!_options.RsaTransport && !KeyMaterial.IsRsa(requestKey.PrivateKey) && !_options.IsRenewal)
                {
                    ConsoleOutput.Detail("Try again with --rsa-transport.");
                }
                return ExitCodes.Error;

            default:
                ConsoleOutput.Error($"No issued certificate found in the response (status: {result.Status}).");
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

        File.WriteAllText("issued.cer", KeyMaterial.CertificateToPem(certificate));
        ConsoleOutput.Info("Saved issued.cer");

        if (!string.IsNullOrEmpty(_options.PfxPassword))
        {
            KeyMaterial.SavePfx("issued.pfx", certificate, requestKey.PrivateKey, _options.PfxPassword, _random);
            ConsoleOutput.Info("Saved issued.pfx (certificate + private key, password-protected)");
        }
        else
        {
            // Unencrypted - fine for quick local testing, but don't leave it lying around.
            File.WriteAllText("issued.key", KeyMaterial.PrivateKeyToPem(requestKey.PrivateKey));
            ConsoleOutput.Warn("Saved issued.key (private key, UNENCRYPTED - handle with care)");
        }
    }
}
