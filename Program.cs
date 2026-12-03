using System;
using System.Security.Cryptography.X509Certificates;

namespace ScepTester;

internal class Program
{
    static async Task<int> Main(string[] args)
    {
        string? url = null;
        string? subject = null;
        string? dns = null;
        string? challenge = null;
        bool enroll = false;
        bool insecure = false;
        string? pfxPassword = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--url":
                    url = args[++i];
                    break;

                case "--subject":
                    subject = args[++i];
                    break;

                case "--dns":
                    dns = args[++i];
                    break;

                case "--challenge":
                    challenge = args[++i];
                    break;

                case "--enroll":
                    enroll = true;
                    break;

                case "--insecure":
                    insecure = true;
                    break;

                case "--pfx":
                    pfxPassword = args[++i];
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(url))
        {
            Console.WriteLine("Missing --url");
            return 1;
        }

        var client = new ScepHttpClient(insecure);
        var crypto = new CryptoService();

        if (!enroll)
        {
            try
            {
                Console.WriteLine(await client.GetCaps(url));
                return 0;
            }
            catch (ScepHttpException httpEx)
            {
                PrintHttpFailure(httpEx);
                return 1;
            }
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            Console.WriteLine("Missing --subject");
            return 1;
        }

    try
    {
    Console.WriteLine("[*] Generating key...");
    var key = crypto.GenerateKey(2048);

    Console.WriteLine("[*] Generating CSR...");
    var csr = crypto.CreateCsr(key, subject!, dns, challengePassword: challenge);

    Console.WriteLine("[*] Building self-signed enrollment identity...");
    var selfSignedCert = crypto.CreateSelfSignedIdentity(key, subject!, dns);
    var signerCert = new Org.BouncyCastle.X509.X509CertificateParser()
        .ReadCertificate(selfSignedCert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert));

    Console.WriteLine("[*] Fetching CA cert...");
    var caBytes = await client.GetCaCert(url);

    // NOTE: simple parse (we improve later)
    var caCert = new Org.BouncyCastle.X509.X509CertificateParser()
        .ReadCertificate(caBytes);

    Console.WriteLine("[*] Building SCEP message...");

    var challengeForDebug = challenge ?? string.Empty;
    Console.WriteLine($"[debug] challenge password length: {challengeForDebug.Length}");
    Console.WriteLine($"[debug] challenge password bytes (UTF-8 hex): {Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(challengeForDebug))}");

    var builder = new ScepMessageBuilder();

    var transactionId = Guid.NewGuid().ToString("N");
    var senderNonce = Guid.NewGuid().ToByteArray();

    var privateKeyParam = Org.BouncyCastle.Security.DotNetUtilities.GetRsaKeyPair(key).Private;

    var pkiMessage = builder.BuildPkcsReq(
        csr,
        privateKeyParam,
        signerCert,
        caCert,
        challenge!,
        transactionId);

    File.WriteAllBytes("pkcsreq.der", pkiMessage);
    Console.WriteLine("[*] Saved outgoing PKCSReq to pkcsreq.der");

    File.WriteAllBytes("csr.der", csr);
    Console.WriteLine("[*] Saved raw CSR (pre-envelope) to csr.der");

    Console.WriteLine("[*] Sending PKIOperation...");

    var response = await client.PostPkiOperation(url, pkiMessage);

    Console.WriteLine($"[*] Response size: {response.Length} bytes");

    var parser = new ScepResponseParser();
    var result = parser.Parse(response, privateKeyParam);

    if (result.Status is "FAILURE" or "PENDING")
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"[-] CA/RA returned {result.Status} (pkiStatus={result.PkiStatus})");

        if (!string.IsNullOrEmpty(result.FailInfo))
        {
            // RFC 8894 ss. 3.4.1.1 failInfo codes.
            var failInfoName = result.FailInfo switch
            {
                "0" => "badAlg (unrecognized/unsupported algorithm)",
                "1" => "badMessageCheck (integrity/signature check failed)",
                "2" => "badRequest (transaction not permitted or supported)",
                "3" => "badTime (message time not close enough to the CA's clock)",
                "4" => "badCertId (no matching certificate could be identified)",
                _ => $"unrecognized code ({result.FailInfo})"
            };
            Console.WriteLine($"    failInfo: {failInfoName}");
        }

        if (!string.IsNullOrEmpty(result.FailInfoText))
        {
            Console.WriteLine($"    Reason given by server: {result.FailInfoText}");
        }

        Console.ResetColor();
    }

    Console.WriteLine($"[*] CertRep contained {result.AllCertificates.Count} certificate(s):");
    foreach (var c in result.AllCertificates)
    {
        var marker = ReferenceEquals(c, result.Certificate) ? " <-- issued cert" : "";
        Console.WriteLine($"    Subject: {c.SubjectDN}{marker}");
    }

    if (result.Certificate != null)
    {
        var certPem = Convert.ToBase64String(result.Certificate.GetEncoded());

        File.WriteAllText("issued.cer",
    $"-----BEGIN CERTIFICATE-----\n{certPem}\n-----END CERTIFICATE-----");

        Console.WriteLine("[+] Certificate issued successfully!");
        Console.WriteLine($"Subject: {result.Certificate.SubjectDN}");
        Console.WriteLine($"Issuer : {result.Certificate.IssuerDN}");

        Console.WriteLine("[*] Saved issued.cer");

        if (!string.IsNullOrEmpty(pfxPassword))
        {
            // Bundle certificate + private key into a password-protected
            // PKCS#12 (.pfx) instead of writing the key to disk in the clear.
            var certNoKey = new X509Certificate2(result.Certificate.GetEncoded());
            var certWithKey = certNoKey.CopyWithPrivateKey(key);

            var pfxBytes = certWithKey.Export(X509ContentType.Pfx, pfxPassword);
            File.WriteAllBytes("issued.pfx", pfxBytes);

            Console.WriteLine("[*] Saved issued.pfx (certificate + private key, password-protected)");
        }
        else
        {
            // Default: write the raw private key alongside the cert. This is
            // UNENCRYPTED - fine for quick local testing, but don't leave this
            // file lying around or move it anywhere less trusted than this
            // machine. Use --pfx "<password>" to get an encrypted bundle instead.
            var keyPem = crypto.ExportPemPrivateKey(key);
            File.WriteAllText("issued.key", keyPem);

            Console.WriteLine("[!] Saved issued.key (private key, UNENCRYPTED - handle with care)");
        }
    }
    else
    {
        Console.WriteLine($"[-] No issued certificate found in response (status: {result.Status})");
    }

    Console.WriteLine($"[*] Response size: {response.Length} bytes");

    File.WriteAllBytes("certrep.der", response);

    Console.WriteLine("[*] Saved CertRep to certrep.der");

        return 0;
    }
    catch (ScepHttpException httpEx)
    {
        PrintHttpFailure(httpEx);
        return 1;
    }
    }

    /// <summary>
    /// Prints an HTTP-level failure (connection succeeded, but the server
    /// returned a non-success status such as 500) in a clear, non-crashing
    /// way, including whatever diagnostic body text the server sent back.
    /// </summary>
    private static void PrintHttpFailure(ScepHttpException ex)
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"[-] HTTP request failed: {ex.Message}");

        if (!string.IsNullOrWhiteSpace(ex.ResponseBody))
        {
            const int maxBodyChars = 2000;
            var body = ex.ResponseBody.Length > maxBodyChars
                ? ex.ResponseBody.Substring(0, maxBodyChars) + "... (truncated)"
                : ex.ResponseBody;

            Console.WriteLine("    Server response body:");
            Console.WriteLine(body);
        }
        else
        {
            Console.WriteLine("    (server sent no readable response body)");
        }

        Console.ResetColor();
    }
}