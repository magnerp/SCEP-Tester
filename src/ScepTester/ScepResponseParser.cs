using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace ScepTester;

/// <summary>Outcome of parsing a CertRep.</summary>
public enum ScepStatus
{
    /// <summary>The certificate was issued and matches the requested key.</summary>
    Success,

    /// <summary>The CA/RA rejected the request (pkiStatus 2).</summary>
    Failure,

    /// <summary>The request is waiting for approval (pkiStatus 3).</summary>
    Pending,

    /// <summary>The response reported success but carried no content.</summary>
    Empty,

    /// <summary>The response reported success but couldn't be decrypted.</summary>
    DecryptFailed,

    /// <summary>The response contained certificates, but none for the requested key.</summary>
    NoMatchingCertificate
}

public static class ScepStatusExtensions
{
    /// <summary>Upper-case label used in console output and file names.</summary>
    public static string Label(this ScepStatus status) => status switch
    {
        ScepStatus.Success => "SUCCESS",
        ScepStatus.Failure => "FAILURE",
        ScepStatus.Pending => "PENDING",
        ScepStatus.Empty => "EMPTY",
        ScepStatus.DecryptFailed => "DECRYPT_FAILED",
        ScepStatus.NoMatchingCertificate => "NO_MATCH",
        _ => status.ToString().ToUpperInvariant()
    };
}

public static class ScepResponseParser
{
    public sealed class Result
    {
        public ScepStatus Status { get; set; }

        /// <summary>The issued certificate; only set when Status is Success.</summary>
        public X509Certificate? Certificate { get; set; }

        /// <summary>Every certificate in the decrypted response (issued certificate and any CA chain).</summary>
        public List<X509Certificate> AllCertificates { get; } = new();

        // Raw SCEP status (0=SUCCESS, 2=FAILURE, 3=PENDING), the failInfo reason
        // code (RFC 8894 section 3.2.1.4.5) and any human-readable text the RA
        // added (a vendor extension, not always present).
        public string? PkiStatus { get; set; }
        public string? FailInfo { get; set; }
        public string? FailInfoText { get; set; }

        /// <summary>Why the response couldn't be decrypted, when Status is DecryptFailed.</summary>
        public string? DecryptError { get; set; }
    }

    private static string? GetSignedAttributeString(SignerInformation signer, DerObjectIdentifier oid)
    {
        var attribute = signer.SignedAttributes?[oid];
        if (attribute == null || attribute.AttrValues.Count == 0)
        {
            return null;
        }

        var value = attribute.AttrValues[0];
        return value is IAsn1String text ? text.GetString() : value.ToString();
    }

    /// <summary>
    /// Parses a SCEP CertRep.
    ///
    ///   outer SignedData (signed by the RA/CA; its certificates are the RA/CA's,
    ///                     NOT the issued certificate)
    ///     -> signed attributes: pkiStatus, failInfo, ...
    ///     -> content: EnvelopedData, encrypted to the certificate that signed our request
    ///          -> decrypted: degenerate SignedData holding the issued cert (+ chain)
    ///
    /// The RA/CA's signature on the response is not verified (see the README's
    /// notes and limitations).
    /// </summary>
    /// <param name="decryptionKey">Private key of the certificate that signed the request.</param>
    /// <param name="requestedPublicKeyInfo">
    /// DER SubjectPublicKeyInfo of the key in the CSR. Only a certificate for
    /// this key counts as the issued certificate.
    /// </param>
    public static Result Parse(byte[] certRep, AsymmetricKeyParameter decryptionKey, byte[] requestedPublicKeyInfo)
    {
        var result = new Result();
        var outer = new CmsSignedData(certRep);

        // Status comes from the RA's signed attributes. On FAILURE/PENDING
        // there's nothing useful to decrypt.
        foreach (SignerInformation signer in outer.GetSignerInfos().GetSigners())
        {
            result.PkiStatus ??= GetSignedAttributeString(signer, ScepOids.ScepPkiStatus);
            result.FailInfo ??= GetSignedAttributeString(signer, ScepOids.ScepFailInfo);
            result.FailInfoText ??= GetSignedAttributeString(signer, ScepOids.ScepFailInfoText);
        }

        if (result.PkiStatus is "2" or "3")
        {
            result.Status = result.PkiStatus == "3" ? ScepStatus.Pending : ScepStatus.Failure;
            return result;
        }

        if (outer.SignedContent == null)
        {
            result.Status = ScepStatus.Empty;
            return result;
        }

        byte[] envelopedBytes;
        using (var stream = new MemoryStream())
        {
            outer.SignedContent.Write(stream);
            envelopedBytes = stream.ToArray();
        }

        var enveloped = new CmsEnvelopedData(envelopedBytes);

        byte[]? decrypted = null;
        var errors = new List<string>();
        foreach (RecipientInformation recipient in enveloped.GetRecipientInfos().GetRecipients())
        {
            try
            {
                // Works for key transport (RSA) and key agreement (ECDH) recipients.
                decrypted = recipient.GetContent(decryptionKey);
                break;
            }
            catch (Exception ex)
            {
                errors.Add($"{recipient.GetType().Name}: {ex.Message}");
            }
        }

        if (decrypted == null)
        {
            result.Status = ScepStatus.DecryptFailed;
            result.DecryptError = errors.Count > 0 ? string.Join("; ", errors) : "the response has no recipients";
            return result;
        }

        var inner = new CmsSignedData(decrypted);
        foreach (X509Certificate certificate in inner.GetCertificates().EnumerateMatches(null))
        {
            result.AllCertificates.Add(certificate);
        }

        // Only a certificate for the requested key is the issued certificate.
        // Anything else (e.g. only CA certificates) is an error rather than a
        // guess, so a certificate is never saved next to a key it doesn't match.
        result.Certificate = result.AllCertificates.FirstOrDefault(certificate =>
            Arrays.AreEqual(certificate.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded(), requestedPublicKeyInfo));

        result.Status = result.Certificate != null
            ? ScepStatus.Success
            : result.AllCertificates.Count > 0 ? ScepStatus.NoMatchingCertificate : ScepStatus.Empty;

        return result;
    }
}
