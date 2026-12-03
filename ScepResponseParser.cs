using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace ScepTester;

public static class ScepResponseParser
{
    public sealed class Result
    {
        /// <summary>SUCCESS, FAILURE, PENDING, EMPTY or DECRYPT_FAILED.</summary>
        public string Status { get; set; } = "";
        public X509Certificate? Certificate { get; set; }
        public List<X509Certificate> AllCertificates { get; } = new();

        // Raw SCEP status (0=SUCCESS, 2=FAILURE, 3=PENDING), the failInfo reason
        // code (RFC 8894 section 3.2.1.4.5) and any human-readable text the RA
        // added (a vendor extension, not always present).
        public string? PkiStatus { get; set; }
        public string? FailInfo { get; set; }
        public string? FailInfoText { get; set; }

        /// <summary>Why the response couldn't be decrypted, when Status is DECRYPT_FAILED.</summary>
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
    /// </summary>
    /// <param name="decryptionKey">Private key of the certificate that signed the request.</param>
    /// <param name="requestedPublicKeyInfo">
    /// DER SubjectPublicKeyInfo of the key in the CSR, used to pick the issued
    /// certificate out of any CA certificates sent alongside it.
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
            result.Status = result.PkiStatus == "3" ? "PENDING" : "FAILURE";
            return result;
        }

        if (outer.SignedContent == null)
        {
            result.Status = "EMPTY";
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
            result.Status = "DECRYPT_FAILED";
            result.DecryptError = errors.Count > 0 ? string.Join("; ", errors) : "the response has no recipients";
            return result;
        }

        var inner = new CmsSignedData(decrypted);
        foreach (X509Certificate certificate in inner.GetCertificates().EnumerateMatches(null))
        {
            result.AllCertificates.Add(certificate);
        }

        foreach (var certificate in result.AllCertificates)
        {
            var publicKeyInfo = certificate.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded();
            if (Arrays.AreEqual(publicKeyInfo, requestedPublicKeyInfo))
            {
                result.Certificate = certificate;
                break;
            }
        }

        // Fallback: the first non-CA certificate, which is safer than the first
        // certificate in the list.
        result.Certificate ??= result.AllCertificates.FirstOrDefault(c => c.GetBasicConstraints() == -1);

        result.Status = result.Certificate != null ? "SUCCESS" : "EMPTY";
        return result;
    }
}
