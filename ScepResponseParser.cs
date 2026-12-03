using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ScepTester;

public class ScepResponseParser
{
    public class Result
    {
        public string Status { get; set; } = "";
        public X509Certificate? Certificate { get; set; }
        public List<X509Certificate> AllCertificates { get; } = new();

        // Populated when the RA/CA returns pkiStatus = FAILURE. PkiStatus holds
        // the raw numeric SCEP status (0=SUCCESS, 2=FAILURE, 3=PENDING),
        // FailInfo the numeric reason code (RFC 8894 ss. 3.4.1.1), and
        // FailInfoText any human-readable explanation the RA chose to include
        // (not guaranteed to be present - it's a vendor extension, not part of
        // the core RFC 8894 attribute set).
        public string? PkiStatus { get; set; }
        public string? FailInfo { get; set; }
        public string? FailInfoText { get; set; }
    }

    /// <summary>
    /// Reads a single signed attribute's value out of a SignerInformation's
    /// SignedAttributes table as a plain string, or null if the attribute
    /// isn't present. Works for PrintableString, UTF8String, and similar
    /// simple string-valued attributes.
    /// </summary>
    private static string? GetSignedAttributeString(SignerInformation signer, DerObjectIdentifier oid)
    {
        var signedAttrs = signer.SignedAttributes;
        if (signedAttrs == null)
        {
            return null;
        }

        var attr = signedAttrs[oid];
        if (attr == null)
        {
            return null;
        }

        var value = attr.AttrValues[0];

        return value switch
        {
            DerUtf8String utf8 => utf8.GetString(),
            DerPrintableString printable => printable.GetString(),
            IAsn1String asn1String => asn1String.GetString(),
            _ => value.ToString()
        };
    }

    /// <summary>
    /// Parses a SCEP CertRep PKIMessage.
    ///
    /// Structure of a successful CertRep:
    ///   outer CmsSignedData        (signed by the RA/CA - certs set here is the
    ///                                RA/CA *signing* cert, NOT the issued cert)
    ///     -> content = DER-encoded CmsEnvelopedData
    ///                  (encrypted to the recipient's key - i.e. the key from our CSR)
    ///          -> decrypt with our private key
    ///          -> inner CmsSignedData ("certs-only" degenerate message)
    ///               -> certs set here contains the issued cert (+ CA chain)
    /// </summary>
    /// <param name="certRep">Raw CertRep bytes from the SCEP server.</param>
    /// <param name="recipientPrivateKey">
    /// The private key matching the public key that was in the CSR / used to sign
    /// the PKCSReq. Needed to decrypt the enveloped issued certificate.
    /// </param>
    public Result Parse(byte[] certRep, AsymmetricKeyParameter recipientPrivateKey)
    {
        var result = new Result();

        // --- Outer SignedData: signed by RA/CA ---
        var outer = new CmsSignedData(certRep);

        // Read pkiStatus/failInfo/failInfoText from the RA's signed attributes
        // before attempting to decrypt anything. On FAILURE the enveloped
        // content is typically empty/degenerate, so there's nothing useful to
        // decrypt - but the signed attributes always carry the reason why.
        foreach (SignerInformation signer in outer.GetSignerInfos().GetSigners())
        {
            result.PkiStatus ??= GetSignedAttributeString(signer, ScepOids.ScepPkiStatus);
            result.FailInfo ??= GetSignedAttributeString(signer, ScepOids.ScepFailInfo);
            result.FailInfoText ??= GetSignedAttributeString(signer, ScepOids.ScepFailInfoText);
        }

        // pkiStatus: 0 = SUCCESS, 2 = FAILURE, 3 = PENDING (RFC 8894 ss. 3.3.2.1)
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

        // Raw bytes of the eContent, which is itself a DER-encoded EnvelopedData.
        // CmsProcessable only exposes Write(Stream) - not GetContent() - in this
        // BouncyCastle version, so capture it via a MemoryStream.
        byte[] envelopedDerBytes;
        using (var ms = new MemoryStream())
        {
            outer.SignedContent.Write(ms);
            envelopedDerBytes = ms.ToArray();
        }

        // --- Inner EnvelopedData: encrypted to our CSR key ---
        var enveloped = new CmsEnvelopedData(envelopedDerBytes);

        byte[]? decrypted = null;
        foreach (RecipientInformation recipientInfo in enveloped.GetRecipientInfos().GetRecipients())
        {
            try
            {
                decrypted = recipientInfo.GetContent(recipientPrivateKey);
                break;
            }
            catch
            {
                // wrong recipient / key mismatch - try next, if any
            }
        }

        if (decrypted == null)
        {
            result.Status = "DECRYPT_FAILED";
            return result;
        }

        // --- Innermost degenerate SignedData: certs-only message with the issued cert ---
        var inner = new CmsSignedData(decrypted);
        var store = inner.GetCertificates();
        var certs = store.EnumerateMatches(null);

        foreach (X509Certificate cert in certs)
        {
            result.AllCertificates.Add(cert);
        }

        // Identify the issued cert (as opposed to any CA cert also bundled in
        // the chain) by matching its public key back to the key we submitted
        // in the CSR - the modulus is the most reliable identifier.
        if (recipientPrivateKey is RsaPrivateCrtKeyParameters rsaPriv)
        {
            foreach (var cert in result.AllCertificates)
            {
                if (cert.GetPublicKey() is RsaKeyParameters rsaPub &&
                    rsaPub.Modulus.Equals(rsaPriv.Modulus))
                {
                    result.Certificate = cert;
                    break;
                }
            }
        }

        // Fallback: if we couldn't match by key for some reason, just take the
        // non-CA leaf cert (BasicConstraints CA:FALSE), which is safer than
        // "first cert in the list".
        if (result.Certificate == null)
        {
            foreach (var cert in result.AllCertificates)
            {
                if (cert.GetBasicConstraints() == -1) // -1 = not a CA
                {
                    result.Certificate = cert;
                    break;
                }
            }
        }

        result.Status = result.Certificate != null ? "SUCCESS" : "EMPTY";

        return result;
    }
}
