using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ScepTester;

public class CryptoService
{
    public RSA GenerateKey(int keySize)
    {
        var rsa = RSA.Create(keySize);
        return rsa;
    }

    public byte[] CreateCsr(
        RSA key,
        string subject,
        string? dns = null,
        string? upn = null,
        string? challengePassword = null)
    {
        var distinguishedName = new X500DistinguishedName(subject);

        var request = new CertificateRequest(
            distinguishedName,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        if (!string.IsNullOrEmpty(dns))
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dns);

            request.CertificateExtensions.Add(san.Build());
        }

        if (!string.IsNullOrEmpty(challengePassword))
        {
            // PKCS#10 (RFC 2986) / PKCS#9 (RFC 2985) challengePassword attribute,
            // embedded directly in the CSR's CertificationRequestInfo.attributes
            // field. This is what RFC 8894 actually means when it says the
            // challenge password "must be included in the challengePassword
            // field of the CSR" - it needs to live inside the request itself
            // (where the outer CMS encryption then protects it), not only as a
            // signed attribute on the outer SCEP envelope. Many RAs (including
            // AppViewX, evidently) validate specifically against this copy.
            //
            // CertificateRequest.OtherRequestAttributes expects each
            // AsnEncodedData's Oid to be the attribute type, and RawData to be
            // just the single AttributeValue - CreateSigningRequest wraps that
            // itself into "SET OF AttributeValue" together with the Oid to form
            // the full Attribute SEQUENCE. Wrapping RawData in our own SET OF
            // here produces a SET-within-a-SET, which is malformed and was
            // rejected/misread by the RA.
            var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            writer.WriteCharacterString(
                System.Formats.Asn1.UniversalTagNumber.UTF8String,
                challengePassword);

            var challengePasswordOid = new Oid("1.2.840.113549.1.9.7", "challengePassword");
            request.OtherRequestAttributes.Add(new AsnEncodedData(challengePasswordOid, writer.Encode()));
        }

        // FIX: correct modern CSR export
        return request.CreateSigningRequest();
    }

    /// <summary>
    /// Builds a throwaway self-signed certificate over the same key/subject/SAN
    /// as the CSR. SCEP requires the outer PKCSReq SignedData to be signed by
    /// *some* certificate identifying the requester - since we don't have an
    /// enrolled cert yet, RFC 8894 says to use a locally generated self-signed
    /// one. This is NOT the certificate that gets issued - it only exists to
    /// carry our public key/identity for the duration of the enrollment
    /// handshake (the RA uses it to verify our signature and as the encryption
    /// target for its response).
    /// </summary>
    public X509Certificate2 CreateSelfSignedIdentity(
        RSA key,
        string subject,
        string? dns = null)
    {
        var distinguishedName = new X500DistinguishedName(subject);

        var request = new CertificateRequest(
            distinguishedName,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        if (!string.IsNullOrEmpty(dns))
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dns);

            request.CertificateExtensions.Add(san.Build());
        }

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(1);

        return request.CreateSelfSigned(notBefore, notAfter);
    }

    public string ExportPemCsr(byte[] csrDer)
    {
        var builder = new StringBuilder();
        builder.AppendLine("-----BEGIN CERTIFICATE REQUEST-----");
        builder.AppendLine(Convert.ToBase64String(csrDer, Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine("-----END CERTIFICATE REQUEST-----");
        return builder.ToString();
    }

    public string ExportPemPrivateKey(RSA rsa)
    {
        var key = rsa.ExportRSAPrivateKey();
        var builder = new StringBuilder();

        builder.AppendLine("-----BEGIN RSA PRIVATE KEY-----");
        builder.AppendLine(Convert.ToBase64String(key, Base64FormattingOptions.InsertLineBreaks));
        builder.AppendLine("-----END RSA PRIVATE KEY-----");

        return builder.ToString();
    }
}