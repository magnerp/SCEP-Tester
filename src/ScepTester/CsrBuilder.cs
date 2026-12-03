using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ScepTester;

/// <summary>Builds CSRs and the self-signed certificates that sign SCEP requests.</summary>
public static class CsrBuilder
{
    /// <summary>
    /// Builds a PKCS#10 CSR for <paramref name="key"/>, signed with that key.
    ///
    /// The challenge password goes into the CSR's attributes as a PKCS#9
    /// challengePassword (a single UTF8String in a single SET), which is where
    /// RFC 8894 expects it; the outer CMS envelope then keeps it confidential.
    /// </summary>
    public static Pkcs10CertificationRequest CreateCsr(
        X509Name subject,
        KeyPairInfo key,
        IReadOnlyList<GeneralName> subjectAltNames,
        string? challengePassword,
        SecureRandom random)
    {
        var attributes = new Asn1EncodableVector();

        if (!string.IsNullOrEmpty(challengePassword))
        {
            attributes.Add(new AttributePkcs(
                PkcsObjectIdentifiers.Pkcs9AtChallengePassword,
                new DerSet(new DerUtf8String(challengePassword))));
        }

        if (subjectAltNames.Count > 0)
        {
            var extensions = new X509ExtensionsGenerator();
            extensions.AddExtension(
                X509Extensions.SubjectAlternativeName,
                false,
                new GeneralNames(subjectAltNames.ToArray()));

            attributes.Add(new AttributePkcs(
                PkcsObjectIdentifiers.Pkcs9AtExtensionRequest,
                new DerSet(extensions.Generate())));
        }

        return new Pkcs10CertificationRequest(
            new Asn1SignatureFactory(key.SignatureAlgorithm, key.PrivateKey, random),
            subject,
            key.PublicKey,
            DerSet.FromVector(attributes));
    }

    /// <summary>
    /// Builds a short-lived self-signed certificate. SCEP needs the request to
    /// be signed by *some* certificate; before enrollment the client has none,
    /// so RFC 8894 has it use a self-signed one. This certificate is never
    /// issued or kept - it only identifies the requester during the exchange,
    /// and the CA encrypts its response to this certificate's key.
    /// </summary>
    public static X509Certificate CreateSelfSigned(X509Name subject, KeyPairInfo key, SecureRandom random)
    {
        var serialBytes = new byte[16];
        random.NextBytes(serialBytes);
        serialBytes[0] &= 0x7F; // keep the serial number positive

        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(new BigInteger(1, serialBytes));
        generator.SetIssuerDN(subject);
        generator.SetSubjectDN(subject);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(1));
        generator.SetPublicKey(key.PublicKey);

        return generator.Generate(new Asn1SignatureFactory(key.SignatureAlgorithm, key.PrivateKey, random));
    }
}
