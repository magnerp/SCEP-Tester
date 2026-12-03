using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

namespace ScepTester.Tests;

public class CsrAndKeyTests
{
    private readonly SecureRandom _random = new();

    public static TheoryData<string> KeyTypes => new()
    {
        "RSA 2048", "RSA 3072", "EC P-256", "EC P-384", "EC P-521", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
    };

    private KeyPairInfo Generate(string description) => description switch
    {
        "RSA 2048" => KeyMaterial.GenerateRsa(2048, _random),
        "RSA 3072" => KeyMaterial.GenerateRsa(3072, _random),
        "EC P-256" => KeyMaterial.GenerateEc("P-256", _random),
        "EC P-384" => KeyMaterial.GenerateEc("P-384", _random),
        "EC P-521" => KeyMaterial.GenerateEc("P-521", _random),
        "ML-DSA-44" => KeyMaterial.GenerateMlDsa(44, _random),
        "ML-DSA-65" => KeyMaterial.GenerateMlDsa(65, _random),
        "ML-DSA-87" => KeyMaterial.GenerateMlDsa(87, _random),
        _ => throw new ArgumentException(description)
    };

    private static AttributePkcs? FindAttribute(Pkcs10CertificationRequest csr, DerObjectIdentifier oid)
    {
        foreach (var element in csr.GetCertificationRequestInfo().Attributes?.ToArray() ?? Array.Empty<Asn1Encodable>())
        {
            var attribute = AttributePkcs.GetInstance(element);
            if (attribute.AttrType.Equals(oid))
            {
                return attribute;
            }
        }

        return null;
    }

    /// <summary>
    /// Compares keys by their values: RSA and EC keys that went through .NET
    /// can come back with a different (equally valid) PKCS#8 encoding.
    /// </summary>
    private static void AssertSameKey(Org.BouncyCastle.Crypto.AsymmetricKeyParameter expected, Org.BouncyCastle.Crypto.AsymmetricKeyParameter actual)
    {
        switch (expected)
        {
            case Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters rsa:
                // Same modulus and public exponent, and the loaded key's signatures
                // verify with the original public key. The private exponent itself
                // isn't compared: Windows recalculates it on import (an equivalent
                // value for the same key).
                var actualRsa = Assert.IsType<Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters>(actual);
                Assert.Equal(rsa.Modulus, actualRsa.Modulus);
                Assert.Equal(rsa.PublicExponent, actualRsa.PublicExponent);

                var data = new byte[] { 1, 2, 3 };
                var signer = Org.BouncyCastle.Security.SignerUtilities.GetSigner("SHA256WITHRSA");
                signer.Init(true, actualRsa);
                signer.BlockUpdate(data, 0, data.Length);
                var signature = signer.GenerateSignature();

                var verifier = Org.BouncyCastle.Security.SignerUtilities.GetSigner("SHA256WITHRSA");
                verifier.Init(false, new Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent));
                verifier.BlockUpdate(data, 0, data.Length);
                Assert.True(verifier.VerifySignature(signature));
                break;

            case Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters ec:
                var actualEc = Assert.IsType<Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters>(actual);
                Assert.Equal(ec.D, actualEc.D);
                break;

            default:
                Assert.Equal(
                    PrivateKeyInfoFactory.CreatePrivateKeyInfo(expected).GetEncoded(),
                    PrivateKeyInfoFactory.CreatePrivateKeyInfo(actual).GetEncoded());
                break;
        }
    }

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void CsrAndSelfSignedCertificateVerifyForEveryKeyType(string keyType)
    {
        var key = Generate(keyType);
        Assert.Equal(keyType, key.Description);

        var subject = new X509Name(true, "CN=test.example");
        var csr = CsrBuilder.CreateCsr(subject, key, new List<GeneralName>(), "secret", _random);
        Assert.True(csr.Verify(), "CSR signature doesn't verify");

        var selfSigned = CsrBuilder.CreateSelfSigned(subject, key, _random);
        selfSigned.Verify(selfSigned.GetPublicKey()); // throws if invalid
    }

    [Fact]
    public void ChallengePasswordIsOneUtf8StringInOneSet()
    {
        // Regression test: an earlier version wrapped the value in a second SET,
        // which servers read as a password mismatch.
        var key = KeyMaterial.GenerateEc("P-256", _random);
        var csr = CsrBuilder.CreateCsr(new X509Name(true, "CN=a"), key, new List<GeneralName>(), "App@123*", _random);

        var attribute = FindAttribute(csr, PkcsObjectIdentifiers.Pkcs9AtChallengePassword);
        Assert.NotNull(attribute);
        var only = Assert.Single(attribute.AttrValues.ToArray());
        var value = Assert.IsType<DerUtf8String>(only);
        Assert.Equal("App@123*", value.GetString());
    }

    [Fact]
    public void NoChallengeAttributeWithoutAChallenge()
    {
        var key = KeyMaterial.GenerateEc("P-256", _random);
        var csr = CsrBuilder.CreateCsr(new X509Name(true, "CN=a"), key, new List<GeneralName>(), null, _random);

        Assert.Null(FindAttribute(csr, PkcsObjectIdentifiers.Pkcs9AtChallengePassword));
    }

    [Fact]
    public void DnsNamesGoIntoTheExtensionRequest()
    {
        var key = KeyMaterial.GenerateEc("P-256", _random);
        var sans = new List<GeneralName>
        {
            new(GeneralName.DnsName, "a.test"),
            new(GeneralName.DnsName, "b.test")
        };
        var csr = CsrBuilder.CreateCsr(new X509Name(true, "CN=a"), key, sans, null, _random);

        var attribute = FindAttribute(csr, PkcsObjectIdentifiers.Pkcs9AtExtensionRequest);
        Assert.NotNull(attribute);
        var extension = X509Extensions.GetInstance(attribute.AttrValues[0]).GetExtension(X509Extensions.SubjectAlternativeName);
        var names = GeneralNames.GetInstance(Asn1Object.FromByteArray(extension.Value.GetOctets())).GetNames();

        Assert.Equal(new[] { "a.test", "b.test" }, names.Select(n => n.Name.ToString()));
    }

    [Fact]
    public void SubjectIsEncodedCountryFirst()
    {
        // "CN=..,O=..,C=.." as typed should be encoded in the conventional
        // order (C first), the same way Windows tools encode it.
        var key = KeyMaterial.GenerateEc("P-256", _random);
        var certificate = CsrBuilder.CreateSelfSigned(new X509Name(true, "CN=host,O=Example,C=US"), key, _random);

        Assert.Equal(X509Name.C, certificate.SubjectDN.GetOidList()[0]);
        Assert.Equal(X509Name.CN, certificate.SubjectDN.GetOidList()[2]);
    }

    [Theory]
    [InlineData("RSA 2048", "SHA256WITHRSA")]
    [InlineData("EC P-256", "SHA256WITHECDSA")]
    [InlineData("EC P-384", "SHA384WITHECDSA")]
    [InlineData("EC P-521", "SHA512WITHECDSA")]
    [InlineData("ML-DSA-65", "ML-DSA-65")]
    public void ExistingCertificatesGetTheRightSignatureAlgorithm(string keyType, string expected)
    {
        var key = Generate(keyType);
        var certificate = CsrBuilder.CreateSelfSigned(new X509Name(true, "CN=a"), key, _random);

        var analyzed = KeyMaterial.FromCertificate(certificate, key.PrivateKey);

        Assert.Equal(expected, analyzed.SignatureAlgorithm);
        Assert.Equal(keyType, analyzed.Description);
    }

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void PemRoundTrip(string keyType)
    {
        var key = Generate(keyType);
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, KeyMaterial.PrivateKeyToPem(key.PrivateKey));
            var loaded = KeyMaterial.LoadPrivateKeyPem(path);

            AssertSameKey(key.PrivateKey, loaded);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void LegacyPkcs1PemKeysStillLoad()
    {
        // Older versions of the tool wrote "BEGIN RSA PRIVATE KEY" files.
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, rsa.ExportRSAPrivateKeyPem());
            Assert.True(KeyMaterial.IsRsa(KeyMaterial.LoadPrivateKeyPem(path)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void PfxRoundTrip(string keyType)
    {
        var key = Generate(keyType);
        var certificate = CsrBuilder.CreateSelfSigned(new X509Name(true, "CN=pfx"), key, _random);
        var path = Path.GetTempFileName();
        try
        {
            KeyMaterial.SavePfx(path, certificate, key.PrivateKey, "Pfx-Pass1", _random);
            var (loadedCertificate, loadedKey) = KeyMaterial.LoadPfx(path, "Pfx-Pass1");

            Assert.Equal(certificate.GetEncoded(), loadedCertificate.GetEncoded());
            AssertSameKey(key.PrivateKey, loadedKey);

            if (!keyType.StartsWith("ML-DSA", StringComparison.Ordinal))
            {
                // RSA and EC PFX files are written by .NET; .NET must read them back with the key.
                using var dotnet = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(path, "Pfx-Pass1");
                Assert.True(dotnet.HasPrivateKey);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }
}
