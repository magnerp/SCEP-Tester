using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ScepTester;

/// <summary>
/// A key pair plus what's needed to use it: the signature algorithm name
/// BouncyCastle should sign with, and a short description for the console.
/// </summary>
public sealed record KeyPairInfo(
    AsymmetricKeyParameter PublicKey,
    AsymmetricKeyParameter PrivateKey,
    string SignatureAlgorithm,
    string Description);

/// <summary>
/// Everything key-related: generation for each supported key type, working out
/// how to sign with an existing key, and reading/writing keys and certificates
/// as PEM and PFX. All of it goes through BouncyCastle so RSA, EC and ML-DSA
/// share one code path (.NET 8 has no ML-DSA support).
/// </summary>
public static class KeyMaterial
{
    // NIST ML-DSA OIDs (FIPS 204 / RFC 9881).
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";
    private const string MlDsa87Oid = "2.16.840.1.101.3.4.3.19";

    public static KeyPairInfo Generate(CliOptions options, SecureRandom random) => options.KeyType switch
    {
        KeyType.Rsa => GenerateRsa(options.RsaKeySize, random),
        KeyType.Ec => GenerateEc(options.Curve, random),
        KeyType.MlDsa => GenerateMlDsa(options.MlDsaLevel, random),
        _ => throw new NotSupportedException($"Unsupported key type {options.KeyType}")
    };

    public static KeyPairInfo GenerateRsa(int bits, SecureRandom random)
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(65537), random, bits, 100));
        var pair = generator.GenerateKeyPair();

        return new KeyPairInfo(pair.Public, pair.Private, "SHA256WITHRSA", $"RSA {bits}");
    }

    public static KeyPairInfo GenerateEc(string curve, SecureRandom random)
    {
        var (curveOid, signatureAlgorithm) = curve switch
        {
            "P-256" => (X9ObjectIdentifiers.Prime256v1, "SHA256WITHECDSA"),
            "P-384" => (SecObjectIdentifiers.SecP384r1, "SHA384WITHECDSA"),
            "P-521" => (SecObjectIdentifiers.SecP521r1, "SHA512WITHECDSA"),
            _ => throw new NotSupportedException($"Unsupported curve {curve}")
        };

        // Generating from the named-curve OID (rather than explicit domain
        // parameters) makes the SubjectPublicKeyInfo carry the curve OID,
        // which is what CAs expect.
        var generator = new ECKeyPairGenerator("EC");
        generator.Init(new ECKeyGenerationParameters(curveOid, random));
        var pair = generator.GenerateKeyPair();

        return new KeyPairInfo(pair.Public, pair.Private, signatureAlgorithm, $"EC {curve}");
    }

    public static KeyPairInfo GenerateMlDsa(int level, SecureRandom random)
    {
        var parameters = level switch
        {
            44 => MLDsaParameters.ml_dsa_44,
            65 => MLDsaParameters.ml_dsa_65,
            87 => MLDsaParameters.ml_dsa_87,
            _ => throw new NotSupportedException($"Unsupported ML-DSA level {level}")
        };

        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(random, parameters));
        var pair = generator.GenerateKeyPair();

        var name = $"ML-DSA-{level}";
        return new KeyPairInfo(pair.Public, pair.Private, name, name);
    }

    /// <summary>
    /// Wraps an existing certificate's key pair (for renewal), working out the
    /// signature algorithm from the certificate's public key info.
    /// </summary>
    public static KeyPairInfo FromCertificate(X509Certificate certificate, AsymmetricKeyParameter privateKey)
    {
        var spki = certificate.CertificateStructure.SubjectPublicKeyInfo;
        var (signatureAlgorithm, description) = Analyze(spki);
        return new KeyPairInfo(certificate.GetPublicKey(), privateKey, signatureAlgorithm, description);
    }

    private static (string SignatureAlgorithm, string Description) Analyze(SubjectPublicKeyInfo spki)
    {
        var algorithmOid = spki.Algorithm.Algorithm.Id;

        if (algorithmOid == PkcsObjectIdentifiers.RsaEncryption.Id)
        {
            var bits = RsaPublicKeyStructure.GetInstance(spki.ParsePublicKey()).Modulus.BitLength;
            return ("SHA256WITHRSA", $"RSA {bits}");
        }

        if (algorithmOid == X9ObjectIdentifiers.IdECPublicKey.Id)
        {
            // The parameters are an X9.62 CHOICE; for a named curve it holds the
            // curve OID. A freshly built certificate keeps the CHOICE wrapper, one
            // parsed from bytes doesn't, so unwrap before looking for the OID.
            var curveOid = (spki.Algorithm.Parameters?.ToAsn1Object() as DerObjectIdentifier)?.Id;

            if (curveOid == SecObjectIdentifiers.SecP384r1.Id)
                return ("SHA384WITHECDSA", "EC P-384");
            if (curveOid == SecObjectIdentifiers.SecP521r1.Id)
                return ("SHA512WITHECDSA", "EC P-521");
            if (curveOid == X9ObjectIdentifiers.Prime256v1.Id)
                return ("SHA256WITHECDSA", "EC P-256");

            return ("SHA256WITHECDSA", $"EC ({curveOid ?? "explicit curve parameters"})");
        }

        return algorithmOid switch
        {
            MlDsa44Oid => ("ML-DSA-44", "ML-DSA-44"),
            MlDsa65Oid => ("ML-DSA-65", "ML-DSA-65"),
            MlDsa87Oid => ("ML-DSA-87", "ML-DSA-87"),
            _ => throw new NotSupportedException($"Unsupported public key algorithm {algorithmOid}")
        };
    }

    /// <summary>True for keys that can decrypt a key-transport (RSA) envelope.</summary>
    public static bool IsRsa(AsymmetricKeyParameter key) => key is RsaKeyParameters;

    /// <summary>True for keys that can decrypt a key-agreement (ECDH) envelope.</summary>
    public static bool IsEc(AsymmetricKeyParameter key) => key is ECKeyParameters;

    /// <summary>DER-encoded SubjectPublicKeyInfo, used to match the issued certificate.</summary>
    public static byte[] SubjectPublicKeyInfoBytes(AsymmetricKeyParameter publicKey) =>
        SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey).GetDerEncoded();

    // ---- PEM / file I/O ----------------------------------------------------

    /// <summary>Private key as unencrypted PKCS#8 PEM ("BEGIN PRIVATE KEY").</summary>
    public static string PrivateKeyToPem(AsymmetricKeyParameter privateKey) =>
        ToPem("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetEncoded());

    public static string CertificateToPem(X509Certificate certificate) =>
        ToPem("CERTIFICATE", certificate.GetEncoded());

    private static string ToPem(string label, byte[] der)
    {
        var base64 = Convert.ToBase64String(der);
        var builder = new System.Text.StringBuilder();
        builder.Append("-----BEGIN ").Append(label).Append("-----\n");

        for (var offset = 0; offset < base64.Length; offset += 64)
        {
            builder.Append(base64, offset, Math.Min(64, base64.Length - offset)).Append('\n');
        }

        builder.Append("-----END ").Append(label).Append("-----\n");
        return builder.ToString();
    }

    /// <summary>Reads a PEM or DER certificate file.</summary>
    public static X509Certificate LoadCertificate(string path)
    {
        var certificate = new X509CertificateParser().ReadCertificate(File.ReadAllBytes(path));
        return certificate ?? throw new InvalidDataException($"No certificate found in {path}");
    }

    /// <summary>
    /// Reads an unencrypted PEM private key: PKCS#8 ("PRIVATE KEY"), PKCS#1
    /// ("RSA PRIVATE KEY", what older versions of this tool wrote) or SEC1
    /// ("EC PRIVATE KEY").
    /// </summary>
    public static AsymmetricKeyParameter LoadPrivateKeyPem(string path)
    {
        object? pemObject;
        try
        {
            using var reader = File.OpenText(path);
            pemObject = new PemReader(reader).ReadObject();
        }
        catch (Exception ex) when (ex is not FileNotFoundException and not DirectoryNotFoundException)
        {
            throw new InvalidDataException(
                $"Couldn't read a private key from {path}: {ex.Message}. " +
                "Encrypted PEM keys aren't supported; use a PFX with --renew-password instead.", ex);
        }

        return pemObject switch
        {
            AsymmetricCipherKeyPair pair => pair.Private,
            AsymmetricKeyParameter key when key.IsPrivate => key,
            null => throw new InvalidDataException($"No PEM data found in {path}"),
            _ => throw new InvalidDataException($"{path} doesn't contain a private key")
        };
    }

    /// <summary>Reads the first certificate + private key entry from a PFX/PKCS#12 file.</summary>
    public static (X509Certificate Certificate, AsymmetricKeyParameter PrivateKey) LoadPfx(string path, string password)
    {
        var store = new Pkcs12StoreBuilder().Build();
        using (var stream = File.OpenRead(path))
        {
            store.Load(stream, password.ToCharArray());
        }

        foreach (var alias in store.Aliases)
        {
            if (!store.IsKeyEntry(alias))
            {
                continue;
            }

            var certificateEntry = store.GetCertificate(alias)
                ?? throw new InvalidDataException($"{path}: key entry '{alias}' has no certificate");

            return (certificateEntry.Certificate, store.GetKey(alias).Key);
        }

        throw new InvalidDataException($"{path} doesn't contain a private key");
    }

    /// <summary>
    /// Saves the certificate and private key as a password-protected PFX.
    /// RSA and EC keys go through .NET so the file imports cleanly into the
    /// Windows certificate store; ML-DSA keys (which .NET 8 can't handle) are
    /// written with BouncyCastle's PKCS#12 implementation instead.
    /// </summary>
    public static void SavePfx(string path, X509Certificate certificate, AsymmetricKeyParameter privateKey, string password, SecureRandom random)
    {
        var pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetEncoded();

        if (privateKey is RsaKeyParameters or ECPrivateKeyParameters)
        {
            using var publicOnly = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(certificate.GetEncoded());
            System.Security.Cryptography.X509Certificates.X509Certificate2 withKey;

            if (privateKey is RsaKeyParameters)
            {
                using var rsa = System.Security.Cryptography.RSA.Create();
                rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                withKey = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.CopyWithPrivateKey(publicOnly, rsa);
            }
            else
            {
                using var ecdsa = System.Security.Cryptography.ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                withKey = System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions.CopyWithPrivateKey(publicOnly, ecdsa);
            }

            using (withKey)
            {
                File.WriteAllBytes(path,
                    withKey.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, password));
            }

            return;
        }

        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry("scep", new AsymmetricKeyEntry(privateKey), new[] { new X509CertificateEntry(certificate) });

        using var output = File.Create(path);
        store.Save(output, password.ToCharArray(), random);
    }
}
