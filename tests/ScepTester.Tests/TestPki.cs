using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;

namespace ScepTester.Tests;

/// <summary>
/// A tiny CA + RA for tests: issues certificates and plays the SCEP server
/// side (opening requests, building CertRep responses) entirely in memory.
/// </summary>
internal sealed class TestPki
{
    private long _serial;

    public SecureRandom Random { get; } = new();
    public KeyPairInfo CaKey { get; }
    public X509Certificate CaCertificate { get; }
    public KeyPairInfo RaKey { get; }
    public X509Certificate RaCertificate { get; }

    public TestPki()
    {
        CaKey = KeyMaterial.GenerateRsa(2048, Random);
        var caName = new X509Name("CN=Test CA");
        CaCertificate = Issue(caName, caName, CaKey.PublicKey, isCa: true, KeyUsage.KeyCertSign | KeyUsage.CrlSign);

        RaKey = KeyMaterial.GenerateRsa(2048, Random);
        RaCertificate = Issue(new X509Name("CN=Test RA"), RaKey.PublicKey, isCa: false, KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment);
    }

    /// <summary>Issues a certificate signed by the test CA.</summary>
    public X509Certificate Issue(X509Name subject, AsymmetricKeyParameter publicKey, bool isCa = false, int keyUsage = KeyUsage.DigitalSignature) =>
        Issue(subject, CaCertificate.SubjectDN, publicKey, isCa, keyUsage);

    private X509Certificate Issue(X509Name subject, X509Name issuer, AsymmetricKeyParameter publicKey, bool isCa, int keyUsage)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(Interlocked.Increment(ref _serial) + 1000));
        generator.SetIssuerDN(issuer);
        generator.SetSubjectDN(subject);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetPublicKey(publicKey);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(isCa));
        generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(keyUsage));

        return generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", CaKey.PrivateKey, Random));
    }

    /// <summary>A PKCS#7 certs-only bundle, as returned by GetCACert or inside a CertRep.</summary>
    public static byte[] CertsOnly(params X509Certificate[] certificates)
    {
        var generator = new CmsSignedDataGenerator();
        generator.AddCertificates(CollectionUtilities.CreateStore(certificates.ToList()));
        return generator.Generate(new CmsProcessableByteArray(Array.Empty<byte>()), false).GetEncoded();
    }

    /// <summary>What the server sees in a request after verifying and decrypting it.</summary>
    public sealed record OpenedRequest(
        string MessageType,
        string TransactionId,
        string? OuterChallenge,
        byte[] SenderNonce,
        byte[] MessageData,
        X509Certificate SignerCertificate);

    /// <summary>Verifies the request's signature and decrypts it with the RA key, as a server would.</summary>
    public OpenedRequest Open(byte[] pkiMessage)
    {
        var signed = new CmsSignedData(pkiMessage);
        var signer = signed.GetSignerInfos().GetSigners().Single();
        var signerCertificate = signed.GetCertificates().EnumerateMatches(signer.SignerID).Single();
        Assert.True(signer.Verify(signerCertificate), "request signature doesn't verify");

        var attributes = signer.SignedAttributes;
        string? Text(DerObjectIdentifier oid) =>
            attributes[oid]?.AttrValues[0] is IAsn1String text ? text.GetString() : null;

        var senderNonce = ((Asn1OctetString)attributes[ScepOids.ScepSenderNonce].AttrValues[0]).GetOctets();

        byte[] envelopeBytes;
        using (var stream = new MemoryStream())
        {
            signed.SignedContent.Write(stream);
            envelopeBytes = stream.ToArray();
        }

        var recipient = new CmsEnvelopedData(envelopeBytes).GetRecipientInfos().GetRecipients().Single();
        var messageData = recipient.GetContent(RaKey.PrivateKey);

        return new OpenedRequest(
            Text(ScepOids.ScepMessageType)!,
            Text(ScepOids.ScepTransactionId)!,
            Text(ScepOids.Pkcs9ChallengePassword),
            senderNonce,
            messageData,
            signerCertificate);
    }

    /// <summary>
    /// Builds a CertRep signed by the RA. For SUCCESS the certificates are put
    /// in a certs-only SignedData and encrypted to <paramref name="requester"/>:
    /// key transport for an RSA key, ECDH key agreement for an EC key.
    /// </summary>
    public byte[] CertRep(
        string pkiStatus,
        X509Certificate requester,
        string transactionId,
        byte[] recipientNonce,
        X509Certificate[]? certificates = null,
        string? failInfo = null,
        string? failInfoText = null,
        string contentEncryptionOid = "2.16.840.1.101.3.4.1.2") // AES-128-CBC
    {
        var content = Array.Empty<byte>();
        var encapsulate = false;

        if (pkiStatus == "0")
        {
            var envelopeGenerator = new CmsEnvelopedDataGenerator(Random);
            if (requester.GetPublicKey() is ECPublicKeyParameters requesterKey)
            {
                var ephemeralGenerator = new ECKeyPairGenerator();
                ephemeralGenerator.Init(new ECKeyGenerationParameters(requesterKey.Parameters, Random));
                var ephemeral = ephemeralGenerator.GenerateKeyPair();
                envelopeGenerator.AddKeyAgreementRecipient(
                    CmsEnvelopedGenerator.ECDHSha1Kdf, ephemeral.Private, ephemeral.Public, requester, CmsEnvelopedGenerator.Aes128Wrap);
            }
            else
            {
                envelopeGenerator.AddKeyTransRecipient(requester);
            }

            content = envelopeGenerator
                .Generate(new CmsProcessableByteArray(CertsOnly(certificates ?? Array.Empty<X509Certificate>())), new DerObjectIdentifier(contentEncryptionOid))
                .GetEncoded();
            encapsulate = true;
        }

        var senderNonce = new byte[16];
        Random.NextBytes(senderNonce);

        var v = new Asn1EncodableVector();
        v.Add(Attribute(ScepOids.ScepMessageType, new DerPrintableString(ScepMessageTypes.CertRep)));
        v.Add(Attribute(ScepOids.ScepPkiStatus, new DerPrintableString(pkiStatus)));
        v.Add(Attribute(ScepOids.ScepTransactionId, new DerPrintableString(transactionId)));
        v.Add(Attribute(ScepOids.ScepSenderNonce, new DerOctetString(senderNonce)));
        v.Add(Attribute(new DerObjectIdentifier("2.16.840.1.113733.1.9.6"), new DerOctetString(recipientNonce))); // recipientNonce

        if (failInfo != null)
            v.Add(Attribute(ScepOids.ScepFailInfo, new DerPrintableString(failInfo)));
        if (failInfoText != null)
            v.Add(Attribute(ScepOids.ScepFailInfoText, new DerUtf8String(failInfoText)));

        var signerInfo = new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new Org.BouncyCastle.Asn1.Cms.AttributeTable(v)))
            .Build(new Asn1SignatureFactory("SHA256WITHRSA", RaKey.PrivateKey, Random), RaCertificate);

        var generator = new CmsSignedDataGenerator(Random);
        generator.AddSignerInfoGenerator(signerInfo);
        generator.AddCertificates(CollectionUtilities.CreateStore(new List<X509Certificate> { RaCertificate }));

        return generator.Generate(new CmsProcessableByteArray(content), encapsulate).GetEncoded();
    }

    private static Org.BouncyCastle.Asn1.Cms.Attribute Attribute(DerObjectIdentifier oid, Asn1Encodable value) =>
        new(oid, new DerSet(value));
}
