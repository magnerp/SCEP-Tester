using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;

namespace ScepTester;

/// <summary>
/// The certificate and key that sign outgoing SCEP messages. For a first
/// enrollment this is a self-signed certificate; for renewal it's the
/// certificate being renewed. The CA encrypts its response to this
/// certificate's key, so the same key also decrypts the CertRep.
/// </summary>
public sealed record ScepSigner(X509Certificate Certificate, AsymmetricKeyParameter PrivateKey, string SignatureAlgorithm);

public static class ScepMessageBuilder
{
    /// <summary>
    /// Builds a SCEP pkiMessage (RFC 8894 section 3):
    ///   1. messageData is encrypted (CMS EnvelopedData) to the CA/RA certificate.
    ///   2. The envelope is signed (CMS SignedData) by the signer, with the SCEP
    ///      attributes (messageType, transactionID, senderNonce) as signed attributes.
    /// messageData is the CSR for PKCSReq/RenewalReq and IssuerAndSubject for CertPoll.
    /// </summary>
    public static byte[] Build(
        string messageType,
        byte[] messageData,
        ScepSigner signer,
        X509Certificate recipient,
        string transactionId,
        string? challengePassword,
        string contentEncryptionOid,
        SecureRandom random)
    {
        if (recipient.GetPublicKey() is not RsaKeyParameters)
        {
            throw new NotSupportedException(
                $"The CA/RA certificate ({recipient.SubjectDN}) doesn't have an RSA key. " +
                "Encrypting requests to a non-RSA CA/RA isn't supported.");
        }

        // Step 1: encrypt messageData to the CA/RA (pkcsPKIEnvelope).
        var envelopeGenerator = new CmsEnvelopedDataGenerator(random);
        envelopeGenerator.AddKeyTransRecipient(recipient);

        var envelope = envelopeGenerator.Generate(new CmsProcessableByteArray(messageData), new DerObjectIdentifier(contentEncryptionOid));
        var envelopeBytes = envelope.ContentInfo.GetEncoded();

        // Step 2: sign the envelope.
        var senderNonce = new byte[16];
        random.NextBytes(senderNonce);

        var signedAttributes = ScepAttributes.Build(messageType, transactionId, senderNonce, challengePassword);

        var signerInfo = new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(signedAttributes))
            .Build(new Asn1SignatureFactory(signer.SignatureAlgorithm, signer.PrivateKey, random), signer.Certificate);

        var generator = new CmsSignedDataGenerator(random);
        generator.AddSignerInfoGenerator(signerInfo);
        generator.AddCertificates(CollectionUtilities.CreateStore(new List<X509Certificate> { signer.Certificate }));

        return generator.Generate(new CmsProcessableByteArray(envelopeBytes), true).GetEncoded();
    }
}
