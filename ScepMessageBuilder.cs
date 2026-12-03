using CmsAttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Operators;

namespace ScepTester;

public class ScepMessageBuilder
{
    /// <summary>
    /// Builds a SCEP PKCSReq pkiMessage.
    ///
    /// Per RFC 8894, this is a two-layer CMS structure:
    ///   1. pkcsPKIEnvelope: the CSR encrypted (CmsEnvelopedData) to the CA/RA's
    ///      public key (obtained via GetCACert) - this is the recipientCert.
    ///   2. The encrypted envelope is then signed (CmsSignedData) using our own
    ///      key. Since we have no enrolled cert yet, we sign with a throwaway
    ///      self-signed certificate over the same key (signerCert) - this is
    ///      what identifies "us" to the RA and lets it verify our signature.
    /// </summary>
    /// <param name="csr">Raw DER-encoded PKCS#10 CSR.</param>
    /// <param name="privateKey">Private key matching both the CSR and signerCert.</param>
    /// <param name="signerCert">
    /// Our own self-signed identity certificate (same key/subject as the CSR).
    /// This signs the outer SignedData - NOT the CA's certificate.
    /// </param>
    /// <param name="recipientCert">
    /// The CA/RA's certificate (from GetCACert). The CSR is encrypted to this
    /// certificate's public key so only the CA/RA can read it.
    /// </param>
    public byte[] BuildPkcsReq(
        byte[] csr,
        AsymmetricKeyParameter privateKey,
        X509Certificate signerCert,
        X509Certificate recipientCert,
        string challengePassword,
        string transactionId)
    {
        // --- Step 1: encrypt the CSR to the CA/RA's public key (pkcsPKIEnvelope) ---
        var envelopeGenerator = new CmsEnvelopedDataGenerator();
        envelopeGenerator.AddKeyTransRecipient(recipientCert);

        var envelopedData = envelopeGenerator.Generate(
            new CmsProcessableByteArray(csr),
            CmsEnvelopedDataGenerator.Aes128Cbc);

        // Full DER-encoded ContentInfo of the EnvelopedData - this becomes the
        // eContent of the outer SignedData below.
        byte[] envelopeBytes = envelopedData.ContentInfo.GetEncoded();

        // --- Step 2: sign the envelope with our own (self-signed) identity ---
        var generator = new CmsSignedDataGenerator();

        var signer = new Asn1SignatureFactory("SHA256WITHRSA", privateKey);

        var certs = new List<X509Certificate> { signerCert };
        var store = Org.BouncyCastle.Utilities.Collections.CollectionUtilities.CreateStore(certs);

        generator.AddCertificates(store);

        var senderNonce = new byte[16];
        SecureRandom.GetInstance("SHA256PRNG").NextBytes(senderNonce);

        var signedAttrs = ScepAttributes.Build(
            transactionId,
            challengePassword,
            senderNonce);

        var signerInfoGen = new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(signedAttrs))
            .Build(signer, signerCert);

        generator.AddSignerInfoGenerator(signerInfoGen);

        var msg = new CmsProcessableByteArray(envelopeBytes);

        var signed = generator.Generate(msg, true);

        return signed.GetEncoded();
    }
}
