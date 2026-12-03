using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;

namespace ScepTester;

public static class ScepAttributes
{
    /// <summary>
    /// The SCEP signed attributes for an outgoing pkiMessage. contentType,
    /// signingTime and messageDigest are added by BouncyCastle's signer.
    /// </summary>
    public static AttributeTable Build(
        string messageType,
        string transactionId,
        byte[] senderNonce,
        string? challengePassword)
    {
        var v = new Asn1EncodableVector();

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            ScepOids.ScepMessageType,
            new DerSet(new DerPrintableString(messageType))));

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            ScepOids.ScepTransactionId,
            new DerSet(new DerPrintableString(transactionId))));

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            ScepOids.ScepSenderNonce,
            new DerSet(new DerOctetString(senderNonce))));

        // The challenge password belongs in the CSR (see CryptoService). It is
        // also sent here, unencrypted but signed, because some servers read
        // this copy instead.
        if (!string.IsNullOrEmpty(challengePassword))
        {
            v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
                ScepOids.Pkcs9ChallengePassword,
                new DerSet(new DerUtf8String(challengePassword))));
        }

        return new AttributeTable(v);
    }
}
