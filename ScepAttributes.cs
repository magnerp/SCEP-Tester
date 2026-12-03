using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;

namespace ScepTester;

public static class ScepAttributes
{
    public static AttributeTable Build(
        string transactionId,
        string challengePassword,
        byte[] senderNonce)
    {
        var v = new Asn1EncodableVector();

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            PkcsObjectIdentifiers.Pkcs9AtChallengePassword,
            new DerSet(new DerUtf8String(challengePassword))));

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            new DerObjectIdentifier("2.16.840.1.113733.1.9.7"),
            new DerSet(new DerPrintableString(transactionId))));

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            new DerObjectIdentifier("2.16.840.1.113733.1.9.5"),
            new DerSet(new DerOctetString(senderNonce))));

        v.Add(new Org.BouncyCastle.Asn1.Cms.Attribute(
            new DerObjectIdentifier("2.16.840.1.113733.1.9.2"),
            new DerSet(new DerPrintableString("19"))));

        return new AttributeTable(v);
    }
}