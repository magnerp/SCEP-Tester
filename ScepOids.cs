using Org.BouncyCastle.Asn1;

namespace ScepTester;

public static class ScepOids
{
    public static readonly DerObjectIdentifier Pkcs9ChallengePassword =
        new("1.2.840.113549.1.9.7");

    public static readonly DerObjectIdentifier ScepMessageType =
        new("2.16.840.1.113733.1.9.2");

    public static readonly DerObjectIdentifier ScepTransactionId =
        new("2.16.840.1.113733.1.9.7");

    public static readonly DerObjectIdentifier ScepSenderNonce =
        new("2.16.840.1.113733.1.9.5");

    public static readonly DerObjectIdentifier ScepRecipientNonce =
        new("2.16.840.1.113733.1.9.6");

    // pkiStatus: SUCCESS(0) / FAILURE(2) / PENDING(3)
    public static readonly DerObjectIdentifier ScepPkiStatus =
        new("2.16.840.1.113733.1.9.3");

    // failInfo: reason code when pkiStatus is FAILURE
    public static readonly DerObjectIdentifier ScepFailInfo =
        new("2.16.840.1.113733.1.9.4");

    // Human-readable failure text. Not part of the core SCEP RFC 8894 attribute
    // set - this is a vendor extension some RAs (AppViewX included) add as a
    // signed attribute to carry a readable explanation alongside failInfo.
    public static readonly DerObjectIdentifier ScepFailInfoText =
        new("1.3.6.1.5.5.7.24.1");
}

/// <summary>SCEP messageType values (RFC 8894 section 3.2.1.2).</summary>
public static class ScepMessageTypes
{
    public const string CertRep = "3";
    public const string RenewalReq = "17";
    public const string PkcsReq = "19";
    public const string CertPoll = "20";

    public static string Name(string messageType) => messageType switch
    {
        CertRep => "CertRep",
        RenewalReq => "RenewalReq",
        PkcsReq => "PKCSReq",
        CertPoll => "CertPoll",
        _ => $"messageType {messageType}"
    };
}
