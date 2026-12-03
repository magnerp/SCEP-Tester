# Windows SCEP Tester

A command-line client for testing certificate enrollment against a SCEP server
(RFC 8894). It can request a new certificate, renew an existing one, and poll
the CA while a request waits for approval. It either saves the issued
certificate or tells you why the server refused it.

Built with .NET 8 and BouncyCastle.

## What it does

1. Reads the server's capabilities (`GetCACaps`) and CA/RA certificate(s) (`GetCACert`).
2. Generates a key (RSA of any common size, EC, or ML-DSA) and a PKCS#10 CSR
   with the subject, any DNS SANs, and the challenge password as a CSR attribute.
3. Signs the request with:
   - a temporary self-signed certificate over the new key (first enrollment), or
   - a separate throwaway RSA key (`--rsa-transport`, needed for ML-DSA), or
   - the certificate being renewed (`--renew`).
4. Encrypts the CSR to the CA/RA certificate (AES-128-CBC, or Triple DES if the
   server doesn't list AES), signs it and posts it as a `PKCSReq` or `RenewalReq`.
5. If the CA answers `PENDING`, sends `CertPoll` requests until the certificate
   is issued, rejected, or the poll timeout passes.
6. Parses the `CertRep`:
   - on success, decrypts it and saves the issued certificate and its key;
   - on failure, prints `pkiStatus`, the decoded `failInfo` and any reason
     text the server included.

## Building

Requires the .NET 8 SDK.

Run from source:

```
dotnet run -- --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge "secret"
```

Single self-contained `.exe` (no .NET install needed on the target machine):

```
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

The output is `bin\Release\net8.0\win-x64\publish\ScepTester.exe`. If you get a
small exe with many DLLs next to it, delete `bin` and `obj` and publish again.

### Linux

The tool also runs on Linux. Build it on any machine with the .NET 8 SDK
(including Windows) by changing the target:

```
dotnet publish -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

| Target | For |
|---|---|
| `linux-x64` | Most x64 distributions (glibc based: Ubuntu, Debian, RHEL, Fedora, ...) |
| `linux-arm64` | ARM64 machines |
| `linux-musl-x64` | Alpine Linux |

Copy `bin/Release/net8.0/linux-x64/publish/ScepTester` to the Linux machine
and run it:

```
chmod +x ScepTester
./ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge "secret"
```

Alternatively, install the .NET 8 SDK on the Linux machine and use
`dotnet run -- ...` from the repository folder.

Differences from Windows:

- **Trusting an internal CA:** add its root certificate to the Linux trust
  store instead of the Windows one, so `--insecure` isn't needed. On
  Debian/Ubuntu, copy it (PEM, with a `.crt` extension) to
  `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`.
  On RHEL/Fedora, copy it to `/etc/pki/ca-trust/source/anchors/` and run
  `sudo update-ca-trust`.
- **Paths** use `/`, e.g. `scep-20261203-142200-test.local/messages/03-CSR.der`.
- **No ICU needed:** the project builds with invariant globalization, so it
  doesn't need the `libicu` library that minimal distributions and containers
  often lack.
- **PFX files** from `--pfx` are written through OpenSSL on Linux and work the
  same way.

## Usage

```
ScepTester.exe --url <url>                                Show the server's GetCACaps
ScepTester.exe --url <url> --enroll --subject <dn> [...]  Enroll for a new certificate
ScepTester.exe --url <url> --renew <cert> [...]           Renew an existing certificate
ScepTester.exe --help                                     List all options
```

### General options

| Option | Description |
|---|---|
| `--url <url>` | SCEP endpoint. Required. |
| `--enroll` | Request a new certificate. Without it (and without `--renew`), the tool only prints `GetCACaps`. |
| `--subject <dn>` | Subject, e.g. `"CN=host.example.com,O=Example,C=US"`. Required for new enrollments. |
| `--dns <name>` | DNS Subject Alternative Name. Repeat it for several names. |
| `--challenge <password>` | SCEP challenge password. |
| `--pfx <password>` | Save the result as a password-protected `issued.pfx` instead of `issued.cer` plus an unencrypted `issued.key`. |
| `--insecure` | Skip TLS certificate validation. For diagnosing connection problems only. |
| `--out <folder>` | Where to create the per-request output folder. Default: the current folder. |
| `--verbose` | Extra debug output, including the challenge password's bytes and full error details. |

### Key options

The default is RSA 2048.

| Option | Description |
|---|---|
| `--key-type <type>` | `rsa`, `ec` or `ml-dsa`. |
| `--key-size <bits>` | RSA key size, e.g. `2048`, `3072`, `4096`. Any multiple of 8 from 1024 to 16384 is accepted; below 2048 you'll get a warning. |
| `--curve <curve>` | EC curve: `P-256` (default), `P-384` or `P-521`. Signed with SHA-256, SHA-384 or SHA-512 to match. |
| `--ml-dsa-level <n>` | ML-DSA parameter set: `44`, `65` (default) or `87`. |
| `--rsa-transport` | Sign the request with a separate throwaway RSA 2048 key instead of the new key. |

**EC keys.** By default the request is signed with the EC key, so the CA has
to accept ECDSA signatures and encrypt its response with ECDH. Many SCEP
servers only handle RSA here. If yours fails with an EC key, add
`--rsa-transport`: the CSR still contains (and is signed by) the EC key, but
the SCEP envelope uses RSA.

**ML-DSA keys.** ML-DSA can only sign, not decrypt, so `--rsa-transport` is
switched on automatically for new ML-DSA enrollments. Very few SCEP servers
support ML-DSA yet, so expect most to reject these requests.

### Renewal

`--renew` sends a `RenewalReq` signed by the certificate being renewed, as
RFC 8894 describes. The CA encrypts its response to that certificate's key.

| Option | Description |
|---|---|
| `--renew <file>` | The certificate to renew: PEM or DER, or a `.pfx`/`.p12` containing the certificate and key. |
| `--renew-key <file>` | The certificate's unencrypted PEM private key. Not needed with a PFX. |
| `--renew-password <pw>` | The PFX password. |
| `--reuse-key` | Keep the existing key instead of generating a new one (RFC 8894 recommends a new key). |

The subject and DNS names default to the existing certificate's; `--subject`
and `--dns` override them. A new key follows the key options above, so you can
also move to a different key type or size while renewing. The challenge
password is optional for renewal.

The tool's own output works as renewal input:

```
ScepTester.exe --url "https://scep.example.com/scep" --renew scep-20261203-142200-test.local\issued.cer --renew-key scep-20261203-142200-test.local\issued.key
ScepTester.exe --url "https://scep.example.com/scep" --renew scep-20261203-142200-test.local\issued.pfx --renew-password "PfxPassword1" --pfx "NewPfxPassword1"
```

The server must support renewal. It should list `Renewal` in `GetCACaps`; the
tool warns you if it doesn't.

### Polling

When the CA answers `PENDING` (for example, the request needs manual
approval), the tool polls with the same transaction ID and signing
certificate until the CA issues or rejects the certificate.

| Option | Description |
|---|---|
| `--poll-interval <secs>` | Time between polls. Default 30. |
| `--poll-timeout <secs>` | Stop polling after this long. Default 600 (10 minutes). |
| `--poll-method <method>` | `certpoll` (default) sends RFC 8894 `CertPoll` messages. `resend` re-sends the original `PKCSReq`/`RenewalReq` (same CSR and transaction ID) instead. |
| `--no-poll` | Don't poll; report `PENDING` and exit. |

`resend` is a workaround for servers whose `CertPoll` handling is broken.
RFC 8894 only describes polling with `CertPoll`, so whether a server treats a
re-sent request as a status check depends on the server.

#### AppViewX: polling isn't supported

Neither polling method works with AppViewX at the moment:

- `certpoll`: AppViewX answers `CertPoll` with a FAILURE whose reason is a Java
  `ClassCastException` (`CertPollRequest cannot be cast to
  CertCreationRequest`). The request itself stays pending on the server.
- `resend`: AppViewX treats every re-sent request as a new one, so each poll
  creates another pending request (duplicates you then have to clean up).

AppViewX holds the first request open for about a minute before answering
`PENDING`. If the request is approved within that window, the certificate
comes back directly. So with AppViewX, use `--no-poll`, approve the request in
AppViewX while the tool is waiting, and if it still ends up `PENDING`,
download the certificate from the AppViewX console. The tool doesn't save the
private key of a request that stays pending, so a certificate downloaded later
can't be paired with a key from this tool.

Polling only happens while the tool is running. The keys exist only in memory,
so you can't resume polling from a later run. If approval may take a long
time, use a longer `--poll-timeout`.

### Examples

```
ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --dns test-scep.local --challenge "secret" --pfx "PfxPassword1"

ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge "secret" --key-size 4096

ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge "secret" --key-type ec --curve P-384 --rsa-transport

ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge "secret" --poll-interval 60 --poll-timeout 3600
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Certificate issued (or `GetCACaps` printed). |
| 1 | Error: bad options, connection or HTTP failure, unreadable response. |
| 2 | The CA rejected the request (`FAILURE`). |
| 3 | Still pending when polling stopped. |

## Output files

Each enrollment or renewal gets its own folder, named
`scep-<date>-<time>-<CN>` (in the current folder, or under `--out`). The
folder itself only holds the result; everything else from the exchange is in
its `messages` subfolder, numbered in the order it happened:

```
scep-20261203-142200-test-scep-new.local\
    issued.cer                      issued certificate (PEM), on success
    issued.key                      private key, on success without --pfx
    issued.pfx                      certificate + key, on success with --pfx
    messages\
        01-GetCACaps.txt            server capabilities
        02-GetCACert.der            CA/RA certificate(s) as returned
        03-CSR.der                  the CSR, before encryption
        04-PKCSReq.der              request sent (RenewalReq.der when renewing)
        05-CertRep-PENDING.der      response, named by its status
        06-CertPoll.der             poll sent (PKCSReq-resend.der with --poll-method resend)
        07-CertRep-SUCCESS.der
```

Responses are named `CertRep-SUCCESS`, `-FAILURE`, `-PENDING`, `-EMPTY` or
`-DECRYPT_FAILED`; a response that couldn't be parsed at all keeps the plain
name `CertRep.der`.

`issued.key` is unencrypted PKCS#8 PEM (`BEGIN PRIVATE KEY`). Delete it when
you are done testing, or use `--pfx`. The `.gitignore` keeps these folders out
of the repository.

RSA and EC PFX files are written by .NET and import normally into the Windows
certificate store. ML-DSA PFX files are written by BouncyCastle; Windows can't
import ML-DSA keys yet, but other tools can read them.

The `.der` files can be inspected with OpenSSL:

```
openssl asn1parse -inform DER -in messages\05-CertRep-PENDING.der
openssl req -inform DER -in messages\03-CSR.der -noout -text
```

## Troubleshooting

- **TLS/SSL error on connect**: the server certificate is probably issued by
  an internal CA your machine doesn't trust. Import that root CA into the
  Windows trusted root store. `--insecure` confirms the cause but is not a fix.
- **HTTP error (e.g. 500)**: the tool prints the status code and the body the
  server returned.
- **`CA/RA returned FAILURE`**: read the `Reason given by server` line; it
  usually names the problem directly (for example a challenge password
  mismatch).
- **FAILURE while polling, with a Java exception in the reason**: the server's
  `CertPoll` handling is broken. The request may still be pending on the
  server; approve it there. On AppViewX, see
  [AppViewX: polling isn't supported](#appviewx-polling-isnt-supported) - don't
  use `--poll-method resend` there.
- **`The CA reported success, but its response couldn't be decrypted`**: the
  server encrypted its response in a way the signing key can't open. With an EC
  key, retry with `--rsa-transport`.

## Notes and limitations

- The challenge password is sent inside the encrypted CSR and also as a signed,
  unencrypted attribute on the outer message, because some servers read that
  copy. TLS still protects it in transit.
- `--verbose` prints the challenge password's length and bytes, which helps
  catch hidden characters but puts the password in your console history.
- Requests can only be encrypted to an RSA CA/RA certificate.
- If the CA encrypts its response with the challenge password
  (`PasswordRecipientInfo`) rather than to the signing key, the tool can't
  decrypt it.
- Encrypted PEM keys aren't supported as renewal input; use a PFX instead.
- Requests are sent with HTTP POST only.
