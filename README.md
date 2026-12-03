# SCEP Tester

[![Build and test](https://github.com/magnerp/SCEP-Tester/actions/workflows/build.yml/badge.svg)](https://github.com/magnerp/SCEP-Tester/actions/workflows/build.yml)

A command-line client for testing certificate enrollment against a SCEP server
(RFC 8894). It can request a new certificate, renew an existing one, and poll
the CA while a request waits for approval. It either saves the issued
certificate or tells you why the server refused it.

Built with .NET 10 and BouncyCastle. Runs on Windows and Linux.

This is a **lab and troubleshooting tool**, not a production enrollment client.
See [Notes and limitations](#notes-and-limitations).

### Feature status

| Feature | Status |
|---|---|
| Enrollment with RSA keys (`PKCSReq`) | Tested against a real SCEP server |
| Renewal (`RenewalReq`) | Tested against a real SCEP server |
| EC keys | Experimental: covered by unit tests, not yet tested against a real server |
| ML-DSA keys | Experimental: covered by unit tests, not yet tested against a real server |
| Polling with `CertPoll` until the certificate is issued | Experimental: not yet tested against a server where polling works |
| Linux | Experimental: built and unit-tested in CI, not yet tested against a real server |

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
5. If the CA answers `PENDING`, polls until the certificate is issued, rejected,
   or the poll timeout passes.
6. Parses the `CertRep`:
   - on success, decrypts it and saves the issued certificate and its key;
   - on failure, prints `pkiStatus`, the decoded `failInfo` and any reason
     text the server included.

## Getting it

Download the latest release from the
[Releases page](https://github.com/magnerp/SCEP-Tester/releases/latest):

| File | Contents |
|---|---|
| `ScepTester-win-x64.zip` | `ScepTester.exe` for 64-bit Windows |
| `ScepTester-linux-x64.tar.gz` | `ScepTester` for 64-bit Linux |
| `SHA256SUMS.txt` | Checksums to verify the downloads |

Both are single self-contained files: no .NET installation needed. On
Windows, check a download with `Get-FileHash ScepTester-win-x64.zip`; on
Linux, run `sha256sum -c SHA256SUMS.txt --ignore-missing`. `ScepTester --version`
shows which release you have.

Or build it yourself; you need the .NET 10 SDK.

Run from source:

```
dotnet run --project src/ScepTester -- --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge prompt
```

Single self-contained `.exe` (no .NET install needed on the target machine):

```
dotnet publish src/ScepTester -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

The output is `src\ScepTester\bin\Release\net10.0\win-x64\publish\ScepTester.exe`.
If you get a small exe with many DLLs next to it, delete the `bin` and `obj`
folders and publish again.

### Linux

Build for Linux on any machine with the .NET 10 SDK (including Windows) by
changing the target:

```
dotnet publish src/ScepTester -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

| Target | For |
|---|---|
| `linux-x64` | Most x64 distributions (glibc based: Ubuntu, Debian, RHEL, Fedora, ...) |
| `linux-arm64` | ARM64 machines |
| `linux-musl-x64` | Alpine Linux |

Copy `src/ScepTester/bin/Release/net10.0/linux-x64/publish/ScepTester` to the
Linux machine and run it:

```
chmod +x ScepTester
./ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge prompt
```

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
ScepTester --url <url>                                Show the server's GetCACaps
ScepTester --url <url> --enroll --subject <dn> [...]  Enroll for a new certificate
ScepTester --url <url> --renew <cert> [...]           Renew an existing certificate
ScepTester --help                                     List all options
```

### General options

| Option | Description |
|---|---|
| `--url <url>` | SCEP endpoint. Required. |
| `--enroll` | Request a new certificate. Without it (and without `--renew`), the tool only prints `GetCACaps`. |
| `--subject <dn>` | Subject, e.g. `"CN=host.example.com,O=Example,C=US"`. Required for new enrollments. |
| `--dns <name>` | DNS Subject Alternative Name. Repeat it for several names. |
| `--challenge <secret>` | SCEP challenge password. See [Passwords and other secrets](#passwords-and-other-secrets). |
| `--outer-challenge` | Also send the challenge password as an unencrypted signed attribute. Off by default; see below. |
| `--pfx <secret>` | Save the result as a password-protected `issued.pfx` instead of `issued.cer` plus an unencrypted `issued.key`. |
| `--insecure` | Skip TLS certificate validation. For diagnosing connection problems only. |
| `--http-timeout <secs>` | How long to wait for each server response. Default 100. |
| `--out <folder>` | Where to create the per-request output folder. Default: the current folder. |
| `--verbose` | Extra debug output, including the challenge password's bytes and full error details. |
| `--version` | Show the version. |

### Passwords and other secrets

`--challenge`, `--pfx` and `--renew-password` take a secret. Each accepts:

| Value | Meaning |
|---|---|
| `env:NAME` | Read it from environment variable `NAME`. **Recommended.** |
| `prompt` | Ask for it when the tool runs, without echoing it. Piped input works too. |
| `literal:TEXT` | Use `TEXT` as is; only needed if the password itself starts with `env:` or is `prompt`. |
| anything else | Use the value as given. Supported, but the password then ends up in your shell history and is visible in process lists. |

Windows (PowerShell):

```
$env:SCEP_CHALLENGE = Read-Host -MaskInput "Challenge"
.\ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge env:SCEP_CHALLENGE
```

Linux:

```
read -rs SCEP_CHALLENGE && export SCEP_CHALLENGE
./ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge env:SCEP_CHALLENGE
```

**`--outer-challenge`.** The challenge password always goes inside the CSR,
which is encrypted to the CA/RA, as RFC 8894 intends. Some servers instead
read a copy from the request's signed attributes, which are **not encrypted**:
anyone who can see the request can read it, and SCEP often runs over plain
HTTP. So the tool only sends that copy with `--outer-challenge`. Use it if a
server reports a challenge password mismatch even though the password is right.

### Key options

The default is RSA 2048.

| Option | Description |
|---|---|
| `--key-type <type>` | `rsa`, `ec` or `ml-dsa`. |
| `--key-size <bits>` | RSA key size, e.g. `2048`, `3072`, `4096`. Any multiple of 8 from 1024 to 16384 is accepted; below 2048 you'll get a warning. |
| `--curve <curve>` | EC curve: `P-256` (default), `P-384` or `P-521`. Signed with SHA-256, SHA-384 or SHA-512 to match. |
| `--ml-dsa-level <n>` | ML-DSA parameter set: `44`, `65` (default) or `87`. |
| `--rsa-transport` | Sign the request with a separate throwaway RSA 2048 key instead of the new key. |

**EC keys (experimental).** By default the request is signed with the EC key,
so the CA has to accept ECDSA signatures and encrypt its response with ECDH.
Many SCEP servers only handle RSA here. If yours fails with an EC key, add
`--rsa-transport`: the CSR still contains (and is signed by) the EC key, but
the SCEP envelope uses RSA.

**ML-DSA keys (experimental).** ML-DSA can only sign, not decrypt, so
`--rsa-transport` is switched on automatically for new ML-DSA enrollments. Very
few SCEP servers support ML-DSA yet, so expect most to reject these requests.

### Renewal

`--renew` sends a `RenewalReq` signed by the certificate being renewed, as
RFC 8894 describes. The CA encrypts its response to that certificate's key.

| Option | Description |
|---|---|
| `--renew <file>` | The certificate to renew: PEM or DER, or a `.pfx`/`.p12` containing the certificate and key. |
| `--renew-key <file>` | The certificate's unencrypted PEM private key. Not needed with a PFX. |
| `--renew-password <secret>` | The PFX password. |
| `--reuse-key` | Keep the existing key instead of generating a new one (RFC 8894 recommends a new key). |

The subject and DNS names default to the existing certificate's; `--subject`
and `--dns` override them. A new key follows the key options above, so you can
also move to a different key type or size while renewing. The challenge
password is optional for renewal.

The tool's own output works as renewal input:

```
ScepTester --url "https://scep.example.com/scep" --renew scep-20261203-142200-test.local/issued.cer --renew-key scep-20261203-142200-test.local/issued.key
ScepTester --url "https://scep.example.com/scep" --renew scep-20261203-142200-test.local/issued.pfx --renew-password env:OLD_PFX --pfx env:NEW_PFX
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

Polling only happens while the tool is running. The keys exist only in memory,
so you can't resume polling from a later run. If approval may take a long
time, use a longer `--poll-timeout`.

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

### Examples

```
ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --dns test-scep.local --challenge env:SCEP_CHALLENGE --pfx prompt

ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge env:SCEP_CHALLENGE --key-size 4096

ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge env:SCEP_CHALLENGE --key-type ec --curve P-384 --rsa-transport

ScepTester --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --challenge env:SCEP_CHALLENGE --poll-interval 60 --poll-timeout 3600
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Certificate issued (or `GetCACaps` printed). |
| 1 | Error: bad options, connection or HTTP failure, unreadable or unusable response. |
| 2 | The CA rejected the request (`FAILURE`). |
| 3 | Still pending when polling stopped. |

Progress goes to standard output; warnings and errors go to standard error.

## Output files

Each enrollment or renewal gets its own folder, named
`scep-<date>-<time>-<CN>` (in the current folder, or under `--out`). The
folder itself only holds the result; everything else from the exchange is in
its `messages` subfolder, numbered in the order it happened:

```
scep-20261203-142200-test-scep-new.local/
    issued.cer                      issued certificate (PEM), on success
    issued.key                      private key, on success without --pfx
    issued.pfx                      certificate + key, on success with --pfx
    messages/
        01-GetCACaps.txt            server capabilities
        02-GetCACert.der            CA/RA certificate(s) as returned
        03-CSR.der                  the CSR, before encryption
        04-PKCSReq.der              request sent (RenewalReq.der when renewing)
        05-CertRep-PENDING.der      response, named by its status
        06-CertPoll.der             poll sent (PKCSReq-resend.der with --poll-method resend)
        07-CertRep-SUCCESS.der
```

Responses are named `CertRep-SUCCESS`, `-FAILURE`, `-PENDING`, `-EMPTY`,
`-DECRYPT_FAILED` or `-NO_MATCH`; a response that couldn't be parsed at all
keeps the plain name `CertRep.der`.

`issued.key` is unencrypted PKCS#8 PEM (`BEGIN PRIVATE KEY`). Delete it when
you are done testing, or use `--pfx`. The `.gitignore` keeps these folders out
of the repository.

RSA and EC PFX files are written by .NET and import normally into the Windows
certificate store. ML-DSA PFX files are written by BouncyCastle; Windows can't
import ML-DSA keys yet, but other tools can read them.

The `.der` files can be inspected with OpenSSL:

```
openssl asn1parse -inform DER -in messages/05-CertRep-PENDING.der
openssl req -inform DER -in messages/03-CSR.der -noout -text
```

## Troubleshooting

- **TLS/SSL error on connect**: the server certificate is probably issued by
  an internal CA your machine doesn't trust. Import that root CA into the
  trusted root store. `--insecure` confirms the cause but is not a fix.
- **HTTP error (e.g. 500)**: the tool prints the status code and the body the
  server returned.
- **The server doesn't answer in time**: raise `--http-timeout`.
- **`CA/RA returned FAILURE`**: read the `Reason given by server` line; it
  usually names the problem directly. For a challenge password mismatch with
  a password you know is right, try `--outer-challenge`.
- **FAILURE while polling, with a Java exception in the reason**: the server's
  `CertPoll` handling is broken. The request may still be pending on the
  server; approve it there. On AppViewX, see
  [AppViewX: polling isn't supported](#appviewx-polling-isnt-supported) - don't
  use `--poll-method resend` there.
- **`The CA reported success, but its response couldn't be decrypted`**: the
  server encrypted its response in a way the signing key can't open. With an EC
  key, retry with `--rsa-transport`.
- **`none of the certificates it returned is for the requested key`**: the
  server answered SUCCESS with certificates that don't belong to the key the
  tool generated. Nothing is saved; the response is in the `messages` folder.

## Development

```
dotnet build ScepTester.slnx
dotnet test ScepTester.slnx
```

Local builds report version `0.0.0-dev`.

The unit tests run without a server: a small in-memory CA and RA open the
tool's requests and answer them, covering every key type, the CSR encoding,
PEM and PFX round trips, CA certificate selection, and SUCCESS, FAILURE,
PENDING, ECDH-encrypted and mismatched responses. The
[GitHub Actions workflow](.github/workflows/build.yml) builds, tests and
publishes the binaries on Windows and Linux for every push.

Don't add saved responses from real servers as test data: they contain your
organization's certificates and hostnames.

### Releasing

Push a version tag:

```
git tag v1.1.0
git push origin v1.1.0
```

The [release workflow](.github/workflows/release.yml) then builds and tests on
Windows and Linux, stamps the version into the binaries, and publishes a
GitHub Release with both packages, `SHA256SUMS.txt` and release notes
generated from the commits since the previous tag. If the build or any test
fails, no release is created.

## Notes and limitations

This is a lab and troubleshooting tool. In particular:

- **Server responses aren't verified.** The tool doesn't check the RA/CA's
  signature on a `CertRep`, or that the response's nonce and transaction ID
  match the request.
- **The CA/RA certificate isn't authenticated.** RFC 8894 expects the client to
  check the certificate from `GetCACert` out of band (for example by its
  fingerprint); this tool trusts whatever the server sends. Over plain HTTP,
  someone in the path could substitute their own RA certificate, read the
  request, or hand back a certificate of their choosing.
- `--outer-challenge` sends the challenge password unencrypted, and `--verbose`
  prints its bytes; see [Passwords and other secrets](#passwords-and-other-secrets).
- Requests can only be encrypted to an RSA CA/RA certificate.
- If the CA encrypts its response with the challenge password
  (`PasswordRecipientInfo`) rather than to the signing key, the tool can't
  decrypt it.
- Encrypted PEM keys aren't supported as renewal input; use a PFX instead.
- Requests are sent with HTTP POST only.

## License

[MIT](LICENSE)
