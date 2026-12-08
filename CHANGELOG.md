# Changelog

All notable changes to SwiftTLSKit will be documented in this file.

## [Unreleased]

## [2.0.0] - 2026-12-08

**Two defaults change, and each can break something that worked on 1.1.0. That is why this is a
major version.** No public type, function, property or case was removed, renamed or reshaped:
everything that compiled against 1.1.0 compiles against 2.0.0 unchanged. What changes is which
handshakes succeed, and which keys the test-support product hands out, when a caller names
nothing. Everything under Added is additive.

A package requiring `.upToNextMinor(from: "1.1.0")` or `from: "1.1.0"` does not receive 2.0.0
until it changes its requirement.

### Breaking: a context that names no key-exchange groups offers X25519MLKEM768 and secp384r1 only
It used to offer swift-nio-ssl's list, which also has x25519 and secp256r1. This applies to
`ServerTLSOptions()` and so to every `ServerTLSContext` and `ReloadableServerTLS` built with
default options, to `ClientTLSContext(trust:minimumVersion:applicationProtocols:)`, to
`ClientTrust.makeTLSConfiguration(minimumVersion:applicationProtocols:)`, and to the test-support
contexts built on them. No signature changed, so nothing stops compiling:
- **A server refuses a client that offers only x25519 or secp256r1** (`handshake_failure`; on the
  server, BoringSSL's `NO_SHARED_GROUP`). curl, Python on OpenSSL and on LibreSSL 2.8.3, and
  URLSession on macOS 15 and 27 connected to a server offering only these two groups on
  2026-12-07. No other client has been tried.
- **A client is refused by a server that offers only x25519 or secp256r1**, and, under TLS 1.2
  only, does not connect to a server whose leaf is on P-256.
- **Nobody has surveyed which outside servers adopters' clients dial.** A client that dials a
  server someone else runs depends on what that server offers, and no list of those servers, or
  of what they offer, was made before this release. This is the larger of the two risks.
- The minimum TLS version is unchanged: TLS 1.2 unless raised.

### Breaking: test support issues P-384 keys unless a test names a curve
`TestAuthority(commonName:notValidBefore:notValidAfter:generator:)` makes an authority whose key is
on P-384, and `TestAuthority.issueLeaf(dnsNames:ipv4Addresses:notValidBefore:notValidAfter:reusingKeyOf:)`
issues a leaf with a new P-384 key. Both gave P-256 through 1.1.0. The reason is the first change:
the package's default group list has secp384r1 and not secp256r1, and under TLS 1.2 a client's group
list is also the curves it accepts a certificate on, so a default test leaf on P-256 was one the
package's own default client refused there. The defaults now agree with each other. No signature
changed. What changes for a consumer of `SwiftTLSKitTestSupport`:
- **Every value a seeded test derives from a default authority or leaf is different.** A P-384 key
  draws 48 bytes from the generator where a P-256 key drew 32, so the authority's key, every leaf
  key, every serial number, and so every `publicKeySHA256` and every public-key pin made from one,
  has moved, and so has everything drawn after them from the same generator. A test with any of
  these written down as a literal fails until it is changed (see Migrating).
- A default authority signs with ECDSA and SHA-384 where it signed with SHA-256, so a certificate
  it issues says `ecdsa-with-SHA384`, whatever curve the leaf is on.
- `leaf.privateKeyPEM` from a default leaf is a P-384 key. A test that parses it as
  `P256.Signing.PrivateKey` fails; `P384.Signing.PrivateKey` reads it.
- A test with a client held to TLS 1.2 that offers only secp256r1 can no longer be served the
  default leaf (see the TLS 1.2 caveat below).
- `issueLeaf(reusingKeyOf:)` is unchanged: a renewal keeps the earlier leaf's key, on whichever
  curve it is.

### Migrating from 1.1.0
**To get the old group list back**, name it where the context is built. It is one argument, and
it is meant to sit beside a comment saying which peer needs it:
```swift
// Server
ServerTLSOptions(minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
// Client
try ClientTLSContext(
    trust: trust, minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
// A TLSConfiguration for a library that builds its own handlers
try trust.makeTLSConfiguration(
    minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
```
`KeyExchangeGroups.libraryDefault` is swift-nio-ssl's own list: in 2.37, X25519MLKEM768, x25519,
secp256r1, secp384r1. Before moving a client that dials a server you do not run, find out what
that server offers, or name `.libraryDefault` for it; a client that needs neither changes nothing.

**The TLS 1.2 caveat.** Under TLS 1.2 the group list is also the list of curves a certificate may
be on (RFC 8422 §5.1.1); TLS 1.3 separated the two. So, under TLS 1.2 only:
- **A P-384 leaf cannot be served to a TLS 1.2 client that lacks secp384r1**, whatever the server's
  list, `.libraryDefault` included (BoringSSL: `WRONG_CURVE`). This is the leaf's doing and not
  the list's. It matters to a server that moves its certificate to P-384, and to a test that
  serves the new default test leaf to such a client.
- **A client on the restricted list cannot reach a TLS 1.2-only server whose leaf is on P-256.**
  The server finds its only certificate on a curve the client did not list. `.libraryDefault` on
  the client is the way to reach it.

Under TLS 1.3 neither applies: a restricted client accepts a P-256 leaf, and a client offering
only X25519MLKEM768 is served a P-384 one. All of this is held by tests (`KeyExchangeGroupTests`,
`DefaultKeyExchangeGroupTests`).

**Test support: pass `keyCurve: .p256`, or re-pin.** A consumer of `SwiftTLSKitTestSupport` with
fingerprints, public-key pins, serial numbers or key bytes pinned from a seeded generator has two
ways forward:
- **Keep the old values:** name P-256 for the authority *and* for every leaf it issues:
  `TestAuthority(commonName:keyCurve: .p256, …generator:)` and `authority.issueLeaf(keyCurve: .p256, …)`.
  From the same generator in the same state these draw the same bytes in the same order as 1.1.0
  did, and give the same keys and serial numbers. The package holds itself to that against a
  certificate 1.x issued (`P256LeafTests.namingP256GivesWhatOneXGaveByDefault`). Naming P-256 for
  the leaf alone is not enough: the authority's key is drawn first, and a P-384 authority key
  moves everything after it.
- **Re-pin:** take the new values and replace the literals. Prefer this unless the test is about
  P-256: a P-256 leaf is refused by a default client under TLS 1.2.

A test that pins nothing, and reads `leaf.publicKeySHA256` or `leaf.certificateSHA256` from the
leaf it just issued, needs no change. (`certificateSHA256` was never reproducible from a seed: the
signature is randomised.) A test that drives the product with a scripted generator, word by word,
must supply six words for a default key where it supplied four.

In this repository, no test had a fingerprint from a seeded default written down as a literal;
what moved was the scripted-generator tests, which now script 48-byte draws, and the tests that
needed a P-256 leaf and now ask for one by name (below).

### Changed
- `TestCertificateError.keyGenerationExhausted`'s message no longer says "P-256", since the key it
  could not make may be on either curve. The case and its payload are unchanged.
- `cryptography-inventory.json`: the entry for `P256.Signing` in test support now says that P-256
  is issued only when a test asks for it, and why it remains. The schema, owner and review date
  (2027-06-08) are unchanged.
- The stability policy is *What 2.x promises*. The promises are the ones 1.x made; the section
  that recorded the group-list default as an exception inside 1.x is replaced by one that says it
  was released as a major version instead.

### Added
- **`KeyExchangeGroups`: which key-exchange groups a context offers.**
  `.postQuantumHybridAndP384` is X25519MLKEM768 then secp384r1 and nothing else; `.libraryDefault`
  is swift-nio-ssl's own list (in 2.37: X25519MLKEM768, x25519, secp256r1, secp384r1). There are
  those two values and no initialiser, so no third list and no empty one. It is set with
  `ServerTLSOptions(minimumVersion:applicationProtocols:keyExchangeGroups:)`,
  `ClientTLSContext(trust:minimumVersion:applicationProtocols:keyExchangeGroups:)` and
  `ClientTrust.makeTLSConfiguration(minimumVersion:applicationProtocols:keyExchangeGroups:)`, and
  read from `ServerTLSOptions.keyExchangeGroups` and `ClientTLSContext.keyExchangeGroups`. A
  reloadable server keeps its options, and so its list, across reloads. The existing initialisers
  and `makeTLSConfiguration` are unchanged in signature; what they default to is the first
  breaking change above.
- Handshake tests for the list, on each side against a bare swift-nio-ssl peer: a peer offering
  only X25519MLKEM768, or only secp384r1, connects, and that group is the one in the ServerHello's
  `key_share`; a peer offering only x25519, or only secp256r1, is refused (`NO_SHARED_GROUP` on the
  server, a `handshake_failure` alert at the client), and the same peer connects when the list is
  `.libraryDefault`. swift-nio-ssl does not expose the negotiated group, so the tests read it from
  the wire.
- **`SwiftTLSKitTestSupport` names the curve of a key.** `TestKeyCurve` has `.p256` and `.p384`;
  `TestAuthority.issueLeaf(keyCurve:…)` issues a leaf on the curve named, and
  `TestAuthority(commonName:keyCurve:…)` makes the authority's own key on it; `TestLeaf.keyCurve`
  and `TestAuthority.keyCurve` report which. A P-384 key is the next 48 bytes from the caller's
  generator, a P-256 key the next 32. A P-384 authority signs with SHA-384, a P-256 one with
  SHA-256. The forms that name no curve give P-384 (the second breaking change above).
- Tests with a P-384 leaf and, asked for by name, with a P-256 leaf (`P384LeafTests`,
  `P256LeafTests`): loaded from disk as PKCS#8 and in the SEC 1 `EC PRIVATE KEY` form, served,
  pinned by public key, reloaded onto from the other curve, and under an authority on the same
  curve. The public-key digests are checked against each curve's published base point, and the
  seeded values against a derivation made outside the package. **No change to the `SwiftTLSKit`
  target was needed**: it never assumed a curve.
- A test that the defaults agree: with nothing named anywhere, the default test leaf and the
  default client meet under TLS 1.2 as well as 1.3, and a P-256 leaf asked for by name is refused
  there (`DefaultKeyExchangeGroupTests.defaultsAgreeUnderTLS12`).
- Tests and documentation for rolling a pinned leaf over. **`ClientTrust.pinned` already took a
  list of pins, any one of which may match, and already refused an empty list with
  `ClientTrustError.noPins` when the context is built; no API was added.** What is new is the
  rollover itself under test — a set pinning an old P-256 leaf and a new P-384 leaf accepts either
  and refuses a third, a client left on the old pin alone is refused once the new leaf is served,
  and a set may mix certificate and public-key pins — and a "Rolling a leaf over" section in
  *Connecting as a Client*.
- **`cryptography-inventory.json`.** Records the one classical-algorithm use the `crypto-algorithm`
  checker reports, with an owner and a review date: `P256.Signing` in `SwiftTLSKitTestSupport`'s
  `TestKeyMaterial.swift`, the keys of test authorities and leaves that a test asks for on P-256.
  No third party dictates it.

### Tests
258 tests in 23 suites on macOS arm64 with Swift 6.4.3. **Linux, the Musl build and the iOS, tvOS
and visionOS device builds were not run for this release's changes** when this section was
written. Changed, and why:
- Pinned to the new default on purpose, and renamed to say so: `defaultCurveIsP384` (was
  `defaultCurveIsUnchanged`), `defaultKeyIsTheP384ScalarFromTheGenerator` (was
  `keyComesFromTheGenerator`, which checked the P-256 base point), and
  `seededDefaultsAreTheDerivedP384Values`, whose expected keys and serial numbers were derived
  outside the package.
- Ask for a P-256 leaf by name, because a P-256 leaf is their subject: the TLS 1.2 tests in
  `KeyExchangeGroupTests`, the rollover tests in `PinningTests`, the cross-curve tests in
  `P384LeafTests`, and all of the new `P256LeafTests`.
- No longer ask for a P-384 leaf as a workaround: `HandshakeTests.clientMinimumVersion`.

## [1.1.0] - 2026-11-23

### Changed
- **swift-crypto minimum is now 5.1.2** (`from: "5.1.2"`; was `"3.0.0"..<"5.0.0"`, which excluded 5.x). A crypto release is usually a security fix, so the owner's rule is to stay current, and 5.1.2 is the newest release. **A package that depends on SwiftTLSKit 1.1.0 must itself allow swift-crypto 5.1.2 or later.** No source or public API change; the 205 tests pass on 5.1.2.

## [1.0.1] - 2026-11-21

A fix so the package builds against Musl (a static Linux binary), a fix so that a zoned IPv6 literal
means the same on every platform, and a way to verify Linux from a laptop. No public type,
function or case changes.

### Fixed
- **The package did not compile against Musl.** `IPAddressLiteral.ipv6Bytes` read the address out
  of `in6_addr` by naming a union member that Darwin, Glibc and Musl each name differently, and the
  non-Darwin branch used Glibc's. The 1.0.0 notes said Linux needed no source change; that held for
  Glibc, the only libc CI built. `inet_pton` writes through a `void *`, so the address is now read
  into a sixteen-byte array, and the `#if` is gone. Reproduced with the Swift 6.4.2 static Linux SDK
  (`value of type 'in6_addr' has no member '__in6_u'`); both products now build for
  `x86_64-swift-linux-musl` and `aarch64-swift-linux-musl`. The static SDK has no `Testing` module,
  so the suite cannot run against Musl: that is a build check only.
- **A zoned IPv6 literal (`fe80::1%eth0`) was an address on macOS and a hostname on Linux.** Darwin's
  `inet_pton` accepts a zone; Glibc's does not. On Linux the literal went to NIOSSL as a server
  name, which accepted it and sent the interface name as SNI, which RFC 6066 forbids for an address.
  A zone is now never part of an address, and `ClientTLSContext` refuses a zoned literal as a server
  name with `ClientTrustError.invalidServerHostname`, on every platform. Behaviour change on macOS:
  a connection to a zoned literal used to proceed with no SNI; no certificate can name a zone, so
  it could not have verified a name, and now it is refused where the configuration is made.

### Added
- **`scripts/linux-test.sh`**: syncs the tree (without `.build` or `.git`) to a Linux host over ssh
  and runs the suite there, optionally under a named swiftly toolchain (`6.2`), optionally with the
  system CA store hidden from that one process (`--no-ca-store`, using bubblewrap; no root), and
  optionally building against the static Linux SDK (`--musl`). Linux no longer depends on GitHub
  Actions to be verified. First run: 193 tests on Swift 6.4.2 and 6.2.4, Ubuntu 26.04, x86_64,
  non-root. (The 135 in the 1.0.0 notes was the count at the time.)
- Tests: IPv6 vectors written from RFC 4291 and RFC 5952; a suite that records what a client does
  on a box with no system CA store (`BareBoxTrustTests`, skipped unless the harness hides the store).

### Documented
- On Linux, `ClientTrust.systemRoots` and `.additionalRoots` need a CA bundle at one of the paths
  NIOSSL searches; without one they throw `ClientTrustError.contextRejected` when the context is
  built, with an empty reason, and `.onlyRoots` is unaffected. `SSL_CERT_FILE` is not consulted.
  See *Connecting as a Client*. Key-file ownership and mode on Linux: see *Serving TLS*.

## [1.0.0] - 2026-11-14

The first stable release. It is 1.0.0-beta.1 with one change: the minimum versions of the NIO
dependencies. Nothing a caller writes changes between the two. For upgrading from 0.2.x, the
source-breaking changes, the new refusals and the behaviour changes are in the 1.0.0-beta.1 section
below; *What 1.x promises* in the documentation says what a 1.x release will and will not change.
Eleven adopters were moved to the beta and none needed a source change to this package; the results
are in the master plan.

### Changed
- **The minimum versions of the NIO dependencies are raised:** swift-nio 2.102.0 to 2.105.0, and
  swift-nio-ssl 2.37.4 to 2.37.6. They remain minimums (`from:`), not pins: anything newer within
  the major still resolves. They are the versions the lockfile and CI now run, so the lowest
  version a consumer can resolve is one the full suite, including the handshake tests behind
  `ClientHandshakeFailure`, has been run against. A package whose own graph resolves either below
  the new minimum will be moved up by the next `swift package update`.

## [1.0.0-beta.1] - 2026-11-13

The candidate for 1.0.0, after a readiness review: CI on Linux and macOS, an independent security
review, an API audit, and what the three turned up. It is a prerelease, so SwiftPM never selects it
for `.upToNextMinor(from: "0.2.1")`; a package asks for it with `exact: "1.0.0-beta.1"`. What 1.x
will and will not change is in the *What 1.x promises* article. The criterion for 1.0.0 is that
the adopters that move to this beta report nothing that needs a source change to the package.

### Breaking — source, for callers of an earlier release
Every adopter pins `.upToNextMinor(from: "0.2.1")` and receives none of this until it edits its
manifest. Nothing here is a change of behaviour for a server whose key is private to its user in a
directory only that user can write. The audit behind it is `project/plans/upcoming/api_audit_1.0.md`.
- **Three new cases in exhaustive enums:** `ServerIdentityError.privateKeyOwnedByAnotherUser(path:ownerID:)`,
  `.privateKeyDirectoryWritable(path:directory:mode:)` and `.privateKeyHasAccessControlList(path:)`, and
  `ClientTrustError.noPeerCertificate`. A `switch` over either enum with no `default` needs the new cases.
  These are the last cases added: the package's enumerations are closed from here on.
- **`ServerTLSContext.makeHandler()` and `ReloadableServerTLS.makeHandler()` return `any ChannelHandler`,**
  not `NIOSSLServerHandler`. Adding it to a pipeline is unchanged.
- **Three members are no longer public:** `ServerTLSContext.sslContext`,
  `LoadedServerIdentity.certificateChain` and `ClientTLSContext.makeHandlers(serverHostname:)` are
  `package`-level, visible to this package's tests and to nothing else. The first two are NIOSSL types in
  a public interface, which would tie every release to NIOSSL's major version. `makeHandlers` returned the
  TLS handler and, for a pinned trust, the pin handler separately, and a caller who added only the first
  connected without the pin: use `addHandlers(to:serverHostname:)`, which adds all of them. None of the six
  adopters checked used any of the three.

### Changed — a key is refused if somebody else can replace it
A private key at `0600` is not private if its owner is someone else, or if a directory above it can be
written by group or others: the next reload would serve their identity. `ServerIdentity.load(now:)` now
refuses a key that:
- is owned by a user other than the one running the process and root;
- is in, or below, a directory that its group or others can write, unless that directory has the sticky
  bit (as `/tmp` does). The path is resolved first, so a `live/` link is judged by where the key is;
- on macOS, has an access control list. (On Linux a POSIX ACL's mask is in the group bits, which the
  mode check already refused.)

This can stop a server that used to start, on a system whose directories are group-writable by default.
Each message names the directory or the owner and, where one exists, the command that fixes it.

### Changed — messages
- **A path in an error message has its control characters written out** (`\n`, `\u{1B}`), so a path
  cannot break or forge a line in the log the message goes to.
- **`ClientTrustError.noPeerCertificate` replaces `pinMismatch("", "")`** when the server presents no
  certificate: a message that said "a certificate with SHA-256 ." now says that none was presented.
- The text of a `description` is not API; see the new article *What 1.x promises*.

### Added
- **`StabilityPolicy.md`:** what a 1.x release will and will not change, which enumerations are closed,
  what is not API, the NIO coupling, and the limits the package does not claim to cover.

### Changed
- **IPv6 addresses in `CertificateSummary.subjectAlternativeNames` are written as RFC 5952
  writes them.** `::1`, not `0:0:0:0:0:0:0:1`; `2001:db8::1`, not
  `2001:db8:0:0:0:0:0:1`. Lowercase, no leading zeros, the longest run of zero groups shortened.
  This is visible in a start-up log line and in anything that compares against it.
- **A DNS name in the certificate that is empty, or holds anything but printable ASCII, is
  left out of `subjectAlternativeNames`** (a control character, a space, a byte above 0x7e).
  The summary is logged, and such a name can forge or hide a line.

### Fixed — security
Found by an independent pre-release review; the record, with what was reproduced and what was
not, is `project/plans/upcoming/security_review_1.0.md`.

- **`isLoopback(host:)` called a host with a NUL byte loopback.** `127.0.0.1` + NUL + a name was
  read by `inet_pton` as `127.0.0.1`, because Swift hands it a C string that ends at the NUL, and
  `BindExposure.classify` followed with `.loopbackPlaintext`: a fail-open against the package's
  own rule that doubt resolves to "exposed". A host with a NUL is now not loopback, and
  `IPAddressLiteral` refuses it for every caller.
- **A key or certificate path with a NUL byte was truncated at the NUL** and the file before it
  was read, while errors and logs named the whole string. It is now `.unreadable`.
- **The `chmod 600 PATH` hint is shell-quoted when the path needs it.** A path such as
  `/etc/ssl/a; rm -rf ~` was a command in a hint an operator pastes. Ordinary paths read as
  before; one beginning with `-` follows `--`.
- **A pin's colons must separate bytes, as `openssl` prints them.** `::` + 64 hex digits used to
  be accepted. It is not a security bypass (the digest is still 64 hex digits) and is stricter
  than before.
- The key file is opened with `O_NOCTTY`.

### Fixed
- **`ClientHandshakeFailure` reads BoringSSL's reason name as well as its packed number.**
  NIOSSL has no typed way to read either, and BoringSSL renumbers reasons when it regenerates
  its tables, so a number could come to name a different reason with no compile error. The two
  are read from the same description; where they disagree, or the name is one this package does
  not know, the result is `.other(description)` rather than a wrong class. Nothing changes for
  an error NIOSSL produces today: every classification the handshake tests exercise is unchanged.
- **`CertificateSummary` no longer depends on NIOSSL's underscored `_subjectAlternativeNames()`.**
  The names are read from the certificate's DER, which `NIOSSLCertificate.toDERBytes()` returns
  and NIOSSL supports. No dependency was added, and the `SwiftTLSKit` target still imports
  neither X509 nor SwiftASN1. See the design notes.

### Added
- Tests that were missing: pin digests against OpenSSL's (fixed certificate, constants computed
  by OpenSSL 4.1.0); an unopenable key is `.unreadable` for every user, root included (the
  existing unreadable-file test is skipped for root, which is what a CI container is).
- **Continuous integration** (`.github/workflows/ci.yml`): build and test on Linux (x86_64 and
  arm64; Swift 6.2 and the newest stable toolchain) and macOS, and build both products for
  generic iOS, tvOS and visionOS devices. First run 2026-11-11: all green, 135 tests on every
  Linux job. No source change was needed for Linux.

## [0.2.1] - 2026-10-09

A correction to what the documentation says, and one addition to the
test-support product. Nothing a caller of `SwiftTLSKit` writes changes, and no behaviour
changes.

Why a patch and not 0.3.0. Before 1.0 this package signals a source break with the minor
version (0.2.0 said so and did it), and the README tells consumers to depend on it with
`.upToNextMinor(from:)` for that reason. Both adopters do. An addition that breaks nothing
therefore belongs in the patch: 0.2.1 reaches them with no manifest change, where 0.3.0 would
make each of them edit a requirement to receive thirty lines they already have. A test target
that declares its own `SeededGenerator` keeps compiling — a module's own declaration takes
precedence over an imported one — so the addition cannot break an adopter that has not yet
deleted its copy. One that deletes its copy should raise its floor to 0.2.1.

### Fixed — documentation
- **The reason given for refusing a leading-zero octet was wrong.** The `isLoopback(host:)`
  documentation, the design notes and the 0.2.0 entry below said `0127.0.0.1` is 87.0.0.1 to
  `getaddrinfo`. It is not. Measured on macOS 27.0.1 (arm64) by an adopter, and again here:

  | Text | `getaddrinfo` | `inet_pton` | `inet_aton` |
  | --- | --- | --- | --- |
  | `0127.0.0.1` | 127.0.0.1 | 127.0.0.1 | 87.0.0.1 |
  | `0177.0.0.1` | 177.0.0.1 | 177.0.0.1 | 127.0.0.1 |

  The parser that reads a leading zero as octal is `inet_aton`. The rule is right and is
  unchanged — the same text is two different addresses depending on who parses it, and a
  caller cannot know who will — but it was justified by naming the wrong function. Corrected
  in the doc comment, in `DesignNotes`, in two test comments, and by a dated note in the
  0.2.0 entry and in that session's summary, whose original sentences are left standing.

### Added
- **`SeededGenerator`, in `SwiftTLSKitTestSupport` only**: SplitMix64, `init(seed:)`,
  `next()`. `TestAuthority` requires a `generator:`, the product shipped none, and the quality
  gate refuses `SystemRandomNumberGenerator` in tests — so IconquerServer, IconquerClient and
  this package's own suite each carried the same thirty lines. Its documentation says that
  nothing it produces is secret: the output is a function of a seed that sits in a test file.
  It is checked against the reference implementation's published values for two seeds.
  The package still has no randomness of its own: the caller constructs the generator and
  chooses the seed.

### Tests
- An octet with a leading zero is refused by `isLoopback(host:)` in every position, in a
  mapped address and in brackets — eighteen spellings — and an octet that is exactly `0` is
  not a leading zero. Those tests state the package's rule and assert nothing about any
  resolver. They pinned existing behaviour and passed when written; removing the check from
  `isLoopback` fails them.
- This suite's own copy of the generator is deleted; it uses the shipped one.

### What an adopter can delete
- **IconquerServer**: the `SeededGenerator` struct in
  `Tests/IconquerServerTests/TLSTestSupport.swift` (its `TestSeed` and the rest of the file
  stay).
- **IconquerClient**: the `SeededGenerator` struct in
  `Tests/IconquerClientTests/Support/SeededGenerator.swift` (its `TestSeed` stays, so the file
  wants renaming rather than deleting).

  The sequence is the same algorithm with the same constants, so the same seeds give the same
  keys as before.

## [0.2.0] - 2026-10-06

Not 0.1.1: one change breaks source (`resolve`, below), and before 1.0 the minor version is
where a break is signalled.

What the first two adopters — IconquerServer and IconquerClient — reported after moving to
0.1.0, fixed. Each had worked round something by writing it again; the migration notes at the
end say what each can now delete.

### Changed — breaks source
- **`ServerIdentity.resolve` throws `IncompleteServerIdentity`, not `ServerIdentityError`.** It
  could only ever fail one way, and now its type says so: `present`, `missing`, `path`. Its
  message no longer ends "or neither to serve plaintext", which was false for a consumer that
  refuses plaintext; it stops at "A server identity needs both; one without the other is
  refused." `description(certificateChainSetting:privateKeySetting:)` writes the same sentence
  with the consumer's own option names.
- **`ServerIdentityError.incompletePair(present:path:)` and `ServerIdentityError.Component` are
  removed.** Nothing can produce them any more, and an error type with a case its thrower
  cannot throw is the same over-wide type from the other side. `Component` is
  `IncompleteServerIdentity.Half`.

  What breaks: code that names `.incompletePair`, and code that catches `resolve`'s error into
  something typed as `ServerIdentityError`. A plain `try` in a throwing function, or
  `catch { print(error) }`, is unaffected.

### Changed — behaviour
- **`reloadIfChanged()` compares the private key file as well as the chain.** In 0.1.0 it
  compared the chain only, so a key file rewritten under an unchanged chain was reported as
  `.unchanged`. The key file is compared by a SHA-256 of its bytes, held in memory in a type
  with no accessor that describes itself as redacted and reflects as empty; it cannot reach a
  log, a `dump` or a debugger summary, and a test walks everything reflection can reach to
  confirm it. For the record, 0.1.0 never served a stale key: `load` refuses a key that is not
  the leaf's, so a new key that validates always arrives with a new chain. What was wrong was
  that "unchanged" claimed more than had been checked.
- **Loopback is stricter**, and `BindExposure.classify` with it. No longer loopback: an IPv4
  octet with a leading zero (`0127.0.0.1` is 127.0.0.1 to `inet_pton` here and 87.0.0.1 to
  `getaddrinfo`, which reads it as octal), square brackets around anything but an IPv6 literal
  (`[127.0.0.1]`, `[localhost]`), and a zone identifier (`::1%lo0`). All three now classify as
  exposed, which is the answer that makes a server warn or refuse.

  > **Correction, 2026-10-09.** The parenthesis above names the wrong function, and is left
  > as released. `getaddrinfo` reads `0127.0.0.1` as 127.0.0.1, as `inet_pton` does; it is
  > `inet_aton` that reads it as octal, 87.0.0.1 (macOS 27.0.1). The change itself was right,
  > because the parsers disagree. See the entry above this release.
- `ReloadableServerTLS.init(identity:options:now:)` is a convenience initializer. Nothing a
  caller writes changes.

### Added
- **`isLoopback(host:)`**, public: the one definition of loopback — `localhost`, `127.0.0.0/8`,
  `::1`, either in brackets where brackets belong, and IPv4-mapped loopback. Names are not
  resolved and `0.0.0.0` is not loopback. For a host a server binds *or* a host a client dials;
  `BindExposure` is now built on it.
- **`ReloadMode`** (`.always`, `.ifChanged`), **`reloadOnEach(_:mode:report:)`** and
  **`reload(_:)`**. The mode has no default: a signal should be `.always` and a timer
  `.ifChanged`, and the call site is where that is known. `reloadOnEach(_:report:)` is kept
  and still means `.ifChanged`.
- **`ReloadOutcome.suggestedLogLevel`** and **`SuggestedLogLevel`** (`info`, `notice`,
  `warning`): reloaded is `notice`, unchanged is `info`, failed is `warning`. Raw values are
  swift-log's level names. Still no logging dependency.
- **`ClientHandshakeFailure`**: `ClientHandshakeFailure(error)` classifies an error from a
  failed client handshake as `certificateNotTrusted`, `hostnameMismatch`,
  `pinMismatch(certificateSHA256:publicKeySHA256:)`, `peerDoesNotSpeakTLS`,
  `noSharedProtocolVersion` or `other(_:)`. BoringSSL's errors are read by packed code from an
  error that is structurally one, not by searching text. Each class is produced in the suite
  by a real handshake.
- **`ClientTrust.consultsSystemRoots`** and **`ClientHandshakeFailure.wrongHostname(under:)`**,
  for the documented Apple behaviour: with the system's roots consulted, Security.framework
  judges chain and name together, so a certificate for the wrong host is
  `certificateNotTrusted` rather than `hostnameMismatch`.
- **`SwiftTLSKitTestSupport`**, a second library product for test targets: `TestAuthority`,
  `TestLeaf`, `TestInstant`, `InMemoryServerIdentity`, `TestCertificateError`. An authority and
  leaves generated when tests run, from a generator the caller injects; and
  `TestLeaf.serverContext(options:now:)` and `InMemoryServerIdentity.reloadableServerTLS(options:now:)`,
  which build a server context from memory so that a test need not write a private key to
  disk. The in-memory entry points in `SwiftTLSKit` itself are `package`, not public.
- **Platforms: tvOS 17 and visionOS 1**, beside macOS 14 and iOS 17. Both products built for
  generic iOS, tvOS and visionOS devices with `xcodebuild`.
- DocC: `IncompleteServerIdentity` and a renamed-settings example in *Serving TLS*; a
  rewritten *Triggers* section and SIGHUP snippet in *Reloading Without Restarting*; *When the
  handshake fails* and the Apple hostname table in *Connecting as a Client*.

### Fixed
- **swift-crypto 4.x is accepted.** The requirement was `from: "3.0.0"`, which stops at 4.0.0
  and pulled a consumer on 4.5.0 back to 3.15.1. It is now `"3.0.0"..<"5.0.0"`. This package
  resolves 4.5.2 and its suite runs against it; the library target was also built against
  exactly 3.0.0. (`SwiftTLSKitTestSupport` cannot go that low: swift-certificates has its own
  floor for swift-crypto.)
- The *Reloading Without Restarting* article's SIGHUP snippet used `reloadOnEach`, and so
  `reloadIfChanged`. It now uses `mode: .always`, buffers at most one pending hangup, and
  finishes its stream when the signal source is cancelled.
- README: the package resolves over HTTPS as well as SSH; it said SSH only.

### Notes
- swift-certificates and swift-asn1 were test-only dependencies of the package. They are now
  dependencies of the `SwiftTLSKitTestSupport` product. A consumer of `SwiftTLSKit` alone
  still resolves them — dependencies are declared per package — and neither builds nor links
  them: a scratch consumer's binary was checked and holds no symbol from the X509 module.
- Apple's 825-day rule, measured: by bisection with real handshakes on macOS 27.0.1, a
  long-lived server certificate is refused when its "not before" is 2019-06-30T23:00:00Z or
  later, whatever the machine's time zone — an hour before the 1 July the policy names. The
  test certificates start on 1 January 2019.
- This package's own suite now uses a seeded generator, because the quality gate refuses
  `SystemRandomNumberGenerator` in tests. Its test keys are therefore reproducible from a seed
  in the repository. They belong to an authority that only a client built by a test trusts.
- `from: "0.1.0"` in a consumer's manifest admits this release. Before 1.0, prefer
  `.upToNextMinor(from:)`.

### Migrating from 0.1.0

**Everyone**
- `try ServerIdentity.resolve(...)` whose error is rethrown or printed: no change.
- Naming the error: `ServerIdentityError.incompletePair(present: p, path: q)` becomes
  `IncompleteServerIdentity(present: p, path: q)`; `ServerIdentityError.Component` becomes
  `IncompleteServerIdentity.Half`.

**IconquerServer** (`feat/tls`) can delete:
- In `TransportSecurity.swift`: the `BindExposure.classify(host:tlsConfigured: false).isExposedPlaintext`
  detour — it is `!isLoopback(host: host)`. `TransportSecurityError.identity` takes an
  `IncompleteServerIdentity`; its two `--tls-cert` / `--tls-key` branches become
  `error.description(certificateChainSetting: "--tls-cert", privateKeySetting: "--tls-key")`,
  and the catch-all `.identity(let error)` branch goes, since nothing else can arrive there.
  (`pairRemedy` stays only if the wording "rather than served as plain ws://" is wanted.)
- In `CertificateReload.swift`: `CertificateReload.reload(_:onEach:report:)`, which exists to
  call `reload()` instead of `reloadIfChanged()` — it is `tls.reloadOnEach(stream, mode: .always, report:)` —
  and `CertificateReload.level(for:)`, which is
  `Logger.Level(rawValue: outcome.suggestedLogLevel.rawValue)`. `HangupSignals` stays: signal
  handling is the executable's.
- In `Tests/…/TLSTestSupport.swift`: `TestInstant`, `TestAuthority` and `TestLeaf` — import
  `SwiftTLSKitTestSupport`. `TemporaryDirectory.install` and the free `summary(of:at:)` go
  wherever the test is not about files: `InMemoryServerIdentity` and `leaf.summary(now:)`
  replace them. Keep `install` for the tests of key permissions and of a reload landing
  between two writes. The `lowercaseHex` extension stays: `WebSocketTestClient` uses it.
- In `Tests/…/WebSocketTestClient.swift`: the `CERTIFICATE_VERIFY_FAILED` string match —
  `ClientHandshakeFailure(error) == .certificateNotTrusted`.
- In `Package.swift`: the test dependencies on swift-certificates and swift-asn1; add
  `SwiftTLSKitTestSupport` to the test target. swift-nio-ssl and swift-crypto stay as test
  dependencies, because `WebSocketTestClient` reads the peer's certificate from
  `NIOSSLClientHandler` and hashes it.

**IconquerClient** (`feat/wss`) can delete:
- In `ServerEndpoint.swift`: `BindExposure.classify(host: host, tlsConfigured: false) == .loopbackPlaintext`,
  a bind-host question asked of a dial host — it is `isLoopback(host: host)`.
- In `ServerConnection.swift`: `verificationFailureMarker`, the `NIOSSLExtraError` cast, and the
  `ClientTrustError.pinMismatch` unpacking in `failure(for:host:handshakeCompleted:)` — one
  `switch ClientHandshakeFailure(error)`. `peerDoesNotSpeakTLS` and `noSharedProtocolVersion`
  are new distinctions it can surface or fold into `handshakeFailed`.
- In `Package.swift`: the package's direct dependency on swift-nio-ssl and the library
  target's `NIOSSL` product, there only to name `NIOSSLExtraError` (`import NIOSSL` in
  `ServerConnection.swift` goes with it; `NIOTLS` is swift-nio's and stays); and the test
  dependencies on swift-crypto, swift-certificates and swift-asn1, which only
  `TestCertificates.swift` uses.
- In `Tests/…/Support/TestCertificates.swift`: everything but `TestToken` — `TestInstant`,
  `TestAuthority`, `TestLeaf`, and `IdentityDirectory` entirely. `leaf.serverContext(now:)`
  builds the context without the directory, the two files, or the key on disk.
- Its platform floors need no change; tvOS and visionOS are now declared here.

**Both**, when adopting the test-support types: `TestAuthority(commonName:)` takes a
`generator:`; `chainPEM`, `certificatePEM` and `certificateSHA256` are plain properties, so
their `try` goes; `keyPEM` is `privateKeyPEM`; `TestInstant.validFrom` / `validUntil` are
`longLivedStart` / `longLivedEnd`; `issueLeaf(key:)` is `issueLeaf(reusingKeyOf:)`.

## [0.1.0] - 2026-10-06

First release. TLS configuration that was duplicated across SwiftMCPServer, VaultMCP's web
view and SwiftMCPClient, written once. Nothing has adopted it yet.

### Added
- `ReloadableServerTLS`, which owns the current `ServerTLSContext` and replaces it from disk
  without a restart. `reload()` validates completely before swapping; a failed reload keeps
  the previous context and returns the error as `ReloadOutcome.failed`; live connections keep
  the context they were accepted under. `reloadIfChanged()` swaps only when the chain on disk
  differs, and `reloadOnEach(_:report:)` runs it for each element of any `AsyncSequence` — a
  timer or a stream of `SIGHUP`s. There is deliberately no file watcher.
- DocC articles: Serving TLS, Reloading Without Restarting, Connecting as a Client, and
  Design Notes.
- `ClientTrust.pinned(_:additionalRoots:)` and `CertificatePin`: after the chain and hostname
  are verified as usual, the leaf must also match a pinned SHA-256 of the certificate or of
  its public key. A pin narrows trust and never widens it. It is checked by a handler directly
  after the handshake, which holds application writes until the verdict; a pinned trust
  refuses to be flattened into a bare `TLSConfiguration`, which could not enforce it.
- `ServerTLSContext`, built only from a `LoadedServerIdentity`: minimum TLS 1.2 (TLS 1.3 only
  with `ServerTLSOptions(minimumVersion: .tls13)`), optional ALPN, no client certificate
  requested. `addHandler(to:)` puts a `NIOSSLServerHandler` at the front of a pipeline.
- `ClientTrust` — `systemRoots`, `additionalRoots`, `onlyRoots` — and `ClientTLSContext`,
  whose `addHandlers(to:serverHostname:)` sets SNI and always verifies the chain and the
  hostname. There is no case that disables verification.
- `ServerIdentity`, naming a PEM certificate chain and private key.
  `ServerIdentity.resolve(certificateChainPath:privateKeyPath:)` takes the two optional
  settings a server is configured with and returns no identity when neither is present, the
  identity when both are, and throws `ServerIdentityError.incompletePair` when exactly one
  is. Half a pair is never served as plaintext.
- `ServerIdentity.load(now:)`, which reads both files and refuses, with a typed error naming
  the path: a missing or unreadable file; anything that is not a regular file; a file over
  1 MiB; a private key its group or others can read or write (checked with `fstat` on the
  descriptor that is then read); a chain with no certificate; a damaged certificate or key;
  a key that is not the leaf's; a leaf that has expired or is not yet valid at `now`.
- `CertificateSummary`: the leaf's subject alternative names, validity and SHA-256
  fingerprints, for a start-up log line.
- `BindExposure`, a pure classification of a bind host and whether TLS is configured:
  `tls`, `loopbackPlaintext`, or `exposedPlaintext(host:)`. It decides nothing; whether
  exposed plaintext is a warning or a refusal belongs to the server that asked.
- Platforms: macOS 14 and iOS 17. Built for macOS arm64 and x86_64 and for generic iOS; tested
  on macOS arm64. Linux is not declared and has not been built.

### Notes
- Dependencies: swift-nio 2.102.0+, swift-nio-ssl 2.37.4+, swift-crypto 3+ (SHA-256 for pins
  and fingerprints). swift-certificates and swift-asn1 are test-only.
- The private-key permission rule (no access for group or others) matches what
  `roseclub-ops/bin/renew-certs.sh` installs: `install -m 0600`. A key copied there by the
  script it replaced, with `cp`, is `0644` and will be refused until the next renewal
  rewrites it or it is `chmod 600`ed.

[Unreleased]: https://github.com/jpurnell/SwiftTLSKit/compare/2.0.0...HEAD
[2.0.0]: https://github.com/jpurnell/SwiftTLSKit/compare/1.1.0...2.0.0
[1.1.0]: https://github.com/jpurnell/SwiftTLSKit/compare/1.0.1...1.1.0
[1.0.1]: https://github.com/jpurnell/SwiftTLSKit/compare/1.0.0...1.0.1
[1.0.0]: https://github.com/jpurnell/SwiftTLSKit/compare/1.0.0-beta.1...1.0.0
[1.0.0-beta.1]: https://github.com/jpurnell/SwiftTLSKit/compare/0.2.1...1.0.0-beta.1
[0.2.1]: https://github.com/jpurnell/SwiftTLSKit/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/jpurnell/SwiftTLSKit/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/jpurnell/SwiftTLSKit/releases/tag/0.1.0
