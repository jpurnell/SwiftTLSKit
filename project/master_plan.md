# SwiftTLSKit Master Plan

**Purpose:** Source of truth for project vision, architecture, and goals.

---

## Project Overview

### Mission
Hold the TLS configuration that was duplicated across the owner's SwiftNIO servers and
clients — which files are a server identity, what makes them unfit to serve, how a running
server takes a renewed certificate, and what a client is prepared to trust — so that it is
written, tested and corrected in one place.

### Target Users
- The owner's NIO servers and clients. Six packages depend on 0.2.1 (checked 2026-11-13, each
  `.upToNextMinor(from: "0.2.1")`): FleetWatch, ijs-dashboard-server, SwiftHTTPService,
  SwiftPushHub, SwiftDiagnosticsHub, SwiftPenTest. (An earlier count of seven included
  `FleetWatch-infoplist`, which is a second checkout of FleetWatch and not another package.)
- Also on SwiftTLSKit, found later the same day (`.upToNextMinor(from: "0.2.0")`): IconquerClient,
  IconquerServer, IconquerTournament, IconquerCLI (in `Swift/`, one level above `Tools/`); and
  swiftMoE (0.2.1, with SwiftHTTPService 0.6.0). **Eleven packages depend on SwiftTLSKit.**
- Named in the original plan and **not adopters**: SwiftMCPServer, SwiftMCPClient and VaultMCP
  have no SwiftTLSKit dependency. ~~"Not checked… not in the workspace."~~ That line was wrong:
  all of them are on this machine. The first search looked in `Tools/` only, then checked a
  hard-coded list of names. They were found by scanning every `Package.swift` for
  `SwiftTLSKit`, which is what should have been done first.

### Key Differentiators
- **A half-configured identity is an error, never plaintext.** The copies this replaces built
  a TLS context only `if let certPath, let keyPath`, so passing one of the two served
  plaintext without a word.
- **Refusals are typed and name the path, never the contents.**
- **No way to switch verification off.** The client API has no "trust anything" case.
- **Configuration only.** No sockets, no event loops, no listener framework.

---

## Architecture

### Technology Stack
- **Language:** Swift 6.2+ (tools-version 6.2, matching every sibling package)
- **Build System:** Swift Package Manager
- **Testing:** Swift Testing framework
- **Concurrency:** Swift 6 strict concurrency throughout; no `@unchecked Sendable`, no
  `nonisolated(unsafe)`
- **Platforms:** macOS 14+, iOS 17+, tvOS 17+, visionOS 1+. Tested on macOS arm64; both
  products built for generic iOS, tvOS and visionOS devices with `xcodebuild`. Built and tested
  on Linux (x86_64 and arm64; Swift 6.2 and latest) by CI since 2026-11-11, and locally over ssh
  with `scripts/linux-test.sh` (starscream.local: Ubuntu 26.04, x86_64, Swift 6.4.2 and 6.2.4, 203 tests;
  1.0.1). Builds against Musl (x86_64, aarch64) as of 1.0.1; build-only, the static SDK has no `Testing`.
- **Products:** `SwiftTLSKit` (the library) and `SwiftTLSKitTestSupport` (for consumers' test
  targets).
- **Dependencies of `SwiftTLSKit`:** swift-nio 2.105.0+ (`NIOCore`, `NIOConcurrencyHelpers`,
  `NIOTLS`), swift-nio-ssl 2.37.6+ (`NIOSSL`), swift-crypto 5.1.2+ (`Crypto`, for
  SHA-256; raised from `3.0.0..<5.0.0` in 1.1.0, 2026-11-23 — a portfolio-wide minimum decided
  across every consumer, not specific to this package).
- **Dependencies of `SwiftTLSKitTestSupport` only:** swift-certificates, swift-asn1. They were
  test-only until the test-support product; the library target still must not import them.
  This package's own tests add `NIOPosix` and `NIOEmbedded`.
- **Public interface and NIO:** the NIO types left in it are `ChannelPipeline.SynchronousOperations`,
  `any ChannelHandler`, and NIOSSL's `TLSConfiguration` in `ClientTrust.makeTLSConfiguration`.
  ~~A move to NIO 3 or NIOSSL 3 would be package 2.0 (`StabilityPolicy.md`).~~ 2.0.0 came first,
  for another reason (two defaults; see Current Status), and is still on NIO 2 and NIOSSL 2. A
  move to NIO 3 or NIOSSL 3 would be the next major version.
- **Repository:** public since 2026-11-13, so that CI runs on GitHub's hosted runners.
- **No dependency on any other package of the owner's, and no logging dependency.** The first
  is why the test-support product ships its own seeded generator (`SeededGenerator`) rather
  than using SwiftDeterminism. (Until 2026-10-09 this read "the suite carries its own": the
  generator was a file in the test target, and each adopter had copied it.)

### Module Structure

```
Sources/SwiftTLSKit/
├── ServerIdentity.swift            the two paths; resolve(…), load(now:), in-memory validation (package)
├── IncompleteServerIdentity.swift  the one thing resolve throws
├── ServerIdentityError.swift       every refusal load makes, typed, with its message
├── PEMFile.swift                   open / fstat / read, with the key's mode, owner, ACL (macOS)
│                                   and ancestor-directory checks (internal)
├── DERSubjectAlternativeNames.swift  reads DNS names and addresses from a certificate's DER (internal)
├── PrivateKeyFileDigest.swift      what the key file held, comparable and unprintable (internal)
├── CertificateSummary.swift        names, validity, SHA-256 fingerprints
├── ServerTLSContext.swift          MinimumTLSVersion, ServerTLSOptions, ServerTLSContext
├── KeyExchangeGroups.swift         the two group lists: hybrid and P-384, or the library's
├── ReloadableServerTLS.swift       the current context, ReloadMode, reload, ReloadOutcome
├── SuggestedLogLevel.swift         info / notice / warning, with no logging dependency
├── ClientTrust.swift               CertificateSource, ClientTrust, resolution of roots
├── ClientTrustError.swift          every client-side refusal
├── ClientTLSContext.swift          the client context and its handlers
├── ClientHandshakeFailure.swift    classifies an error from a failed client handshake
├── CertificatePin.swift            a SHA-256 pin on a certificate or public key
├── PinVerificationHandler.swift    checks the pin after the handshake (internal)
├── BindExposure.swift              TLS / loopback plaintext / exposed plaintext
├── Loopback.swift                  isLoopback(host:), the one definition
├── IPAddressLiteral.swift          IPv4 / IPv6 literal parsing (internal)
└── SwiftTLSKit.docc/               landing page and five articles (Serving, Reloading, Client,
                                    DesignNotes, StabilityPolicy)

Sources/SwiftTLSKitTestSupport/
├── TestAuthority.swift             an authority, and the leaves it issues
├── TestLeaf.swift                  a leaf, its PEM and digests, serverContext(options:now:)
├── TestInstant.swift               the fixed dates, and why they are those dates
├── TestKeyMaterial.swift           the injected generator; TestKeyCurve (P-384, the default
│                                   since 2.0.0, and P-256 by name); TestCertificateError
├── SeededGenerator.swift           SplitMix64 for a test to seed; not for secrets
└── InMemoryServerIdentity.swift    a renewable identity and a reloader, with no files
```

### Key Types

| Type | Purpose |
|------|---------|
| `ServerIdentity` | Names a PEM certificate chain and private key; `resolve` turns two optionals into nil, an identity, or a thrown `IncompleteServerIdentity` |
| `IncompleteServerIdentity` | Half a pair: which half was given, its path, and a message that can name the consumer's own settings |
| `LoadedServerIdentity` | An identity read from disk and found fit to serve; the only input a server context accepts |
| `ServerIdentityError` | Typed refusals from loading: unreadable, not a regular file, too large, key permissions, key owned by another user, key in a writable directory, key with an ACL (macOS), empty or damaged chain, damaged key, key mismatch, expired, not yet valid |
| `CertificateSummary` | Leaf subject alternative names (DNS and addresses; IPv6 as RFC 5952), validity, certificate and public-key SHA-256 |
| `ServerTLSOptions`, `MinimumTLSVersion` | TLS 1.2 minimum (or 1.3 only), ALPN list, key-exchange groups |
| `KeyExchangeGroups` | Which key-exchange groups a server or client context offers: `.postQuantumHybridAndP384` (X25519MLKEM768, secp384r1; the default since 2.0.0) or `.libraryDefault` (swift-nio-ssl's list; the default through 1.1.0). Two values, no initialiser |
| `ServerTLSContext` | The server context and `makeHandler()` / `addHandler(to:)`. The `NIOSSLContext` is `package`-level |
| `ReloadableServerTLS`, `ReloadMode`, `ReloadOutcome` | Owns the current context; `reload()`, `reloadIfChanged()` (chain and key file), `reloadOnEach(_:mode:report:)` |
| `SuggestedLogLevel` | What `ReloadOutcome.suggestedLogLevel` returns: info, notice, warning |
| `ClientTrust`, `CertificateSource` | System roots, additional roots, only roots, or pinned — never "trust anything" |
| `CertificatePin` | SHA-256 of a certificate or of its SubjectPublicKeyInfo. `ClientTrust.pinned` takes a list, any one of which may match (how a leaf is rolled over); an empty list is `noPins` |
| `ClientTLSContext` | The client context; `addHandlers(to:serverHostname:)` with SNI and hostname verification |
| `ClientTrustError` | Typed client refusals, including `pinMismatch` and `noPeerCertificate` |
| `ClientHandshakeFailure` | Classifies a failed client handshake: not trusted, hostname mismatch, pin mismatch, peer does not speak TLS, no shared version, other |
| `BindExposure` | Classifies a bind host and TLS flag as TLS, loopback plaintext, or exposed plaintext |
| `isLoopback(host:)` | The one definition of loopback, for a bind host or a dial host |
| `TestAuthority`, `TestLeaf`, `TestInstant`, `TestKeyCurve` (test support) | Certificates generated when tests run, from an injected generator, dated before Apple's 825-day rule; keys on P-384 (the default since 2.0.0) or, asked for by name, P-256 (the default through 1.1.0) |
| `InMemoryServerIdentity` (test support) | A server context and a renewable reloader built from memory |
| `SeededGenerator` (test support) | SplitMix64 from a seed, for `TestAuthority`'s `generator:`; predictable by design, never for a secret |

### Data Flow

```
Server
  --tls-cert? --tls-key?
        │  ServerIdentity.resolve            nil ─▶ no identity ─▶ BindExposure.classify ─▶ the server decides
        ▼                                    throws IncompleteServerIdentity for one of two
  ServerIdentity
        │  load(now:)                        throws ServerIdentityError
        ▼
  LoadedServerIdentity ─▶ ServerTLSContext ─▶ ReloadableServerTLS.current
                                                   │ addHandler(to:)   per connection
                                                   ▼
                                             a TLS handler (any ChannelHandler)
  reload() / reloadIfChanged() ─▶ load + build ─▶ swap, or keep the old one and return the error
  reloadOnEach(triggers, mode:)  ─▶ one of the two per trigger; outcome.suggestedLogLevel

Client
  isLoopback(host:) ─▶ may this host be dialled in plaintext?   (the client decides)
  ClientTrust ─▶ ClientTLSContext ─▶ addHandlers(to:serverHostname:)
                                        ├─ NIOSSLClientHandler   (chain + hostname, always)
                                        └─ PinVerificationHandler (pinned trust only)
  an error before the handshake completes ─▶ ClientHandshakeFailure(error)

Tests (a consumer's, and this package's)
  generator ─▶ TestAuthority ─▶ TestLeaf ─▶ serverContext(now:)            in memory
                    │               └────▶ InMemoryServerIdentity ─▶ reloadableServerTLS(now:)
                    └─▶ clientContext()
```

---

## Core Architectural Decisions

1. **Configuration, not a listener framework.** The package produces values and NIO handlers;
   the consumer keeps its own bootstrap.
2. **A server context can only be built from a loaded identity**, so no path from two strings
   to a TLS listener skips validation.
3. **Time is a parameter.** Nothing in the library reads the clock; validity checks take the
   current time from the caller.
4. **Errors are typed and carry paths, never file contents.** The key's parse error is
   discarded rather than wrapped.
5. **No logging in the library.** It returns describable values; the consumer logs them.
6. **The reloader is a class with a lock, not an actor**, because a channel initializer is
   synchronous.
7. **No file watcher.** Triggers are explicit; see the Reloading article for why.
8. **A pin is an additional check after the handshake**, because NIOSSL's verification
   callback replaces chain validation rather than adding to it. (NIOSSL also has an
   additional-verification callback that runs before the handshake completes, which would close
   the window; it is `_`-prefixed, the same fragility decision 20 avoids. The window leaks
   nothing: the handler holds every write and releases no read until the pin has matched.)
9. **Test certificates are generated when the tests run.** No private key file is checked in.
10. **An error type is exactly as wide as what throws it.** `resolve` throws
    `IncompleteServerIdentity`; `ServerIdentityError` holds only what loading can refuse.
    (0.1.0 had one type for both. Adopters showed why that was wrong.)
11. **A message says only what is true for every consumer.** The half-pair message does not
    say what happens with neither half, because that is the consumer's decision.
12. **"Unchanged" means both files.** Change detection covers the key file, by a digest that
    can be compared and cannot be printed.
13. **A trigger's meaning is stated at the call site.** `reloadOnEach` takes a `ReloadMode`
    with no default.
14. **In-memory identities are for tests.** The entry points are `package`, reached through
    `SwiftTLSKitTestSupport`; a server's key is on disk and the permission check is the point.
15. **The package has no randomness of its own.** Test support takes the caller's generator.
    It ships one a caller may construct, `SeededGenerator`, and constructs none itself.
16. **BoringSSL's errors are read from an error that is structurally one** — not by searching
    an error's text for a reason name. *Amended 2026-11-13:* first by the packed code alone;
    now by the code **and** the reason name, because NIOSSL has no typed path (investigated:
    `BoringSSLInternalError` keeps both private, and cannot be constructed outside NIOSSL) and
    BoringSSL renumbers reasons. The name is read by position (the fifth `:` field, its first
    word, compared whole), not searched for. Where the two disagree the answer is `other`.
17. **A private key is refused if somebody else can replace it, not only if somebody else can
    read it.** Owner, writable ancestor directory, and (macOS) ACL, each typed. Chosen over a
    documented limit because a key at `0600` that another user can swap serves their identity
    at the next reload. It can refuse a server that used to start; the message says how to fix it.
18. **Enumerations are closed.** A new case is a major version; a new capability (client
    certificates, encrypted keys) arrives as a new type. The last cases were added before
    1.0. The text of a `description` is not API. (2.0.0 was a major version and added none.)
19. **The public interface names as little of NIO as it can.** NIOSSL's context and parsed
    certificates are `package`-level; handlers are `any ChannelHandler`. `makeHandlers` is
    `package`, since a pinned trust has two handlers and a caller who added one lost the pin.
20. **Certificate names are read from the DER, here, not from NIOSSL's underscored API and not
    with swift-certificates in the library target.** A bounded reader with no recursion; its
    tests compare it with swift-certificates. A name that cannot be printed safely is left out.
21. **CI builds and tests; the quality gate stays a local hook.** `quality-gate` is the owner's
    tool and is not installed on runners.
22. **A default is part of what a declaration means, and changing one is a major version.**
    2.0.0 changed two (the key-exchange group list, the curve of a test key) and no signature.
    The first was prepared as an exception inside 1.x, as a security change in the allowed
    direction; the owner's decision was that a default which can refuse an existing connection
    is breaking whatever its direction, and it was released as 2.0.0.
23. **The package's defaults agree with each other.** With nothing named, the test leaf is on a
    curve the default client accepts under every TLS version: P-384, since the default group
    list has secp384r1 and not secp256r1. P-256 stays in test support by name, to test what the
    lists do with one.

The reasoning for each, and where the code forced a deviation from the first design, is in
`Sources/SwiftTLSKit/SwiftTLSKit.docc/DesignNotes.md`.

---

## Current Status

### What's Working
- [x] SwiftTLSKit
- [x] SwiftTLSKitTestSupport
- [x] Vendored guidelines, hooks, gate configuration
- [x] `BindExposure`
- [x] `ServerIdentity.resolve` and `load(now:)`, with every refusal typed and tested
- [x] `ServerTLSContext` and the one-line pipeline helper
- [x] `ReloadableServerTLS`: reload, reload-if-changed, trigger loop
- [x] `ClientTrust` (system, additional, only, pinned) and `ClientTLSContext`
- [x] Loopback handshake tests between the package's own server and client halves
- [x] DocC catalogue with four articles; README; CHANGELOG
- [x] 0.1.0
- [x] First adopters: IconquerServer (`feat/tls`, PR #4) and IconquerClient (`feat/wss`, PR #2)
  moved to 0.1.0
- [x] Adopter feedback, on `feat/adopter-feedback` — released as **0.2.0**, 2026-10-06:
  - [x] swift-crypto 3.0.0..<5.0.0 — superseded 2026-11-23: see `from: "5.1.2"` under 1.1.0 below
  - [x] `reloadIfChanged` covers the key file; `ReloadMode`; `reloadOnEach(_:mode:report:)`
  - [x] `IncompleteServerIdentity` (source break)
  - [x] `isLoopback(host:)`
  - [x] `ClientHandshakeFailure`
  - [x] `SwiftTLSKitTestSupport`
  - [x] tvOS 17, visionOS 1
  - [x] `ReloadOutcome.suggestedLogLevel`
- [x] **0.2.1**, 2026-10-09:
  - [x] The stated reason for refusing a leading-zero octet corrected (`inet_aton` is the
    octal reader, not `getaddrinfo`); the rule itself pinned by a test that names no resolver
  - [x] `SeededGenerator` in `SwiftTLSKitTestSupport`
- [x] **Readiness for 1.0, 2026-11-11 to 2026-11-13** (`project/plans/upcoming/SwiftTLSKit-1.0-readiness.md`):
  - [x] CI on Linux (x86_64, arm64; Swift 6.2 and latest), macOS, and iOS/tvOS/visionOS device
    builds (PR #4). ~~Linux needed no source change.~~ That held for Glibc, the only libc CI built. Musl did
    not compile (`IPAddressLiteral` named an `in6_addr` member that differs per libc); fixed in 1.0.1.
  - [x] Subject alternative names read from the DER, not NIOSSL's underscored API (PR #5)
  - [x] `ClientHandshakeFailure` reads the reason name as well as the number (PR #6)
  - [x] Independent security review: a fail-open in `isLoopback` for a host with a NUL byte,
    fixed, and four more (PR #7; `security_review_1.0.md`)
  - [x] A key is refused for owner, writable ancestor directory, or an ACL; `noPeerCertificate`;
    the NIO surface narrowed; the enums closed (PR #8; `api_audit_1.0.md`)
  - [x] `StabilityPolicy.md`; this reconciliation
  - [x] Tagged `1.0.0-beta.1`, 2026-11-13
  - [x] Tagged `1.0.0`, 2026-11-14
  - [x] Tagged `1.0.1`, 2026-11-21 (Musl build fix, zoned-literal rule, local Linux verification; PR #14)
  - [x] Tagged `1.1.0`, 2026-11-23: swift-crypto floor raised from `3.0.0..<5.0.0` to `from: "5.1.2"` —
    a portfolio-wide minimum decided across every consumer (crypto releases are usually security
    fixes; the owner's rule is to stay current), not a finding specific to this package. No source
    or public API change; the 205 tests pass unchanged on 5.1.2. A package that depends on
    SwiftTLSKit 1.1.0 must itself allow swift-crypto 5.1.2 or later.
- [x] **2.0.0, prepared 2026-12-08 on `release/2.0.0`; not tagged and not pushed when this was
  written** — a move away from 256-bit curves. (The first four items were written as
  "Unreleased, on `feat/pq-groups-multipin` (not merged, not tagged)"; that branch is on `main`
  since, and they are in this release.)
  - [x] `KeyExchangeGroups`, opt-in through new forms of `ServerTLSOptions.init`,
    `ClientTLSContext.init` and `ClientTrust.makeTLSConfiguration`; handshake tests on both sides
    that read the negotiated group from the ServerHello, since swift-nio-ssl does not expose it
  - [x] `SwiftTLSKitTestSupport` issues P-384 leaves and authorities (`TestKeyCurve`); a suite that
    loads, serves, pins and reloads a P-384 leaf. The library target needed no change
  - [x] Rollover of a pinned leaf under test and documented. The pin list and `noPins` already
    existed (since 0.1.0); the brief this was done to said pins were single, which was not true of
    this package
  - [x] **The restricted list is the default** (the last commit on the branch, separate so that it
    can be dropped): a context that names no list offers X25519MLKEM768 and secp384r1 only, and
    `.libraryDefault` is the named way back. ~~A behaviour change inside 1.x, recorded as the one
    exception in `StabilityPolicy.md`.~~ It was not dropped, and it did not ship inside 1.x: the
    owner's decision was that a default which can refuse existing connections is a breaking
    change, so the release is 2.0.0 and not 1.2.0. `StabilityPolicy.md` is now *What 2.x
    promises* and says so. **Not done before it, and still not done: a survey of what the
    adopters' clients dial.**
  - [x] **Test support issues P-384 keys unless a test names P-256**, so that the defaults agree:
    a default client refused a default (P-256) test leaf under TLS 1.2. Breaking for a consumer
    with values pinned from a seeded generator, since a P-384 key draws 48 bytes where a P-256
    key drew 32; `keyCurve: .p256` for the authority and each leaf gives the 1.x values back,
    held against a certificate 1.x issued. This repository had no such literal; its scripted
    tests now script 48-byte draws, the tests that need a P-256 leaf ask for one, and
    `P256LeafTests` keeps the kit held to a P-256 leaf now that the rest of the suite is not on
    one.
  - [x] `cryptography-inventory.json`: the test-support `P256.Signing` entry, now recorded as
    opt-in. The `crypto-algorithm` checker is not in the installed gate (3.14.1), so the entry
    has not been checked by the tool on this branch.
  - [x] Verified: macOS arm64, Swift 6.4.3, 258 tests. **Not run on this branch:** Linux
    (`scripts/linux-test.sh`), the Musl build, the iOS, tvOS and visionOS device builds, and
    every adopter.

### What's Next
- [x] ~~First adopter (see Roadmap, Phase 2). Nothing depends on this package yet.~~ — six
  packages depend on 0.2.1, and five more on the 0.2.0 line (see Target Users).
- [x] ~~Merge `feat/adopter-feedback`, tag 0.2.0~~ (done 2026-10-06)
- [x] ~~Move the two adopters to it~~ — every adopter found on 2026-11-13 is on 0.2.1.
- [x] ~~Tag `1.0.0-beta.1`~~ — done 2026-11-13. Adopters do not receive it until they ask for it:
  a prerelease is never selected by `.upToNextMinor(from: "0.2.1")`.
- [ ] Move the adopters to the beta and record what each finds (results: Phase 2). **The
  criterion for 1.0.0** is that every adopter that has moved reports nothing that needs a source
  change to this package, and the security review's decisions still hold. Findings that would
  need a new case in a closed enum are the reason to keep the beta open. *Status 2026-11-14:*
  of eleven, **all eleven now build and pass their tests on the beta**. None has asked for a source
  change to SwiftTLSKit; one (swiftMoE) needed a test change because of SwiftHTTPService's API freeze.
  Six are on `main`, IconquerClient is released as a prerelease, and four (IconquerServer,
  IconquerTournament, IconquerCLI, swiftMoE) are committed or pushed on branches and not yet merged.
  The criterion is met by what was tested; what remains is landing the branches.
- [x] ~~Verify IconquerServer and IconquerTournament~~ — done after the Metal toolchain was
  installed (`xcodebuild -downloadComponent MetalToolchain`); the earlier failure was in
  `mlx-swift`'s shaders, before SwiftTLSKit, and on `main` too.
- [x] ~~Release IconquerClient on the beta~~ — `v0.3.0-beta.1`; IconquerCLI then moved onto it.
- [x] ~~Decide `ResponseStream.discard()` for swiftMoE~~ — it stays `package`; the test changed.
- [x] ~~Land the branches~~ — IconquerServer, IconquerTournament, IconquerCLI and swiftMoE are on
  `main`, 2026-11-14.
- [x] ~~Tag `1.0.0`~~ — done 2026-11-14, once the branches had landed. It is 1.0.0-beta.1 with the
  NIO minimums raised.
- [ ] Move the adopters from `exact: "1.0.0-beta.1"` to `from: "1.0.0"` (a minimum, so that
  pinning exactly stops being the norm). *Status 2026-11-14:* **done** for SwiftPenTest,
  IconquerServer, IconquerTournament, IconquerClient (released as `v0.3.0`, now on the stable
  SwiftTLSKit, so no longer a prerelease) and IconquerCLI (on IconquerClient `from: "0.3.0"`); each
  resolves SwiftTLSKit 1.0.0 and passed its own commit gate, and none was otherwise re-tested.
  **Open**, on purpose: SwiftHTTPService is moving to its own 1.0.0 and is in a soak, so it and what
  depends on it (SwiftPushHub, ijs-dashboard-server, SwiftDiagnosticsHub, FleetWatch, swiftMoE) were
  left alone. SwiftHTTPService's `main` already requires `upToNextMinor(from: "1.0.0")` and SwiftPushHub's
  `main` is on SwiftHTTPService beta.4; the rest still carry `exact` pins until that release lands.
  A package that requires SwiftTLSKit `from: "1.0.0"` cannot resolve alongside a SwiftHTTPService that
  pins the beta exactly, so these have to move in that order.
- [ ] Tag `2.0.0` on `release/2.0.0` once it is on `main`, and push. Before the tag: run Linux
  (`scripts/linux-test.sh`) and the device builds, which this branch has not had.
- [ ] Survey which outside servers the adopters' clients dial and what those servers offer.
  SwiftPenTest is the known case: it is a client whose purpose is to dial servers other people
  run, and it builds its contexts without naming a list.
- [ ] Move the adopters to 2.0.0. None receives it until it changes its requirement (most are
  `.upToNextMinor(from: "1.1.0")`, two are `from: "1.1.0"`). SwiftHTTPService has to move
  first, with a release of its own: every package that also depends on it is held below 2.0.0
  by its requirement.
- [x] ~~Build and test on Linux, then declare it.~~ Done 2026-11-11 (PR #4): all four Linux jobs
  green first time, 135 tests. The plan had expected failures to fix; there were none. (Glibc only: see 1.0.1
  for the Musl failure that CI did not build. The suite is 203 tests on Linux and 205 on macOS by 1.0.1.)

### Known limits
- ~~Not built or tested on Linux.~~ Built and tested in CI (2026-11-11). One branch is still
  unrun on Linux: see `ClientHandshakeFailure.wrongHostname(under:)` below.
- No mutual TLS; no encrypted private keys.
- ~~The key's owner is not checked, only its mode.~~ Checked, with every ancestor directory's
  write bits and (macOS) an ACL. **Not** checked: who *owns* those directories (a directory owned
  by another user and not writable by anyone else still lets its owner replace the key); the
  certificate chain at all (it is public). A leaf written without its intermediates is served
  until the next reload; the remedy is to rename a finished file into place, as certbot does.
- ~~`CertificateSummary.subjectAlternativeNames` depends on NIOSSL's underscored
  `_subjectAlternativeNames()`.~~ Read from the certificate's DER by `DERSubjectAlternativeNames`
  instead (PR #5, in 1.0.0-beta.1).
- ~~`ClientHandshakeFailure.wrongHostname(under:)` has a non-Apple branch that nothing here has
  run.~~ Run on Linux in CI since 2026-11-11: the wrong-hostname test expects
  `.hostnameMismatch` there, and passes on all four Linux jobs.
- `ClientHandshakeFailure` reads BoringSSL's error from the *text* of NIOSSL's description (the
  packed number and the reason name), because NIOSSL keeps both private. If NIOSSL changes the
  format of both, the result is `.other(description)`, never a wrong class; the handshake tests
  catch it, the compiler does not.
- A consumer of `SwiftTLSKit` alone still *resolves* swift-certificates and swift-asn1 —
  SwiftPM declares dependencies per package. It does not build or link them.
- This suite's test keys are reproducible from a seed in the repository (the gate requires a
  seeded generator in tests). They are trusted by nothing outside a test.
- ~~No CI workflow.~~ CI builds and tests on GitHub (since 2026-11-11). It does not run
  `quality-gate`, which is the owner's tool; the local hooks run the full gate on every commit
  and push. The repository is public (2026-11-13) so that hosted runners are available.
- Pinning is judged after the handshake, not during it (decision 8).
- The key-exchange group a connection negotiated is not reported: swift-nio-ssl does not expose
  it. A refusal for want of a shared group reaches a client as `ClientHandshakeFailure.other`,
  with BoringSSL's `SSLV3_ALERT_HANDSHAKE_FAILURE`; the enum is closed ~~for 1.x~~, and 2.0.0,
  which could have added a case, did not: the alert does not say what the server disliked.
- Under TLS 1.2 the group list is also the list of curves a certificate may be on. A TLS 1.2
  client without secp384r1 cannot be served a P-384 leaf on any list, and a client on the
  restricted list does not connect to a TLS 1.2-only server with a P-256 leaf. Both are held by
  tests. Which outside servers the adopters' *clients* dial, and what those servers offer, has not
  been surveyed, and 2.0.0 was prepared without that survey.

---

## Quality Standards

### Code Quality
- All code follows `coding_rules.md`
- TDD: failing tests before implementation
- Documentation for all public APIs
- No warnings in build output
- Quality gate: 0 errors, 0 warnings before every commit

### Documentation Quality
- DocC comments for all public functions
- Usage examples in documentation
- Articles for complex topics

---

## Collaboration Principles

### AI as Sparring Partner, Not Oracle

AI proposes; the human interrogates. High AI confidence triggers harder questions, not faster acceptance.

- **Interrogate confident outputs.** When the AI states something with certainty, ask for the counterargument before accepting.
- **Demand counterarguments.** Before locking in an approach, require an explicit case for the strongest alternative.
- **Sit with discomfort.** Resist the pull to take the first plausible answer.

This principle is operationalized in the **Adversarial Review** step of `design_proposal.md`.

---

## Roadmap

### Phase 1: 0.1.0 — the package
- [x] ~~Server identity, server context, reload, client trust, bind exposure~~ — shipped in
  0.1.0, 2026-10-06.

### Phase 2: Adoption — eleven packages depend on it (checked 2026-11-13)
Each replaces a hand-written copy. (This heading read "none started" when 0.1.0 was tagged,
"two of six started" until the manifests were read, and "seven packages" until it was found
that one of the seven was a duplicate checkout and that the Iconquer packages and swiftMoE had
been missed.)

**Results of moving to 1.0.0-beta.1**, 2026-11-13, each from the repository's `origin/main`:

| Package | Was | Now | Verified |
|---|---|---|---|
| SwiftHTTPService | 0.2.1 | beta.1, on `main` (its v1.0.0-beta.3) | tests pass; CI green on macOS and **Linux (Swift 6.2)** |
| SwiftPushHub | 0.2.1 | beta.1 + SwiftHTTPService beta.3, on `main` | landed by another session; not re-run here |
| ijs-dashboard-server | 0.2.1 | beta.1 + beta.3, on `main` | 504 tests pass |
| SwiftDiagnosticsHub | 0.2.1 | beta.1 + beta.3 + SwiftPushHub `d4a5fff`, on `main` | 358 tests pass |
| SwiftPenTest | 0.2.1 | beta.1, on `main` (`7fae62f`) | 11 tests pass |
| FleetWatch | 0.2.1 | beta.1 + beta.3, root and Xcode project resolved, on `main` | 1,044 tests pass; the app was not built in Xcode |
| IconquerClient | 0.2.0 range | beta.1, **released as `v0.3.0-beta.1`** (a prerelease, so `from: "0.2.0"` consumers do not receive it), on `main` | 53 tests pass |
| IconquerServer | 0.2.0 range | beta.1, committed on a local branch (`d9429e1`), not pushed | 156 tests pass (built once the Metal toolchain was installed) |
| IconquerTournament | 0.2.0 range | beta.1, committed on a local branch (`5aa3f66`), not pushed | 267 tests pass |
| IconquerCLI | 0.2.0 range | beta.1 + IconquerClient `0.3.0-beta.1`, committed on a local branch (`98bdb11`), not pushed | 376 tests pass |
| swiftMoE | 0.2.1 + SwiftHTTPService 0.6.0 | beta.1 + SwiftHTTPService beta.3, pushed on a branch (`27f8686`), not merged | 255 tests pass, after one test change (below) |
| SwiftMCPServer, SwiftMCPClient, VaultMCP | no dependency | — | not adopters |

What it found:
- **No source change was needed in any package that could be built**, and none uses an API this
  package changed (`makeHandlers`, `sslContext`, `certificateChain`, a `switch` over the enums
  that gained cases were all checked for, by search, before moving).
- **A package that reaches SwiftTLSKit through another cannot move alone.** SwiftHTTPService
  0.8.x and an older SwiftPushHub revision require SwiftTLSKit 0.2.x, which excludes the beta, so
  each of those adopters changed two or three pins at once, and a library that pins the beta
  exactly (IconquerClient) holds its own dependents back until it is released. This is
  expected of an exact-pinned prerelease; it makes SwiftHTTPService's versions part of this
  package's compatibility story.
- **swiftMoE's one source change came from SwiftHTTPService's API freeze, not this package.** Its
  tests called `ResponseStream.discard()`, which was `public` in SwiftHTTPService 0.6.0 and is
  `package` in 1.0.0-beta.3 (that package's changelog records it). The decision was that it need
  not be public. The test now runs the stream with a writer that throws on its first write, and
  asserts the same two things; a mutant that never runs the stream fails it. The
  discard-before-start path cannot be hit deterministically from a socket (a reset can arrive
  before any slot exists), so it stays covered by the transport-level test beside it.
- **Release naming.** A library that pins a prerelease exactly has to be released as a
  prerelease, or every `from:` consumer would be moved onto the beta without asking.
  IconquerClient shipped as `v0.3.0-beta.1`, not `0.2.1`.
- **SwiftHTTPService has load-sensitive tests**: under the same CPU load the beta failed 2 of 6
  full runs and 0.2.1 failed 3 of 6, on different loopback and HTTP/2 timing tests, and both pass
  8 of 8 on a quiet machine. Not caused by this package.
- **SwiftMCPServer still has the fail-open block** the package was built to remove
  (`if let certPath = tlsCertPath, let keyPath = tlsKeyPath` in `HTTPServerTransport`): given one
  of the two it serves plaintext. It has not adopted SwiftTLSKit.
- **Other sessions land migrations concurrently.** Four of the six `main` branches already had
  the move by the time a second one was prepared, and two checked-out repos had work in
  progress. A migration should start from `git fetch`.

Still to adopt, as planned in 0.1.0:
- [ ] SwiftMCPServer — replaces the `if let certPath, let keyPath` block in
  `HTTPServerTransport.connect()`, which serves plaintext when given one of the two
- [ ] VaultMCP web — replaces the second copy in `VaultMCPWebMain/main.swift` (it uses NIOSSL
  directly)
- [ ] SwiftMCPClient — `ServerTrust` maps onto `ClientTrust` case for case; its AsyncHTTPClient
  path takes `makeTLSConfiguration()`

Before a server moves to the beta: confirm on the deployment host that every deployed
`privkey.pem` is mode `0600`, **owned by the user the service runs as (or root)**, and in a
directory that only its owner can write (the key's own directory and every one above it).
`renew-certs.sh` installs them `0600`; a copy left by the script it replaced would be `0644`
and is refused. The owner and directory checks are new in the beta and can refuse a key that
loaded before.

### Phase 3: What the first adopters found — done on `feat/adopter-feedback`, unreleased
The plan for 0.1.0 did not have this phase. It assumed the API was right until an adopter
said otherwise, and two said otherwise the same day. Recorded as they reported it:
- [x] ~~`from: "3.0.0"` for swift-crypto excluded 4.x and downgraded a consumer~~
- [x] ~~A reload on a signal could report "unchanged" after a renewal; the documented SIGHUP
  snippet was built on it~~ — fixed both ways: detection covers the key file, and the trigger
  loop takes an explicit mode. The original claim that a *renewal could be missed* did not
  hold on inspection — a key that is not the leaf's is refused, so a new key implies a new
  chain — and the fix is recorded as what it is: "unchanged" now means both files.
- [x] ~~`resolve` threw the whole `ServerIdentityError` and promised plaintext~~ — a source
  break, taken deliberately.
- [x] ~~Both adopters used `BindExposure.classify` to ask "is this loopback", one of a dial
  host~~ — and writing the table found the definition too loose (`0127.0.0.1`, `[localhost]`,
  `::1%lo0`).
- [x] ~~The handshake classifier was test-only, so both re-derived it~~
- [x] ~~Both copied the test certificates and wrote keys to disk to get a server context~~
- [x] ~~tvOS and visionOS were not declared~~
- [x] ~~An adopter had to decide a failed reload's log level for itself~~
- [x] ~~README said the package resolves over SSH; it resolves over HTTPS too~~

### Phase 4: What the adopters found next — done on a branch, unreleased (intended 0.2.1)
- [x] ~~The documentation said `getaddrinfo` reads `0127.0.0.1` as octal~~ — an adopter
  measured it; it is `inet_aton`. The plan's own Phase 3 line above ("writing the table found
  the definition too loose") was right about the definition and silent about the reason,
  which is where the error was.
- [x] ~~Three test targets each carried a copy of SplitMix64~~ — shipped as `SeededGenerator`.
  This reverses a decision recorded at 0.2.0 ("a consumer brings its own generator"). It was
  made before anyone had brought one; all three brought the same one.

### Phase 5: 1.0 readiness — done 2026-11-13, beta pending
Planned in `project/plans/upcoming/SwiftTLSKit-1.0-readiness.md` against five gaps an outside
review named. All five shipped (Linux and CI; the underscored SAN API; the API audit and
freeze; the security review; documentation), and the review found more than the plan named:
- [x] ~~Linux: build, test, declare~~ — green first time.
- [x] ~~CI~~ — see Known limits for the one thing it does not run.
- [x] ~~`_subjectAlternativeNames()`~~ — replaced by a DER reader, which also fixed IPv6 text and
  made unprintable names safe to log.
- [x] ~~Underscored/string-parsed BoringSSL errors~~ — not in the named five; found while
  investigating the fourth. No typed path exists; both signals are now read.
- [x] ~~API audit and freeze~~ — enums closed; NIO surface narrowed.
- [x] ~~Security review~~ — one high-severity fail-open (a NUL byte in a host), found by a
  reviewer, not by the 0.2.1 tests, which had pinned every other spelling of loopback. The
  lesson recorded in the review: a table of known-bad spellings is not a review of the parser.
- [x] ~~The plan assumed adopters would auto-resolve a breaking 0.3.0~~ — wrong; every adopter
  pins `.upToNextMinor`. Recorded in the proposal where it was corrected.
- [x] ~~`1.0.0-beta.1`~~ tagged 2026-11-13; the adopters moved to it; `1.0.0` tagged 2026-11-14.

### Phase 6: 2.0.0 — the defaults (prepared 2026-12-08, tag pending)
None of this was on the roadmap; it came from a decision to move away from 256-bit curves.
- [x] ~~`KeyExchangeGroups`, opt-in~~ — shipped as planned, then:
- [x] ~~The restricted list as the default, as an exception inside 1.x~~ — shipped as the
  default, but **not** inside 1.x. The plan recorded it as "the one exception" to the stability
  policy and argued that a stricter default is a security change in the allowed direction. That
  was wrong about what makes a change breaking, and the release is a major version.
- [x] ~~Keep P-256 as the test-support default, "because the deterministic tests are built on
  it"~~ (the inventory's wording on 2026-12-08, earlier the same day) — reversed for 2.0.0. The
  cost it named was real: every seeded value moves. It was accepted, in a major version, so that
  the package's defaults stop disagreeing under TLS 1.2.
- [ ] Tag, after Linux and the device builds; survey the clients; move the adopters (What's Next).

### Future
- Pinning during the handshake, if NIOSSL stabilises its additional-verification callback.
- Checking who owns the directories above a key.
- A peer-certificate fingerprint after a client handshake, without naming
  `NIOSSLClientHandler`: both this suite and IconquerServer's test client read
  `peerCertificate` and hash it themselves. Not asked for; noticed while writing the
  migration notes.
- ~~Linux: build, test, declare.~~ Shipped 2026-11-11.
- Client certificates (mutual TLS) on the server side.
- ~~A CI workflow, if the repository gains a second contributor or a self-hosted runner.~~
  Shipped 2026-11-11 despite that bar: six packages now depend on this one, which is the case
  the bar was standing in for.

---

**Last Updated:** 2026-12-08 (later), reconciling for 2.0.0 on `release/2.0.0`, before any tag:
Technology Stack (the NIO 3 line said "would be package 2.0"; struck through, 2.0 came first),
module tree and Key Types (the default curve and the default group list), decisions 22 and 23,
Current Status (the "Unreleased, on `feat/pq-groups-multipin`" entry is now the 2.0.0 entry, with
"a behaviour change inside 1.x" struck through and the test-support default, the inventory and
what was and was not verified added), What's Next (tag, survey, adopters), two Known limits, and
a new Phase 6 in the Roadmap. Also reconciled: CHANGELOG 2.0.0 and its link references, README
(install line, "Moving to 2.0", the test-support curve, and a line that still said the product
ships no generator, untrue since 0.2.1), `StabilityPolicy.md` (now *What 2.x promises*),
`DesignNotes.md`, `capability_map.md`, `cryptography-inventory.json`. Not re-audited: the
adopters (their manifests were read for how they pin; none was built against this branch), the
Phase 2 table, and Platforms, since Linux and the device builds were not run. Previous entry:
2026-12-08, for the unreleased work on `feat/pq-groups-multipin`: module tree
(`KeyExchangeGroups.swift`, `TestKeyCurve`), Key Types (`KeyExchangeGroups`, the pin list, P-384 in
test support), a Current Status entry, and two Known limits (the negotiated group is not
observable through NIOSSL; the TLS 1.2 interaction between group list and leaf curve). Not
re-audited: the adopters, none of which was built against this branch. Previous entry: 2026-11-24, reconciling 1.1.0 (tagged 2026-11-23, one day late — this file was not
touched when the tag was cut): Technology Stack's swift-crypto line and the 0.2.0 Current Status
bullet it had recorded both still said `3.0.0..<5.0.0`; Current Status now has a 1.1.0 bullet
alongside 1.0.1's. Not re-audited: whether any adopter still pins below swift-crypto 5.1.2 — that
is this file's gap, not code; `CURRENT_LinuxSupport.md` closed out the same day (its target release,
1.0.1, shipped 2026-11-21 but the checklist itself was never marked done). Previous entry: 2026-11-21, 1.0.1 prepared: Linux verified locally over ssh (`scripts/linux-test.sh`, starscream.local), Musl IPv6 fix, zoned-literal rule, bare-box CA behaviour measured; Platforms, Current Status and the Linux line of Phase 5 reconciled ("Linux needed no source change" struck through: true for Glibc only), CHANGELOG 1.0.1 and link references, README, StabilityPolicy. Not re-audited: adopters' Linux builds (SwiftPenTest, SwiftPushHub, FleetWatch, SwiftDiagnosticsHub) and SwiftPenTest's resource-bundle behaviour on Linux. Previous entry: 2026-11-14 (later), the move from exact pins to `from: "1.0.0"` recorded: done for five adopters, open for SwiftHTTPService and its dependents until its 1.0.0. Previous entry: 2026-11-14, 1.0.0 tagged (CHANGELOG section and link references; README install and a "Moving to 1.0" section; What's Next and Phase 5 ticked, with the adopters' move from `exact: "1.0.0-beta.1"` to `from: "1.0.0"` as the remaining item). Earlier the same day: 2026-11-14, all eleven adopters verified on the beta: Phase 2 table and findings, What's Next and the 1.0.0 criterion updated (IconquerClient released as `v0.3.0-beta.1`; IconquerServer, IconquerTournament and IconquerCLI verified after the Metal toolchain; swiftMoE's test changed). Earlier, 2026-11-13 (later), adopter results recorded: Target Users corrected (eleven packages depend on SwiftTLSKit, not seven: one of the seven was a duplicate checkout, and five were missed; the earlier "not in the workspace" was wrong and is struck through), What's Next with the 1.0.0 criterion's status, Phase 2 rewritten with the results table and findings. Earlier the same day, 1.0.0-beta.1 tagged (CHANGELOG section and link references, status and What's Next ticked). Earlier the same day, reconciled for 1.0.0-beta.1 against the code on `main` after PRs #4–#8: Target Users (seven adopters read from their manifests; the rest marked unchecked), Technology Stack, module tree, type table, data flow, decisions 17–21 and 8, Current Status, What's Next (with the 1.0.0 criterion), Known limits (three struck, two added), Phase 2, new Phase 5. Also reconciled: `capability_map.md`. Not re-audited: the unchecked packages' current state. Before that: 2026-11-11, CI and Linux shipped (PR #4): Platforms, Known limits, What's Next and Future reconciled for Linux and CI only. Before that: 2026-10-09, 0.2.1 tagged (CHANGELOG section, link reference, README install line). Before that: 2026-10-09 — after 0.2.0, unreleased and intended as 0.2.1: the module tree,
type table, decision 15, Current Status and Roadmap (new Phase 4) reconciled against
`fix/loopback-reason-and-seeded-generator`, which adds `SeededGenerator` to the test-support
product and corrects the stated reason for the leading-zero rule. The "Tested on macOS arm64"
and Known limits lines were not re-audited. Previous entry:
2026-10-06, 0.2.0 tagged (CHANGELOG section, link references and README install line moved to 0.2.0); earlier the same day (adopter feedback: module structure, type
table, data flow and decisions 10–16 rewritten against the code on `feat/adopter-feedback`;
"nothing has adopted it" corrected to two adopters; Phase 2's first two items marked started,
not finished; Phase 3 added and struck through as done but unreleased; the claim in
the adopters' report that a renewal could be missed recorded as not holding. Previous entry:
0.1.0 — architecture, type table, status and roadmap written against the shipped code.)
