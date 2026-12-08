# SwiftTLSKit

TLS configuration for SwiftNIO servers and clients, written once.

It holds the decisions that were being re-made in every server and client: which files are a
server's identity, what makes them unfit to serve, how a running server takes a renewed
certificate, and what a client is prepared to trust. It is configuration only — no sockets,
no event loops, no listener framework.

- **Half an identity is an error, never plaintext.** A certificate path without a key path
  throws. The code this replaces served plaintext in that case, silently.
- **An identity is judged before it is served**: missing files, a key others can read or
  replace (its mode, its owner, a directory above it that others can write), a key that does
  not match, an expired leaf — each a typed error naming the path, never the contents.
- **A renewed certificate does not need a restart.**
- **Client verification cannot be switched off.** There is no "trust anything" case.

## Requirements

- Swift 6.2 or later
- macOS 14, iOS 17, tvOS 17 or visionOS 1, or later. Tested on macOS (arm64); built for
  generic iOS, tvOS and visionOS devices with `xcodebuild`. Also built and tested on Linux
  (x86_64 and arm64, Swift 6.2 and the newest stable toolchain) by CI
  (`.github/workflows/ci.yml`), and verifiable without GitHub: `scripts/linux-test.sh` runs the
  suite on any Linux host you can ssh to (x86_64, Swift 6.4.2 and 6.2.4, 203 tests, as of 1.0.1;
  the changes in 2.0.0 were run on macOS arm64 only, 258 tests). Builds against Musl
  (`x86_64-swift-linux-musl`, `aarch64-swift-linux-musl`) as of 1.0.1; the static SDK cannot run
  the test suite, so that is a build check.

## Installation

```swift
dependencies: [
    .package(url: "https://github.com/jpurnell/SwiftTLSKit.git", from: "2.0.0"),
],
targets: [
    .target(name: "MyServer", dependencies: [
        .product(name: "SwiftTLSKit", package: "SwiftTLSKit"),
    ]),
    .testTarget(name: "MyServerTests", dependencies: [
        "MyServer",
        // Test targets only: certificates generated when the tests run.
        .product(name: "SwiftTLSKitTestSupport", package: "SwiftTLSKit"),
    ]),
]
```

The repository is public and resolves over **HTTPS**, as above, with no credentials. It also
resolves over **SSH** as `git@github.com:jpurnell/SwiftTLSKit.git`; the existing adopters use
whichever form they already had. Use one form throughout a dependency graph, so that the package
is not named by two URLs.

`from: "2.0.0"` is right: a 2.x release does not break source, and *What 2.x promises* in the
documentation says what that covers, which enumerations are closed, and what is not API. A
package that requires `from: "1.0.0"` or `.upToNextMinor(from: "1.1.0")` stays on 1.x until it
changes its requirement; 2.0.0 is never selected for it. (Before 1.0 a minor version could break
source, as 0.2.0 did, and `.upToNextMinor` was the safe pin. A package that still uses
`.upToNextMinor(from: "0.2.1")` stays on 0.2.1 until it changes its requirement.)

### Moving to 2.0

Nothing stops compiling: no public declaration was removed or reshaped. **Two defaults changed**,
and the CHANGELOG's 2.0.0 section has the migration in full.

- **A context that names no key-exchange groups offers X25519MLKEM768 and secp384r1 only.** A
  peer with only x25519 or secp256r1 is refused in the handshake. The old list is one argument
  away: `keyExchangeGroups: .libraryDefault`, where the context is built. Nobody has surveyed
  which outside servers adopters' clients dial; check what a server you do not run offers before
  moving a client that dials it.
- **Under TLS 1.2 only**, the group list is also the curves a certificate may be on: a P-384
  leaf cannot be served to a TLS 1.2 client that lacks secp384r1, and a client on the restricted
  list cannot reach a TLS 1.2-only server whose leaf is on P-256.
- **`SwiftTLSKitTestSupport` issues P-384 keys unless a test names a curve.** Every key, serial
  number and public-key digest a seeded test derives from a default authority or leaf has moved.
  A test with such a value written down either passes `keyCurve: .p256` to the authority and to
  each leaf, which gives the 1.x values back, or is re-pinned.
- A package that reaches SwiftTLSKit through another (SwiftHTTPService, SwiftPushHub,
  IconquerClient) cannot move before that package does: a requirement below 2.0.0 anywhere in the
  graph excludes it.

### Moving to 1.0

From **0.2.x**, the source-breaking changes are listed at the top of the 1.0.0-beta.1 section of
the CHANGELOG: three new `ServerIdentityError` cases and one `ClientTrustError` case, the handler
functions returning `any ChannelHandler`, and three members that are no longer public
(`sslContext`, `certificateChain`, `makeHandlers`). It also refuses a private key that 0.2.x
accepted if another user owns it, or if a directory above it can be written by group or others.

From the **1.0.0-beta.1** prerelease, change `exact: "1.0.0-beta.1"` to `from: "1.0.0"`. 1.0.0 is the
beta with the minimum NIO versions raised (swift-nio 2.105.0, swift-nio-ssl 2.37.6) and nothing else.

A package that reaches SwiftTLSKit through another (SwiftHTTPService, SwiftPushHub, IconquerClient)
moves when that package does, since each pins the version it was built against.

Two products:

| Product | For | Brings in |
|---|---|---|
| `SwiftTLSKit` | servers and clients | swift-nio, swift-nio-ssl, swift-crypto |
| `SwiftTLSKitTestSupport` | their test targets | the above, and swift-certificates and swift-asn1 |

swift-certificates is linked only by a target that asks for `SwiftTLSKitTestSupport`. SwiftPM
still fetches it when resolving, because dependencies are declared per package; it is not
built into, or linked by, anything that uses `SwiftTLSKit` alone.

## Server

```swift
import Foundation
import NIOCore
import NIOPosix
import SwiftTLSKit

// 1. Two optional settings become: no identity, an identity, or a thrown error.
let identity: ServerIdentity?
do {
    identity = try ServerIdentity.resolve(
        certificateChainPath: arguments.tlsCertPath,   // String?
        privateKeyPath: arguments.tlsKeyPath)          // String?
} catch {
    // `error` is an IncompleteServerIdentity: which half was given, and its path.
    fatalError(error.description(certificateChainSetting: "--tls-cert", privateKeySetting: "--tls-key"))
}

// 2. Load and validate. Throws rather than start a server it should not.
let tls = try identity.map { try ReloadableServerTLS(identity: $0, now: { Date() }) }

// 3. Say what plaintext exposes; the decision is yours.
let exposure = BindExposure.classify(host: host, tlsConfigured: tls != nil)
if exposure.isExposedPlaintext { /* warn, or refuse to start */ }

// 4. One line per connection.
let bootstrap = ServerBootstrap(group: group)
    .childChannelInitializer { channel in
        channel.eventLoop.makeCompletedFuture {
            try tls?.addHandler(to: channel.pipeline.syncOperations)
            // ...the application's handlers
        }
    }
```

A server and a client built this way offer two key-exchange groups: X25519MLKEM768, a
post-quantum hybrid, and secp384r1 as the only classical fallback. A peer offering only x25519
or secp256r1 is refused in the handshake. To serve or reach such a peer, for a need you can
name, ask for swift-nio-ssl's own list:

```swift
let options = ServerTLSOptions(
    minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
let tls = try ReloadableServerTLS(identity: identity, options: options, now: { Date() })
```

The *Serving TLS* and *Connecting as a Client* articles say what the restricted list means for
outside clients, for TLS 1.2, and for a client that dials servers someone else runs.

`resolve` returning `nil` means no identity was configured. It does not mean "serve
plaintext": whether to do that, and on which hosts, is the server's decision, and no message
from this package tells an operator otherwise.

What `load` refuses, with the exact messages, is in the *Serving TLS* article.

### Is this host loopback?

```swift
isLoopback(host: "127.0.0.1")   // true: localhost, 127.0.0.0/8, ::1, [::1], ::ffff:127.0.0.1
isLoopback(host: "0.0.0.0")     // false: the wildcard is every interface
isLoopback(host: "example.com") // false: names are not resolved
```

One definition for both ends: `BindExposure` uses it for a host a server binds, and a client
calls it directly for a host it dials. Anything two parsers could read differently —
`0127.0.0.1`, `127.1`, `::1%lo0` — is not loopback.

## Reload

```swift
// On a signal, an admin endpoint, a renewal hook - somebody asked: reload unconditionally.
await tls.reloadOnEach(hangups, mode: .always) { outcome in
    // swift-log; with os.Logger, switch on suggestedLogLevel instead.
    logger.log(level: Logger.Level(rawValue: outcome.suggestedLogLevel.rawValue) ?? .notice, "\(outcome)")
}

// On a timer - nobody asked: swap only if the chain or the key file changed.
await tls.reloadOnEach(ticks, mode: .ifChanged) { outcome in
    if case .unchanged = outcome { return }
    logger.notice("\(outcome)")
}

// Or once, directly:
let outcome = tls.reload()          // .reloaded / .failed(error, stillServing:)
```

A reload validates completely before it replaces anything. If the new files are bad, the old
identity keeps being served and the error is returned. Connections already open are not
touched.

`outcome.suggestedLogLevel` is `notice` for a reload, `info` for no change and `warning` for a
failure — a warning because the old identity is still served, and because a renewal is two
writes and a reload can land between them. Its raw values are swift-log's level names; the
package itself has no logging dependency.

`SIGHUP` wiring is the executable's; the *Reloading Without Restarting* article has the
snippet.

## Client

```swift
import NIOCore
import NIOPosix
import SwiftTLSKit

let tls = try ClientTLSContext(trust: .systemRoots)
// .additionalRoots([.pemFile("/etc/ca/dev.pem")])   system roots plus a private authority
// .onlyRoots([.pemFile("/etc/ca/dev.pem")])         that authority and nothing else
// .pinned([try .publicKey(sha256: "…")])            verified as usual, and the leaf must match
// .pinned([current, next])                          either pin: how a leaf is rolled over

let bootstrap = ClientBootstrap(group: group)
    .channelInitializer { channel in
        channel.eventLoop.makeCompletedFuture {
            try tls.addHandlers(to: channel.pipeline.syncOperations, serverHostname: host)
            // ...HTTP and WebSocket upgrade handlers
        }
    }
```

The hostname is required. A name is sent as SNI and checked against the certificate; an IP
address is checked against the certificate's IP names.

### When the handshake fails

```swift
switch ClientHandshakeFailure(error) {       // an error from before the handshake completed
case .certificateNotTrusted: ...             // untrusted, expired, or otherwise invalid chain
case .hostnameMismatch: ...                  // trusted, but issued for another host
case .pinMismatch(let certificateSHA256, let publicKeySHA256): ...   // what was served
case .peerDoesNotSpeakTLS: ...               // a plaintext listener answered
case .noSharedProtocolVersion: ...
case .other(let reason): ...                 // the library's description
}
```

A client does not need its own dependency on swift-nio-ssl, or its own copy of the string
`CERTIFICATE_VERIFY_FAILED`, to tell these apart.

On Apple platforms, when the system's roots are consulted (every trust except `.onlyRoots`),
Security.framework judges the chain and the name together, so **a certificate for the wrong
host is `.certificateNotTrusted`, not `.hostnameMismatch`**. `ClientTrust.consultsSystemRoots`
and `ClientHandshakeFailure.wrongHostname(under:)` say which to expect.

## Testing against it

`SwiftTLSKitTestSupport` gives a test target an authority, leaves, and a server context,
without a certificate dependency of its own and without writing a private key to disk:

```swift
import SwiftTLSKit
import SwiftTLSKitTestSupport

let authority = try TestAuthority(commonName: "Test Authority", generator: SeededGenerator(seed: 1))
let leaf = try authority.issueLeaf(dnsNames: ["localhost"])

let server = try leaf.serverContext(now: TestInstant.now)       // built in memory
let client = try authority.clientContext()                      // trusts that authority only

// A reloadable identity that a test can renew, also in memory:
let identity = InMemoryServerIdentity(leaf)
let tls = try identity.reloadableServerTLS(now: { TestInstant.now })
identity.replace(with: try authority.issueLeaf())
tls.reload()
```

- **The generator is yours.** Every key and serial number comes from the one you pass. A
  seeded generator makes a suite reproducible, and makes its test keys public — which is fine
  for an authority nothing trusts outside a test. `SeededGenerator` is one, shipped in the
  product since 0.2.1 so that a test target need not write its own.
- **Dates are fixed, and chosen.** Certificates run from 1 January 2019 to 2090 by default.
  Apple refuses a server certificate issued from 1 July 2019 with more than 825 days of
  validity whenever the system's roots are consulted, so a long-lived test certificate has to
  be dated before that; `TestInstant` has the dates and the reasoning.
- **P-384 unless you say otherwise**, since 2.0.0: the curve the package's default group list
  accepts under every TLS version. `authority.issueLeaf(keyCurve: .p256)` issues a leaf on P-256,
  and `TestAuthority(commonName:keyCurve:generator:)` puts the authority's own key there. Under
  TLS 1.2 a default client refuses a P-256 leaf, which is a thing a test may want to show.
- **Files when files are the point.** `leaf.chainPEM` and `leaf.privateKeyPEM` are there for
  tests of permissions, missing files and mismatched pairs.

## Documentation

```bash
swift package generate-documentation --target SwiftTLSKit
```

Articles: Serving TLS, Reloading Without Restarting, Connecting as a Client, Design Notes, and What 2.x Promises — what the package will not change, and what it does not do.

## Development

```bash
./scripts/bootstrap.sh     # once per clone: enables the git hooks
swift test
quality-gate --check all
```

Test certificates and keys are generated when the tests run. No private key file is checked
in. The suite's generator is seeded, so its test keys are the same on every run and are to be
treated as public; they belong to an authority that only a test's own client trusts.
The project follows the workflow in `development-guidelines/` (vendored, gitignored); see
`CLAUDE.md` and `project/master_plan.md`.
