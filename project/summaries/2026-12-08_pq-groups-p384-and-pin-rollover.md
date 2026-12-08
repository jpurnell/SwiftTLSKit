# Session summary, 2026-12-08: key-exchange groups, P-384 leaves, pin rollover (unreleased)

Unattended session on `feat/pq-groups-multipin`, from `main` at 1.1.0. Local commits only: nothing
pushed, tagged or released.

## What was done
- **P-384 in test support.** `TestKeyCurve` (`.p256`, `.p384`); `TestAuthority.issueLeaf(keyCurve:)`
  and `TestAuthority(commonName:keyCurve:)`. A P-384 key is the next 48 bytes from the caller's
  generator. New suite `P384LeafTests`: load from disk (PKCS#8 and SEC 1), serve, pin, reload onto
  from P-256, P-384 authority. Digests are checked against the published base point (and 2G, which
  was derived by integer arithmetic and matched OpenSSL). The `SwiftTLSKit` target was not changed:
  it had no curve assumption.
- **`KeyExchangeGroups`.** Two values, no initialiser: `.postQuantumHybridAndP384`
  (`NIOTLSCurve.x25519_MLKEM768`, `.secp384r1`) and `.libraryDefault` (`TLSConfiguration.curves`
  left `nil`). Set through additional forms of `ServerTLSOptions.init`, `ClientTLSContext.init` and
  `ClientTrust.makeTLSConfiguration`. Confirmed in the resolved swift-nio-ssl 2.37.7 that its own
  list is X25519MLKEM768, x25519, secp256r1, secp384r1.
- **Pin rollover.** Found already present: `ClientTrust.pinned` takes a list, any pin matches, and
  an empty list is `ClientTrustError.noPins` at construction. Added rollover tests across a P-256
  and a P-384 leaf and a documentation section; no API.

## Found along the way
- swift-nio-ssl does not expose the negotiated group. The tests read the ServerHello's `key_share`
  extension off the wire (`Tests/SwiftTLSKitTests/Support/TLSWire.swift`), and the reader has its
  own tests against a ServerHello written from RFC 8446.
- Under TLS 1.2 the group list is also the curves a certificate may be on. A P-384 leaf is not
  served to a TLS 1.2 client that lacks secp384r1 (`WRONG_CURVE`), whatever the list; a restricted
  client does not connect to a TLS 1.2-only server with a P-256 leaf. Under TLS 1.3 neither holds.
- A refused offer is `NO_SHARED_GROUP` on the server and a `handshake_failure` alert at the client,
  which `ClientHandshakeFailure` reports as `.other`. A case of its own would be a major version.

## Verified
macOS arm64, Swift 6.4.3: 237 tests. Quality gate passed on each commit (pre-commit hook).

## Not verified / open
- Linux was not run (`scripts/linux-test.sh` needs a host; none was touched). Nor were the iOS,
  tvOS and visionOS device builds.
- No adopter was built against this branch.
- The minimum TLS version is still 1.2 by default. "TLS 1.3 by default" was not part of this work.
- Which outside servers the adopters' clients dial, and whether they offer X25519MLKEM768 or
  secp384r1, is unknown. It matters before a client is restricted.
- No real certificate was issued; the P-384 leaves are the test authority's.

## The default, as a separate last commit
The restricted list was then made the default (`KeyExchangeGroups.packageDefault`, one line, plus
documentation and `DefaultKeyExchangeGroupTests`). It is the last commit on the branch so that it
can be dropped; without it the list is opt-in and everything above still holds. It changes which
handshakes succeed for every adopter that names no list, on the server side and on the client
side, and the client side has not been surveyed. `StabilityPolicy.md` records it as the one
behaviour made stricter after 1.0.
