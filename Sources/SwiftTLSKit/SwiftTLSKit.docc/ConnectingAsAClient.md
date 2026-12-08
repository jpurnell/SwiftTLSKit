# Connecting as a Client

Choose who may have signed the server's certificate, and name the server you expect.

## Overview

``ClientTrust`` says which certificate authorities a client accepts. Every case validates the
server's chain and checks the certificate against the hostname; they differ only in whose
signature counts.

| Case | Trusts |
|---|---|
| ``ClientTrust/systemRoots`` | the platform's root store |
| ``ClientTrust/additionalRoots(_:)`` | the platform's root store and the certificates supplied |
| ``ClientTrust/onlyRoots(_:)`` | the certificates supplied, and nothing else |
| ``ClientTrust/pinned(_:additionalRoots:)`` | as `additionalRoots`, and the leaf must also match a pin |

There is no case for "trust anything". A development server with a self-signed or privately
issued certificate is trusted by supplying that certificate, which is what `onlyRoots` and
`additionalRoots` are for.

## Adopting it in a NIO client

Build a ``ClientTLSContext`` once. In the channel initializer, add its handlers ahead of the
application's — for a WebSocket client, ahead of the HTTP handlers that perform the upgrade:

```swift
import NIOCore
import SwiftTLSKit

/// Once, at start-up.
func makeClientTLS() throws -> ClientTLSContext {
    try ClientTLSContext(trust: .systemRoots)
}

/// In `ClientBootstrap.channelInitializer`, for a `wss://` URL whose host is `host`.
func addTLS(_ tls: ClientTLSContext, to channel: any Channel, host: String) -> EventLoopFuture<Void> {
    channel.eventLoop.makeCompletedFuture {
        try tls.addHandlers(to: channel.pipeline.syncOperations, serverHostname: host)
    }
}
```

`serverHostname` is a `String`, not an optional. A name is sent as SNI and checked against
the certificate. An IP address cannot be sent as SNI, so none is sent, and the certificate is
checked against the address the channel is connected to — which has to appear among the
certificate's IP subject alternative names. An empty string is refused.

## A library that takes a TLSConfiguration

Some libraries build their own handlers and accept only a `TLSConfiguration`.
``ClientTrust/makeTLSConfiguration(minimumVersion:applicationProtocols:)`` produces one, with
verification left exactly as NIOSSL's client default sets it — full:

```swift
import NIOSSL
import SwiftTLSKit

func configuration(trustingPEMFile path: String) throws -> TLSConfiguration {
    try ClientTrust.onlyRoots([.pemFile(path)]).makeTLSConfiguration()
}
```

It throws ``ClientTrustError/pinsNeedHandlers`` for a pinned trust. A configuration cannot
carry a pin, and returning one without it would be a connection that looks pinned and is not.

## Key-exchange groups

A client context offers ``KeyExchangeGroups/postQuantumHybridAndP384`` — X25519MLKEM768 and
secp384r1 — unless it is given another list. ``KeyExchangeGroups/libraryDefault`` widens the offer
to swift-nio-ssl's own list, for a client that has to reach a server with neither:

```swift
import SwiftTLSKit

/// For a server that offers only x25519 and secp256r1. Say which, where this is called.
func reachingAnOlderServer(trust: ClientTrust) throws -> ClientTLSContext {
    try ClientTLSContext(
        trust: trust, minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
}
```

A server with neither group refuses the handshake, which reaches the client as
``ClientHandshakeFailure/other(_:)`` carrying BoringSSL's `SSLV3_ALERT_HANDSHAKE_FAILURE`; there is
no case of its own, because the enumeration is closed for 1.x and the alert does not say which
part of the offer the server disliked. Under TLS 1.2 the same list is also the curves the client
accepts a certificate on, so a restricted client and a TLS 1.2-only server with a P-256 leaf do
not connect. Know which servers a client dials: a server someone else runs may offer only x25519
and secp256r1, and a client built without naming a list will not reach it.

``ClientTrust/makeTLSConfiguration(minimumVersion:applicationProtocols:keyExchangeGroups:)`` is the
same choice for a library that takes a `TLSConfiguration`.

## Pinning

A pin is an extra condition on top of ordinary verification: after the chain and the hostname
have been checked, the server's own certificate must also have a particular SHA-256, either of
the whole certificate or of its public key.

```swift
import SwiftTLSKit

func pinnedTrust(publicKeySHA256: String) throws -> ClientTrust {
    .pinned([try CertificatePin.publicKey(sha256: publicKeySHA256)])
}
```

- Pin the **public key** to survive renewals that keep the key, and the **certificate** to
  require this exact issuance.
- Several pins are alternatives. Pin the current key and its successor to rotate without an
  outage. The two need not be alike: a pin on a P-256 leaf and a pin on the P-384 leaf that
  replaces it, or a certificate pin beside a public-key pin, are one set.
- No pins at all is ``ClientTrustError/noPins``, thrown when the context is built. An empty set
  is never read as "no pinning".
- The digests are the ones ``CertificateSummary/certificateSHA256`` and
  ``CertificateSummary/publicKeySHA256`` report on the server, so the value to pin can be
  read from the server's own start-up log.

### Rolling a leaf over

A client that pins one leaf stops connecting the moment the server serves another. To replace a
leaf — a P-256 one with a P-384 one, say — without that:

1. Issue the new leaf and take its digest (``CertificateSummary/publicKeySHA256``), without
   serving it yet.
2. Ship clients that pin both.
3. Serve the new leaf. ``ReloadableServerTLS`` does that without a restart.
4. When no client pinning only the old leaf is left, drop the old pin.

```swift
import SwiftTLSKit

func rolloverTrust(currentKeySHA256: String, nextKeySHA256: String) throws -> ClientTrust {
    .pinned([
        try CertificatePin.publicKey(sha256: currentKeySHA256),
        try CertificatePin.publicKey(sha256: nextKeySHA256),
    ])
}
```

A leaf that matches neither is ``ClientTrustError/pinMismatch(certificateSHA256:publicKeySHA256:)``,
which says what was served.

A pin never loosens anything. A certificate that matches a pin and chains to no trusted root
is refused, as is one presented for the wrong hostname.

### When the pin is checked

NIOSSL offers a verification callback, but it *replaces* chain validation rather than adding
to it. Enforcing a pin there would mean re-implementing validation, so the pin is checked by
a second handler immediately after the handshake completes. That handler holds every write
issued before its verdict, so no application byte is sent to a server that then fails the
pin; on a mismatch it fires ``ClientTrustError/pinMismatch(certificateSHA256:publicKeySHA256:)``
and closes the connection.

The consequence to know about is that the TLS handshake itself completes before the pin is
judged: a server that fails its pin sees a finished handshake followed by a close.

## When the handshake fails

A failed handshake arrives as whatever error came down the pipeline: NIOSSL's, BoringSSL's
underneath it, or this package's pin check. ``ClientHandshakeFailure`` sorts it into something
a caller can act on, so that a client does not need its own dependency on swift-nio-ssl to
name `NIOSSLExtraError`, or its own copy of the string `CERTIFICATE_VERIFY_FAILED`:

```swift
import SwiftTLSKit

func shouldOfferToRetryWithoutTLS(after error: any Error) -> Bool {
    // Only a peer that plainly is not a TLS server; never an untrusted certificate.
    ClientHandshakeFailure(error) == .peerDoesNotSpeakTLS
}
```

| Case | What happened |
|---|---|
| ``ClientHandshakeFailure/certificateNotTrusted`` | The chain does not lead to a trusted root, or is expired or otherwise invalid |
| ``ClientHandshakeFailure/hostnameMismatch`` | Trusted, but not issued for the host that was dialled |
| ``ClientHandshakeFailure/pinMismatch(certificateSHA256:publicKeySHA256:)`` | Valid for this host, and matched no pin; carries what was served |
| ``ClientHandshakeFailure/peerDoesNotSpeakTLS`` | The peer answered with bytes that are not TLS — usually a plaintext listener |
| ``ClientHandshakeFailure/noSharedProtocolVersion`` | No TLS version in common |
| ``ClientHandshakeFailure/other(_:)`` | Anything else, with the library's description; a peer that closed without answering is here |

Classify an error only from a connection whose handshake had not completed. The package's own
tests produce each row with a real handshake over loopback, so a change in what NIOSSL raises
is found there.

One row depends on the platform, and the next section says how.

## The system's roots on Linux

On Apple platforms ``ClientTrust/systemRoots`` is answered by the operating system. On Linux it is
answered by a CA bundle that NIOSSL looks for in fixed places (`/etc/ssl/certs/ca-certificates.crt`,
then `/etc/pki/tls/certs/ca-bundle.crt`, with `/etc/ssl/certs` as a directory) and reads once. The
`SSL_CERT_FILE` environment variable is not consulted.

A machine without one, such as a minimal container or a new VPS without the `ca-certificates`
package, cannot build a context that trusts the system. ``ClientTrust/systemRoots`` and
``ClientTrust/additionalRoots(_:)`` throw ``ClientTrustError/contextRejected(reason:)`` when the
context is made, not when a connection is attempted, and the reason can be empty. Install the
package (`apt-get install ca-certificates`). ``ClientTrust/onlyRoots(_:)`` needs no system store and
is unaffected.

A server name that is a literal address with a zone, such as `fe80::1%eth0`, is refused with
``ClientTrustError/invalidServerHostname(_:)`` on every platform: no certificate can name a zone.

## Development certificates on Apple platforms

When the system root store is consulted — every case except ``ClientTrust/onlyRoots(_:)`` —
NIOSSL verifies through Security.framework on Apple platforms, and Apple's policy applies to
every server certificate, whoever signed it: one issued on or after 1 July 2019 must be valid
for 825 days or fewer, and must carry the server-authentication extended key usage and a
subject alternative name. A long-lived development certificate trusted through
`additionalRoots` fails there with a verification error that does not say why. Either issue
it for 825 days or fewer, or trust it with `onlyRoots`, which verifies with BoringSSL.

On the same path a wrong hostname is reported as a certificate verification failure rather
than as NIOSSL's hostname error, because Security.framework judges chain and name together.
The connection is refused either way. In terms of ``ClientHandshakeFailure``:

| Trust | A trusted certificate for the wrong host, on an Apple platform | Elsewhere |
|---|---|---|
| ``ClientTrust/onlyRoots(_:)`` | ``ClientHandshakeFailure/hostnameMismatch`` | ``ClientHandshakeFailure/hostnameMismatch`` |
| ``ClientTrust/systemRoots``, ``ClientTrust/additionalRoots(_:)``, ``ClientTrust/pinned(_:additionalRoots:)`` | ``ClientHandshakeFailure/certificateNotTrusted`` | ``ClientHandshakeFailure/hostnameMismatch`` |

So a message shown for ``ClientHandshakeFailure/certificateNotTrusted`` should not say the
chain is untrusted and nothing more: under three of the four trusts, on an Apple platform, it
may be the name. ``ClientTrust/consultsSystemRoots`` tells the two rows apart, and
``ClientHandshakeFailure/wrongHostname(under:)`` returns the cell — which is what a test that
dials the wrong name on purpose should expect. "Elsewhere" is what NIOSSL does when BoringSSL
verifies the chain; this package is not built or tested off Apple platforms, so that column
is NIOSSL's documented behaviour rather than something observed here.
