# Serving TLS

Turn two optional paths into a validated identity, and add TLS to each connection with one line.

## Overview

A server's TLS settings usually arrive as two optional strings — `--tls-cert` and `--tls-key`,
or two entries in a configuration file. There are three things those two optionals can mean,
and ``ServerIdentity/resolve(certificateChainPath:privateKeyPath:)`` gives each its own answer:

| Certificate chain | Private key | Result |
|---|---|---|
| absent | absent | `nil` — no identity was configured |
| present | present | a ``ServerIdentity`` |
| present | absent | throws ``IncompleteServerIdentity`` |
| absent | present | throws ``IncompleteServerIdentity`` |

The last two rows are why the function exists. Written as `if let certPath, let keyPath`, they
fall through to plaintext, and an operator who mistyped one flag is running an unencrypted
server that started without complaint.

``IncompleteServerIdentity`` is all `resolve` can throw. It carries the half that was given
and its path, and its message can be written in the server's own vocabulary:

```swift
import SwiftTLSKit

func identity(tlsCert: String?, tlsKey: String?) -> ServerIdentity? {
    do {
        return try ServerIdentity.resolve(certificateChainPath: tlsCert, privateKeyPath: tlsKey)
    } catch {
        print(error.description(certificateChainSetting: "--tls-cert", privateKeySetting: "--tls-key"))
        return nil
    }
}
_ = identity(tlsCert: "/certs/fullchain.pem", tlsKey: nil)
// Prints "--tls-cert was given (/certs/fullchain.pem) without --tls-key. A server identity needs both; one without the other is refused."
```

The first row is the caller's to interpret. `nil` says no identity was configured; it does not
say "serve plaintext". A server that would rather not start than listen unencrypted on a
public address asks ``BindExposure`` and refuses — see "Plaintext, and where it is bound"
below — and nothing in a message from this package tells its operator otherwise.

## Adopting it in a NIO server

Three pieces: resolve the settings, load the identity, and add the handler in the child
channel initializer.

```swift
import Foundation
import NIOCore
import SwiftTLSKit

/// At start-up. `nil` means "no identity was configured"; a thrown error means "do not start".
func makeServerTLS(certificatePath: String?, keyPath: String?) throws -> ReloadableServerTLS? {
    guard let identity = try ServerIdentity.resolve(
        certificateChainPath: certificatePath, privateKeyPath: keyPath)
    else { return nil }
    return try ReloadableServerTLS(identity: identity, now: { Date() })
}

/// In `ServerBootstrap.childChannelInitializer`, before the application's own handlers
/// or after them — the TLS handler is put at the front of the pipeline either way.
func addTLS(_ tls: ReloadableServerTLS?, to channel: any Channel) -> EventLoopFuture<Void> {
    channel.eventLoop.makeCompletedFuture {
        try tls?.addHandler(to: channel.pipeline.syncOperations)
    }
}
```

A server that never reloads can use ``ServerTLSContext`` directly; it has the same
`addHandler(to:)`. ``ReloadableServerTLS`` costs nothing extra and means a renewal does not
need a restart — see <doc:ReloadingWithoutRestart>.

## What is refused, and what the message says

`resolve` refuses one thing, as an ``IncompleteServerIdentity``:

| Refused | Message |
|---|---|
| One of the two paths | `A TLS certificate chain was given (PATH) without a private key. A server identity needs both; one without the other is refused.` |

``ServerIdentity/load(now:)`` — which ``ReloadableServerTLS`` and
``ServerTLSContext/load(_:options:now:)`` both call — refuses the following. Each is a
``ServerIdentityError`` whose description is the sentence shown, with the real path in it.

| Refused | Message |
|---|---|
| A file that cannot be opened | `Cannot read PATH: No such file or directory.` |
| A directory, FIFO or device | `PATH is not a regular file.` |
| A file over 1 MiB | `PATH is larger than 1048576 bytes, which no certificate chain or private key is.` |
| A key its group or others can reach | `The private key at PATH has mode 0644, which lets group or others read or write it. Run: chmod 600 PATH` |
| A key someone else owns | `The private key at PATH is owned by user 1234, who is neither the user running this process nor root, and so can read it and replace it.` |
| A key in a directory others can write | `The directory DIR, which holds or is above the private key at PATH, has mode 0777, which lets group or others add, rename or remove files in it, and so replace the key. Run: chmod go-w DIR` |
| A key with an access control list (macOS) | `The private key at PATH has an access control list, which can grant access its mode does not show. Run: chmod -N PATH` |
| A chain with no certificate | `PATH holds no certificates.` |
| A damaged certificate | `PATH holds a certificate that cannot be read as PEM.` |
| A damaged or encrypted key | `PATH does not hold a private key that can be read as unencrypted PEM.` |
| A key that is not the leaf's | `The private key at KEYPATH does not match the leaf certificate in CHAINPATH.` |
| An expired leaf | `The leaf certificate in PATH expired at 2026-01-01T00:00:00Z.` |
| A leaf not yet valid | `The leaf certificate in PATH is not valid until 2027-01-01T00:00:00Z.` |

No message contains anything read from a file. The key's own parse error is discarded rather
than quoted, so nothing derived from the key can reach a log.

### The private key's permissions

The key must not be readable or writable by its group or by others: any of the bits `0o077`
is refused, so `0600` and `0400` pass and `0640` does not. The check is `fstat` on the file
descriptor that is then read, not `stat` on the path, so the file examined is the file used.
A symbolic link is followed and the mode judged is the target's — certbot's `live/` directory
is symbolic links into `archive/`.

The certificate chain is public and may have any mode.

### Who can replace the key

A key at `0600` is not private if somebody else can swap it for their own: the next reload would
serve their identity. So the key's owner must be the user running the process or root, and no
directory from the key's own up to `/` may be writable by its group or by others — unless it has
the sticky bit, as `/tmp` does, where only a file's owner can rename or remove it. On macOS a key
with an access control list is refused too, because there the list is kept apart from the mode.
A symbolic link is followed first, so a certbot `live/` link is judged by `archive/`.

These can refuse a key that used to load. Each message names the directory or the owner and, where
there is one, the command that fixes it.

### Time is supplied by the caller

`load(now:)` takes the current time as an argument, and ``ReloadableServerTLS`` takes a
closure it calls at each load. Nothing in the package reads the clock. A server passes
`{ Date() }`; a test passes any instant it wants to ask about.

## Key files on Linux

The rules for the private key (no access for group or others, owned by the process's user or by
root, in a directory no one else can write to unless it is sticky) are the same on Linux, and
the common distribution defaults do not meet them. A key in `/etc/ssl/private` is typically
`root:ssl-cert` with mode `0640`, which is group-readable and is refused. A Let's Encrypt `live/`
key is a symlink to a root-owned `0600` file inside a `0700` directory, which a process running as
root can use and any other user cannot.

For a service that does not run as root, copy the key to a file the service owns, mode `0600`, from
the renewal's deploy hook, for example `install -m 0600 -o service -g service "$RENEWED_LINEAGE/privkey.pem" /var/lib/service/tls/key.pem`.
The check is not relaxed on Linux: a group-readable private key is what it exists to refuse. A
POSIX ACL appears in the group bits, so one that grants another user access is refused too.

## Logging what is being served

``CertificateSummary`` is there so a start-up log can say which certificate the server holds
and when it stops being valid. Everything in it is public information — names, dates and
fingerprints — so it can be logged in full:

```swift
import SwiftTLSKit
import os

func logServing(_ tls: ReloadableServerTLS, to logger: Logger) {
    logger.info("TLS enabled: \(tls.current.leaf.description, privacy: .public)")
}
```

## Protocol versions and ALPN

The minimum is TLS 1.2. ``ServerTLSOptions`` can raise it to TLS 1.3 only, and can list ALPN
protocols; it cannot lower it. Clients are not asked for a certificate.

```swift
import SwiftTLSKit

let strict = ServerTLSOptions(minimumVersion: .tls13, applicationProtocols: ["h2", "http/1.1"])
print(strict.applicationProtocols)
// Prints "["h2", "http/1.1"]"
```

## Key-exchange groups

The handshake agrees a key-exchange group, and what it protects is only as strong as that group.
``ServerTLSOptions/keyExchangeGroups`` says which groups the server will agree to, and unless it
is changed that is ``KeyExchangeGroups/postQuantumHybridAndP384``:

```swift
import SwiftTLSKit

print(ServerTLSOptions().keyExchangeGroups)
// Prints "X25519MLKEM768, secp384r1"
```

``KeyExchangeGroups/postQuantumHybridAndP384`` is X25519MLKEM768, then secp384r1, and nothing
else. A client that offers only x25519 or secp256r1 is refused during the handshake: it receives a
`handshake_failure` alert, and the server's side of the connection fails with BoringSSL's
`NO_SHARED_GROUP`.

``KeyExchangeGroups/libraryDefault`` leaves the list to swift-nio-ssl, which in 2.37 also offers
those two curves. It is the way back for a server that has to serve a client with neither of the
other groups, and it has to be named, so that the need is written down where the server is
configured:

```swift
import SwiftTLSKit

// Recorded need: the 2019 kiosk firmware offers x25519 and secp256r1 only.
let options = ServerTLSOptions(minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
print(options.keyExchangeGroups)
// Prints "the TLS library's default groups"
```

Three things to know about the restricted list on a server that outside clients reach:

- **A client needs one of the two groups.** A TLS 1.3 client with only x25519 and secp256r1 cannot
  connect. curl, Python on OpenSSL and on LibreSSL 2.8.3, and URLSession on macOS 15 and 27
  connected to a server offering only these two when that was tried on 2026-12-07; no other client
  has been tried.
- **TLS 1.2 has no hybrid**, so on this list a TLS 1.2 handshake is secp384r1 or nothing.
- **Under TLS 1.2 the group list is also the list of curves a certificate may be on.** A TLS 1.2
  client that does not offer secp384r1 cannot be served a P-384 leaf, whatever the server's list
  (BoringSSL: `WRONG_CURVE`); and a client on the restricted list will not accept a P-256 leaf from
  a server that speaks only TLS 1.2. Under TLS 1.3 the two are independent. (It is why
  `SwiftTLSKitTestSupport` issues P-384 leaves unless a test names P-256: the leaf a test gets by
  default is one a default client accepts under either version.)

The package cannot report which group a connection settled on: swift-nio-ssl does not expose it.
The package's tests read it from the ServerHello on the wire.

## Plaintext, and where it is bound

When there is no identity, ``BindExposure`` says what the plaintext listener exposes. It
decides nothing — whether exposed plaintext is a warning or a refusal to start is the
server's call:

```swift
import SwiftTLSKit

let exposure = BindExposure.classify(host: "0.0.0.0", tlsConfigured: false)
print(exposure)
// Prints "Plaintext on 0.0.0.0: this listener is reachable from other machines without TLS. Supply a certificate chain and private key, or bind to 127.0.0.1."
```
