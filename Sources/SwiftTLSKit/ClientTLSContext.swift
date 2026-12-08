import NIOCore
import NIOSSL

/// A TLS context for a client, built once from a ``ClientTrust`` and used for every connection.
///
/// Building it reads and parses every root, so nothing about what is trusted is left to be
/// discovered when a connection is made.
///
/// ## Adding TLS to a connection
///
/// Inside a `ClientBootstrap`'s `channelInitializer`, one line adds TLS, naming the server:
///
/// ```swift
/// import NIOCore
/// import SwiftTLSKit
///
/// func secure(_ channel: any Channel, with tls: ClientTLSContext, host: String) -> EventLoopFuture<Void> {
///     channel.eventLoop.makeCompletedFuture {
///         try tls.addHandlers(to: channel.pipeline.syncOperations, serverHostname: host)
///     }
/// }
/// ```
///
/// ## The server's name is not optional
///
/// `serverHostname` is a `String`, not a `String?`. A name is sent as SNI and the certificate
/// is checked against it. An IP address cannot be sent as SNI (RFC 6066), so for an address
/// none is sent and the certificate is checked against the address the channel is connected
/// to, which must appear among the certificate's IP subject alternative names.
public struct ClientTLSContext: Sendable {
    /// The trust this context enforces.
    public let trust: ClientTrust

    /// SHA-256 of each supplied root's DER encoding, as lowercase hex, in the order supplied.
    ///
    /// Empty for ``ClientTrust/systemRoots``. The value `openssl x509 -fingerprint -sha256`
    /// prints, without the colons — so what a client trusts can be shown and compared.
    public let rootFingerprints: [String]

    /// The key-exchange groups this context offers, most preferred first.
    public let keyExchangeGroups: KeyExchangeGroups

    private let sslContext: NIOSSLContext
    private let pins: [CertificatePin]

    /// Reads the trust's roots and builds the context, with the key-exchange groups at
    /// ``KeyExchangeGroups/postQuantumHybridAndP384``.
    ///
    /// - Parameters:
    ///   - trust: What to trust.
    ///   - minimumVersion: The oldest TLS version accepted. TLS 1.2 unless changed.
    ///   - applicationProtocols: The ALPN protocols offered, most preferred first.
    /// - Throws: ``ClientTrustError`` if a root cannot be read or the TLS library refuses the
    ///   configuration.
    public init(
        trust: ClientTrust,
        minimumVersion: MinimumTLSVersion = .tls12,
        applicationProtocols: [String] = []
    ) throws(ClientTrustError) {
        try self.init(
            trust: trust, minimumVersion: minimumVersion, applicationProtocols: applicationProtocols,
            keyExchangeGroups: .packageDefault)
    }

    /// Reads the trust's roots and builds a context that names its key-exchange groups.
    ///
    /// - Parameters:
    ///   - trust: What to trust.
    ///   - minimumVersion: The oldest TLS version accepted.
    ///   - applicationProtocols: The ALPN protocols offered, most preferred first.
    ///   - keyExchangeGroups: The groups offered. With
    ///     ``KeyExchangeGroups/postQuantumHybridAndP384`` a server that can only do x25519 or
    ///     secp256r1 refuses the handshake; ``KeyExchangeGroups/libraryDefault`` is how to reach
    ///     one.
    /// - Throws: ``ClientTrustError`` if a root cannot be read or the TLS library refuses the
    ///   configuration.
    public init(
        trust: ClientTrust,
        minimumVersion: MinimumTLSVersion,
        applicationProtocols: [String],
        keyExchangeGroups: KeyExchangeGroups
    ) throws(ClientTrustError) {
        let resolved = try trust.resolve()
        let configuration = resolved.configuration(
            minimumVersion: minimumVersion, applicationProtocols: applicationProtocols,
            keyExchangeGroups: keyExchangeGroups)
        do {
            self.sslContext = try NIOSSLContext(configuration: configuration)
        } catch {
            throw .contextRejected(reason: String(describing: error))
        }
        self.trust = trust
        self.keyExchangeGroups = keyExchangeGroups
        self.rootFingerprints = resolved.rootFingerprints
        self.pins = resolved.pins
    }

    /// The handlers that secure one connection to `serverHostname`.
    ///
    /// Not public, so that nobody can add only some of them: for
    /// ``ClientTrust/pinned(_:additionalRoots:)`` there are two, the TLS handler and the handler
    /// that checks the pin and holds application data until it has, and a pipeline given only
    /// the first connects with no pin. ``addHandlers(to:serverHostname:)`` adds them all, in
    /// order, ahead of the application's handlers.
    ///
    /// - Parameter serverHostname: The name or IP address of the server being connected to.
    /// - Returns: The handlers, outermost first.
    /// - Throws: ``ClientTrustError/emptyServerHostname`` or
    ///   ``ClientTrustError/invalidServerHostname(_:)``.
    package func makeHandlers(serverHostname: String) throws(ClientTrustError) -> [any ChannelHandler] {
        guard !serverHostname.isEmpty else { throw .emptyServerHostname }
        // A zone (`fe80::1%eth0`) is neither a name nor an address a certificate can carry. Sent as
        // a server name it would put an interface name in the SNI, which RFC 6066 forbids for a
        // literal address, and which Glibc's NIOSSL accepts without complaint.
        guard !IPAddressLiteral.hasZone(serverHostname) else { throw .invalidServerHostname(serverHostname) }
        // An address is not sent as SNI. NIOSSL then verifies the certificate against the
        // address the channel is connected to.
        let serverName: String? = IPAddressLiteral.isAddress(serverHostname) ? nil : serverHostname
        let tls: NIOSSLClientHandler
        do {
            tls = try NIOSSLClientHandler(context: sslContext, serverHostname: serverName)
        } catch {
            throw .invalidServerHostname(serverHostname)
        }
        guard !pins.isEmpty else { return [tls] }
        return [tls, PinVerificationHandler(pins: pins)]
    }

    /// Puts the TLS handlers at the front of a connection's pipeline.
    ///
    /// Call it on the channel's event loop — a channel initializer is.
    ///
    /// - Parameters:
    ///   - pipeline: The connection's pipeline.
    ///   - serverHostname: The name or IP address of the server being connected to.
    /// - Throws: ``ClientTrustError`` for a hostname that cannot be used, or whatever the
    ///   pipeline throws if a handler cannot be added.
    public func addHandlers(to pipeline: ChannelPipeline.SynchronousOperations, serverHostname: String) throws {
        try pipeline.addHandlers(try makeHandlers(serverHostname: serverHostname), position: .first)
    }
}
