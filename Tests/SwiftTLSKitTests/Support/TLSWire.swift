import NIOConcurrencyHelpers
import NIOCore
import NIOSSL
import SwiftTLSKit
import SwiftTLSKitTestSupport

/// The bytes a peer sent, as they came off the socket and before TLS read them.
///
/// NIOSSL does not report which key-exchange group a handshake settled on, and BoringSSL's
/// `SSL_get_group_id` is not reachable through it. The ServerHello says so in the clear, so a
/// test that wants to know reads it there: this is shared between the handler that sees the
/// bytes and the test that asks about them afterwards.
final class WireRecording: Sendable {
    /// More than a ServerHello carrying an X25519MLKEM768 share (about 1.2 kB) and far less
    /// than a test could fill by accident.
    static let maximumBytes = 16_384

    private let storage = NIOLockedValueBox<[UInt8]>([])

    var bytes: [UInt8] {
        storage.withLockedValue { $0 }
    }

    func append(_ more: some Sequence<UInt8>) {
        storage.withLockedValue { bytes in
            bytes.append(contentsOf: more.prefix(max(0, Self.maximumBytes - bytes.count)))
        }
    }

    /// The group the server chose, read from the ServerHello this recording begins with.
    var serverHelloKeyShareGroup: UInt16? {
        TLSWire.serverHelloKeyShareGroup(in: bytes)
    }
}

/// Copies every inbound byte into a ``WireRecording`` and passes it on untouched. It belongs
/// at the very front of a pipeline, ahead of the TLS handler.
final class WireRecorder: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    private let recording: WireRecording

    init(_ recording: WireRecording) {
        self.recording = recording
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        recording.append(unwrapInboundIn(data).readableBytesView)
        context.fireChannelRead(data)
    }
}

/// Reads the one field these tests need from a TLS 1.3 ServerHello.
enum TLSWire {
    /// IANA "TLS Supported Groups" code points, written here from the registry and not taken
    /// from NIOSSL's constants, so that a test comparing the two is comparing two sources.
    enum Group {
        static let secp256r1: UInt16 = 0x0017
        static let secp384r1: UInt16 = 0x0018
        static let x25519: UInt16 = 0x001D
        static let x25519MLKEM768: UInt16 = 0x11EC
    }

    /// TLSPlaintext.type for a handshake record (RFC 8446 §5.1).
    private static let handshakeRecord: UInt8 = 22
    /// HandshakeType.server_hello (RFC 8446 §4). A HelloRetryRequest has the same type.
    private static let serverHello: UInt8 = 2
    /// ExtensionType.key_share (RFC 8446 §4.2).
    private static let keyShareExtension: UInt16 = 51
    private static let handshakeLengthBytes = 3
    private static let randomBytes = 32

    /// The group named by the `key_share` extension of the ServerHello that `bytes` begins with.
    ///
    /// In a ServerHello the extension is a group, a length and a share; in a HelloRetryRequest
    /// it is the group alone (RFC 8446 §4.2.8). Either way the first two bytes are the group the
    /// server selected, and that is what is returned. `nil` for anything that is not a
    /// ServerHello with that extension: a TLS 1.2 ServerHello has none, an alert is not a
    /// handshake record, and bytes that run out are not read past.
    static func serverHelloKeyShareGroup(in bytes: [UInt8]) -> UInt16? {
        var record = ByteBuffer(bytes: bytes)
        guard record.readInteger(as: UInt8.self) == handshakeRecord,
            record.readInteger(as: UInt16.self) != nil,
            let recordLength = record.readInteger(as: UInt16.self),
            var hello = record.readSlice(length: Int(recordLength)),
            hello.readInteger(as: UInt8.self) == serverHello,
            hello.readSlice(length: handshakeLengthBytes) != nil,
            hello.readInteger(as: UInt16.self) != nil,
            hello.readSlice(length: randomBytes) != nil,
            let sessionIDLength = hello.readInteger(as: UInt8.self),
            hello.readSlice(length: Int(sessionIDLength)) != nil,
            hello.readInteger(as: UInt16.self) != nil,
            hello.readInteger(as: UInt8.self) != nil,
            let extensionsLength = hello.readInteger(as: UInt16.self),
            var extensions = hello.readSlice(length: Int(extensionsLength))
        else { return nil }
        while let type = extensions.readInteger(as: UInt16.self),
            let length = extensions.readInteger(as: UInt16.self),
            var body = extensions.readSlice(length: Int(length))
        {
            if type == keyShareExtension {
                return body.readInteger(as: UInt16.self)
            }
        }
        return nil
    }
}

extension TestLeaf {
    /// A server context built straight from NIOSSL, offering exactly `curves`: a server that is
    /// not this package's, for asking what this package's *client* will and will not agree to.
    /// The key is parsed from memory and written nowhere.
    func bareServerContext(curves: [NIOTLSCurve]?, maximumVersion: TLSVersion? = nil) throws -> NIOSSLContext {
        var configuration = TLSConfiguration.makeServerConfiguration(
            certificateChain: try NIOSSLCertificate.fromPEMBytes(Array(chainPEM.utf8)).map { .certificate($0) },
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: Array(privateKeyPEM.utf8), format: .pem)))
        configuration.curves = curves
        configuration.maximumTLSVersion = maximumVersion
        return try NIOSSLContext(configuration: configuration)
    }
}

extension TestAuthority {
    /// A bare NIOSSL client configuration that trusts this authority and offers exactly
    /// `curves`: a client that is not this package's, for asking what a *server* refuses.
    func bareClientConfiguration(
        curves: [NIOTLSCurve]?, maximumVersion: TLSVersion? = nil
    ) throws -> TLSConfiguration {
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.trustRoots = .certificates(try NIOSSLCertificate.fromPEMBytes(Array(certificatePEM.utf8)))
        configuration.curves = curves
        configuration.maximumTLSVersion = maximumVersion
        return configuration
    }
}
