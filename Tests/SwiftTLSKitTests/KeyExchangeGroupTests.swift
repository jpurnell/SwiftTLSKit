import NIOCore
import NIOSSL
import Testing
import SwiftTLSKit
import SwiftTLSKitTestSupport

/// What a refused key-exchange offer looks like from each side, stated from BoringSSL's
/// source and RFC 8446 and not from a run of these tests.
///
/// A TLS 1.3 server that shares no group with the ClientHello raises `SSL_R_NO_SHARED_GROUP`
/// (`tls13_server.cc`) and sends a `handshake_failure` alert (RFC 8446 §4.1.1). BoringSSL
/// reports a received alert as reason 1000 + the alert's number, and names number 40
/// `SSLV3_ALERT_HANDSHAKE_FAILURE`. A server held to TLS 1.2 by the client reaches the same
/// alert by another road: with no shared curve no ECDHE suite is usable, which is
/// `SSL_R_NO_SHARED_CIPHER`.
private enum Refusal {
    static let serverNoSharedGroup = "NO_SHARED_GROUP"
    static let serverNoSharedCipher = "NO_SHARED_CIPHER"
    static let serverWrongCurve = "WRONG_CURVE"
    static let clientHandshakeFailureAlert = "SSLV3_ALERT_HANDSHAKE_FAILURE"

    /// Whether a client's handshake ended in that alert. The classifier has no case for it, so
    /// it arrives as ``ClientHandshakeFailure/other(_:)`` carrying BoringSSL's own text.
    static func isHandshakeFailureAlert(_ failure: ClientHandshakeFailure?) -> Bool {
        guard case .other(let reason)? = failure else { return false }
        return reason.contains(clientHandshakeFailureAlert)
    }
}

/// One group a peer might offer alone, with the code point the IANA registry gives it.
struct OfferedGroup: Sendable, CustomTestStringConvertible {
    let name: String
    let codePoint: UInt16

    var curve: NIOTLSCurve { NIOTLSCurve(rawValue: codePoint) }
    var testDescription: String { name }

    static let hybrid = OfferedGroup(name: "X25519MLKEM768", codePoint: TLSWire.Group.x25519MLKEM768)
    static let secp384r1 = OfferedGroup(name: "secp384r1", codePoint: TLSWire.Group.secp384r1)
    static let x25519 = OfferedGroup(name: "x25519", codePoint: TLSWire.Group.x25519)
    static let secp256r1 = OfferedGroup(name: "secp256r1", codePoint: TLSWire.Group.secp256r1)
}

@Suite("Key-exchange groups", .timeLimit(.minutes(1)))
struct KeyExchangeGroupTests {
    let authority: TestAuthority
    /// The leaf test support issues when no curve is named: on P-384.
    let leaf: TestLeaf
    /// A leaf asked for on P-256, for the tests whose subject is what the lists do with one.
    let p256Leaf: TestLeaf

    init() throws {
        authority = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", generator: SeededGenerator(seed: TestSeed.authority))
        leaf = try authority.issueLeaf()
        p256Leaf = try authority.issueLeaf(keyCurve: .p256)
    }

    private func server(_ groups: KeyExchangeGroups, serving served: TestLeaf? = nil) throws -> ServerTLSContext {
        try (served ?? leaf).serverContext(
            options: ServerTLSOptions(minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: groups),
            now: TestInstant.now)
    }

    private func client(_ groups: KeyExchangeGroups) throws -> ClientTLSContext {
        try ClientTLSContext(
            trust: authority.clientTrust, minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: groups)
    }

    /// The first error the server's side of a connection raised.
    private func firstError(in errors: AsyncStream<String>) async -> String? {
        for await error in errors {
            return error
        }
        return nil
    }

    // MARK: - The values

    @Test("The restricted list is X25519MLKEM768 then secp384r1, by their IANA code points")
    func restrictedListIsHybridThenP384() throws {
        let configuration = try ClientTrust.systemRoots.makeTLSConfiguration(
            minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .postQuantumHybridAndP384)
        #expect(configuration.curves?.map(\.rawValue) == [0x11EC, 0x0018])
    }

    @Test("The library's own list is asked for by leaving NIOSSL's setting alone")
    func libraryDefaultLeavesCurvesUnset() throws {
        let configuration = try ClientTrust.systemRoots.makeTLSConfiguration(
            minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault)
        #expect(configuration.curves == nil)
    }

    @Test("The two lists are different values, and each says what it is")
    func descriptions() {
        #expect(KeyExchangeGroups.postQuantumHybridAndP384 != KeyExchangeGroups.libraryDefault)
        #expect(KeyExchangeGroups.postQuantumHybridAndP384.description == "X25519MLKEM768, secp384r1")
        #expect(KeyExchangeGroups.libraryDefault.description == "the TLS library's default groups")
    }

    @Test("Server options and a client context carry the list they were given")
    func listIsCarried() throws {
        let options = ServerTLSOptions(
            minimumVersion: .tls13, applicationProtocols: ["h2"], keyExchangeGroups: .postQuantumHybridAndP384)
        #expect(options.keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(options.minimumVersion == .tls13)
        #expect(options.applicationProtocols == ["h2"])
        #expect(try server(.postQuantumHybridAndP384).options.keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(try client(.postQuantumHybridAndP384).keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(try client(.libraryDefault).keyExchangeGroups == .libraryDefault)
    }

    // MARK: - A restricted server

    @Test(
        "A restricted server agrees with a client offering only one of its two groups, and that group is the one in the ServerHello",
        arguments: [OfferedGroup.hybrid, OfferedGroup.secp384r1])
    func restrictedServerAccepts(only group: OfferedGroup) async throws {
        let server = try await LoopbackServer.start(serving: try server(.postQuantumHybridAndP384))
        let recording = WireRecording()

        let client = try await LoopbackClient.connect(
            port: server.port, configuration: try authority.bareClientConfiguration(curves: [group.curve]),
            serverHostname: "localhost", recording: recording)

        #expect(client.report.tlsVersion == .tlsv13)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        #expect(try await client.roundTrip("agreed") == "agreed")
        try await client.close()
        try await server.stop()
    }

    @Test(
        "A restricted server refuses a client offering only a 256-bit curve, for want of a shared group; the library's list accepts the same client",
        arguments: [OfferedGroup.x25519, OfferedGroup.secp256r1])
    func restrictedServerRefuses(only group: OfferedGroup) async throws {
        let offer = try authority.bareClientConfiguration(curves: [group.curve])
        let restricted = try server(.postQuantumHybridAndP384)
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try restricted.addHandler(to: pipeline)
        }

        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, configuration: offer, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverNoSharedGroup) == true)
        try await server.stop()

        // The same client against the same leaf with the list left at the library's: it
        // connects, on the curve it offered. The refusal above is the list's doing.
        let unrestricted = try await LoopbackServer.start(serving: try self.server(.libraryDefault))
        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: unrestricted.port, configuration: offer, serverHostname: "localhost", recording: recording)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        try await client.close()
        try await unrestricted.stop()
    }

    // MARK: - TLS 1.2, where the list also judges the certificate

    @Test("Under TLS 1.2 a restricted server refuses a client offering only secp256r1, which the library's list accepts")
    func restrictedServerRefusesUnderTLS12() async throws {
        // A P-256 leaf, asked for by name, so that the only thing between this client and a
        // handshake is the list: the leaf issued by default is on P-384, which a TLS 1.2 client
        // offering only secp256r1 cannot be served on any list (`leafCurveUnderTLS12`).
        #expect(p256Leaf.keyCurve == .p256)
        let offer = try authority.bareClientConfiguration(
            curves: [OfferedGroup.secp256r1.curve], maximumVersion: .tlsv12)
        let restricted = try server(.postQuantumHybridAndP384, serving: p256Leaf)
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try restricted.addHandler(to: pipeline)
        }

        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, configuration: offer, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverNoSharedCipher) == true)
        try await server.stop()

        let unrestricted = try await LoopbackServer.start(serving: try self.server(.libraryDefault, serving: p256Leaf))
        let client = try await LoopbackClient.connect(port: unrestricted.port, configuration: offer, serverHostname: "localhost")
        #expect(client.report.tlsVersion == .tlsv12)
        #expect(client.report.peerCertificateSHA256 == p256Leaf.certificateSHA256)
        try await client.close()
        try await unrestricted.stop()
    }

    /// A TLS 1.2 server checks an ECDSA leaf's curve against the client's group list and, with
    /// no other certificate to offer, fails with `SSL_R_WRONG_CURVE` (`handshake_server.cc`).
    /// That is the leaf's doing and not the list's: it happens on the library's list too.
    @Test("Under TLS 1.2 a P-384 leaf is served to a client offering secp384r1, and not to one offering only secp256r1, whatever the list")
    func leafCurveUnderTLS12() async throws {
        let p384Leaf = try authority.issueLeaf(keyCurve: .p384)
        let restricted = try server(.postQuantumHybridAndP384, serving: p384Leaf)
        let server = try await LoopbackServer.start(serving: restricted)
        let accepted = try await LoopbackClient.connect(
            port: server.port,
            configuration: try authority.bareClientConfiguration(
                curves: [OfferedGroup.secp384r1.curve], maximumVersion: .tlsv12),
            serverHostname: "localhost")
        #expect(accepted.report.tlsVersion == .tlsv12)
        #expect(accepted.report.peerCertificateSHA256 == p384Leaf.certificateSHA256)
        try await accepted.close()
        try await server.stop()

        let unrestricted = try self.server(.libraryDefault, serving: p384Leaf)
        let (open, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try unrestricted.addHandler(to: pipeline)
        }
        let offer = try authority.bareClientConfiguration(
            curves: [OfferedGroup.secp256r1.curve], maximumVersion: .tlsv12)
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: open.port, configuration: offer, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverWrongCurve) == true)
        try await open.stop()
    }

    /// In TLS 1.2 the client's group list is also the list of curves it will accept an ECDSA
    /// certificate on (RFC 8422 §5.1.1; TLS 1.3 moved that to `signature_algorithms`). So a
    /// restricted client and a P-256 leaf cannot meet under TLS 1.2, though they do under 1.3.
    @Test("A restricted client meets a P-256 leaf under TLS 1.3 and not under TLS 1.2; a P-384 leaf under both")
    func restrictedClientAndTheLeafCurveUnderTLS12() async throws {
        let restricted = try client(.postQuantumHybridAndP384)
        let p384Leaf = try authority.issueLeaf(keyCurve: .p384)
        #expect(p256Leaf.keyCurve == .p256)
        #expect(p384Leaf.keyCurve == .p384)

        for (served, maximum, expected) in [
            (p256Leaf, TLSVersion.tlsv13, TLSVersion.tlsv13),
            (p384Leaf, TLSVersion.tlsv13, TLSVersion.tlsv13),
            (p384Leaf, TLSVersion.tlsv12, TLSVersion.tlsv12),
        ] {
            let bare = try served.bareServerContext(curves: nil, maximumVersion: maximum)
            let server = try await LoopbackServer.start { pipeline in
                try pipeline.addHandler(NIOSSLServerHandler(context: bare))
            }
            let client = try await LoopbackClient.connect(port: server.port, context: restricted, serverHostname: "localhost")
            #expect(client.report.tlsVersion == expected)
            #expect(client.report.peerCertificateSHA256 == served.certificateSHA256)
            try await client.close()
            try await server.stop()
        }

        // The server is the one that notices: its only certificate is on a curve the client did
        // not list, which is `SSL_R_WRONG_CURVE`, and the client is sent the alert.
        let bare = try p256Leaf.bareServerContext(curves: nil, maximumVersion: .tlsv12)
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: bare))
        }
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, context: restricted, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverWrongCurve) == true)

        // The library's list, against that same TLS 1.2 server and P-256 leaf, connects.
        let unrestricted = try await LoopbackClient.connect(
            port: server.port, context: try client(.libraryDefault), serverHostname: "localhost")
        #expect(unrestricted.report.tlsVersion == .tlsv12)
        #expect(unrestricted.report.peerCertificateSHA256 == p256Leaf.certificateSHA256)
        try await unrestricted.close()
        try await server.stop()
    }

    @Test("A reloadable server keeps the restricted list across a reload")
    func reloadKeepsTheList() async throws {
        let identity = InMemoryServerIdentity(leaf)
        let tls = try identity.reloadableServerTLS(
            options: ServerTLSOptions(
                minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .postQuantumHybridAndP384),
            now: { TestInstant.now })
        let renewed = try authority.issueLeaf()
        identity.replace(with: renewed)
        #expect(tls.reloadIfChanged().suggestedLogLevel == .notice)
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try tls.addHandler(to: pipeline)
        }

        let offer = try authority.bareClientConfiguration(curves: [OfferedGroup.x25519.curve])
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, configuration: offer, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverNoSharedGroup) == true)

        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: server.port, configuration: try authority.bareClientConfiguration(curves: [OfferedGroup.hybrid.curve]),
            serverHostname: "localhost", recording: recording)
        #expect(client.report.peerCertificateSHA256 == renewed.certificateSHA256)
        #expect(recording.serverHelloKeyShareGroup == OfferedGroup.hybrid.codePoint)
        try await client.close()
        try await server.stop()
    }

    // MARK: - A restricted client

    @Test(
        "A restricted client agrees with a server offering only one of its two groups, and that group is the one in the ServerHello",
        arguments: [OfferedGroup.hybrid, OfferedGroup.secp384r1])
    func restrictedClientAccepts(only group: OfferedGroup) async throws {
        let bare = try leaf.bareServerContext(curves: [group.curve])
        let server = try await LoopbackServer.start { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: bare))
        }
        let recording = WireRecording()

        let client = try await LoopbackClient.connect(
            port: server.port, context: try client(.postQuantumHybridAndP384), serverHostname: "localhost",
            recording: recording)

        #expect(client.report.tlsVersion == .tlsv13)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        #expect(try await client.roundTrip("agreed") == "agreed")
        try await client.close()
        try await server.stop()
    }

    @Test(
        "A restricted client does not agree to a server offering only a 256-bit curve; a client on the library's list does",
        arguments: [OfferedGroup.x25519, OfferedGroup.secp256r1])
    func restrictedClientRefuses(only group: OfferedGroup) async throws {
        let bare = try leaf.bareServerContext(curves: [group.curve])
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: bare))
        }
        let restricted = try client(.postQuantumHybridAndP384)

        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, context: restricted, serverHostname: "localhost")
        }
        #expect(Refusal.isHandshakeFailureAlert(refusal))
        #expect(await firstError(in: errors)?.contains(Refusal.serverNoSharedGroup) == true)

        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: server.port, context: try client(.libraryDefault), serverHostname: "localhost", recording: recording)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        try await client.close()
        try await server.stop()
    }

    @Test("Two restricted ends settle on the hybrid, which is first in the list")
    func restrictedEndsPreferTheHybrid() async throws {
        let server = try await LoopbackServer.start(serving: try server(.postQuantumHybridAndP384))
        let recording = WireRecording()

        let client = try await LoopbackClient.connect(
            port: server.port, context: try client(.postQuantumHybridAndP384), serverHostname: "localhost",
            recording: recording)

        #expect(client.report.tlsVersion == .tlsv13)
        #expect(recording.serverHelloKeyShareGroup == TLSWire.Group.x25519MLKEM768)
        try await client.close()
        try await server.stop()
    }

    // MARK: - The reader these tests rely on

    /// A ServerHello written out by hand from RFC 8446 §4.1.3, so that the reader is checked
    /// against the specification and not against a handshake it was itself used to read.
    private static func serverHello(extensions: [UInt8], sessionID: [UInt8] = [0xAA, 0xBB]) -> [UInt8] {
        var body: [UInt8] = [0x03, 0x03]
        body += [UInt8](repeating: 0x5A, count: 32)
        body += [UInt8(sessionID.count)] + sessionID
        body += [0x13, 0x01, 0x00]
        body += [UInt8(extensions.count >> 8), UInt8(extensions.count & 0xFF)] + extensions
        let handshake: [UInt8] = [0x02, 0x00, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
        return [0x16, 0x03, 0x03, UInt8(handshake.count >> 8), UInt8(handshake.count & 0xFF)] + handshake
    }

    private static let supportedVersions: [UInt8] = [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]

    @Test("The ServerHello reader finds the key-share group after another extension, and in a HelloRetryRequest's shorter form")
    func readerFindsTheGroup() {
        let share: [UInt8] = [0x00, 0x33, 0x00, 0x08, 0x00, 0x18, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]
        let retry: [UInt8] = [0x00, 0x33, 0x00, 0x02, 0x11, 0xEC]
        #expect(TLSWire.serverHelloKeyShareGroup(in: Self.serverHello(extensions: Self.supportedVersions + share)) == 0x0018)
        #expect(TLSWire.serverHelloKeyShareGroup(in: Self.serverHello(extensions: retry + Self.supportedVersions)) == 0x11EC)
        #expect(TLSWire.serverHelloKeyShareGroup(in: Self.serverHello(extensions: share, sessionID: [])) == 0x0018)
    }

    @Test("The ServerHello reader reports nothing where there is no key share to read")
    func readerReportsNothing() {
        let share: [UInt8] = [0x00, 0x33, 0x00, 0x08, 0x00, 0x18, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]
        let whole = Self.serverHello(extensions: share)
        #expect(TLSWire.serverHelloKeyShareGroup(in: []) == nil)
        #expect(TLSWire.serverHelloKeyShareGroup(in: Self.serverHello(extensions: Self.supportedVersions)) == nil)
        #expect(TLSWire.serverHelloKeyShareGroup(in: Array(whole.dropLast())) == nil)
        // An alert record (type 21), which is what a refusal sends: fatal, handshake_failure.
        #expect(TLSWire.serverHelloKeyShareGroup(in: [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]) == nil)
        // A ClientHello (handshake type 1) is not a ServerHello.
        #expect(TLSWire.serverHelloKeyShareGroup(in: [0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]) == nil)
    }
}
