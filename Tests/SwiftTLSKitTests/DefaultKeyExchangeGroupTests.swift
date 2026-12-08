import NIOCore
import NIOSSL
import Testing
import SwiftTLSKit
import SwiftTLSKitTestSupport

/// What a context offers when nobody names a list. The restricted list is the default, and
/// swift-nio-ssl's own is the opt-out: these tests are that sentence, on every entry point
/// that has a form without the parameter.
@Suite("Key-exchange groups by default", .timeLimit(.minutes(1)))
struct DefaultKeyExchangeGroupTests {
    let authority: TestAuthority
    let leaf: TestLeaf

    init() throws {
        authority = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", generator: SeededGenerator(seed: TestSeed.authority))
        leaf = try authority.issueLeaf()
    }

    private func firstError(in errors: AsyncStream<String>) async -> String? {
        for await error in errors {
            return error
        }
        return nil
    }

    @Test("Every entry point that is not given a list uses X25519MLKEM768 then secp384r1")
    func defaultIsTheRestrictedList() throws {
        #expect(ServerTLSOptions().keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(ServerTLSOptions(minimumVersion: .tls13, applicationProtocols: ["h2"]).keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(try leaf.serverContext(now: TestInstant.now).options.keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(try ClientTLSContext(trust: authority.clientTrust).keyExchangeGroups == .postQuantumHybridAndP384)
        #expect(try authority.clientContext().keyExchangeGroups == .postQuantumHybridAndP384)
        // By IANA code point, as NIOSSL is handed it.
        #expect(try ClientTrust.systemRoots.makeTLSConfiguration().curves?.map(\.rawValue) == [0x11EC, 0x0018])
    }

    @Test(
        "A server built with no list named refuses a client offering only a 256-bit curve; opted back to the library's list, it accepts it",
        arguments: [OfferedGroup.x25519, OfferedGroup.secp256r1])
    func defaultServerRefuses(only group: OfferedGroup) async throws {
        let offer = try authority.bareClientConfiguration(curves: [group.curve])
        let byDefault = try leaf.serverContext(now: TestInstant.now)
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try byDefault.addHandler(to: pipeline)
        }
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, configuration: offer, serverHostname: "localhost")
        }
        #expect(await firstError(in: errors)?.contains("NO_SHARED_GROUP") == true)
        #expect(refusal.map { String(describing: $0) }?.contains("SSLV3_ALERT_HANDSHAKE_FAILURE") == true)
        try await server.stop()

        let optedBack = try leaf.serverContext(
            options: ServerTLSOptions(minimumVersion: .tls12, applicationProtocols: [], keyExchangeGroups: .libraryDefault),
            now: TestInstant.now)
        let open = try await LoopbackServer.start(serving: optedBack)
        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: open.port, configuration: offer, serverHostname: "localhost", recording: recording)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        try await client.close()
        try await open.stop()
    }

    @Test(
        "A client built with no list named does not agree to a server offering only a 256-bit curve; opted back, it does",
        arguments: [OfferedGroup.x25519, OfferedGroup.secp256r1])
    func defaultClientRefuses(only group: OfferedGroup) async throws {
        let bare = try leaf.bareServerContext(curves: [group.curve])
        let (server, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: bare))
        }
        let byDefault = try authority.clientContext()
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, context: byDefault, serverHostname: "localhost")
        }
        #expect(await firstError(in: errors)?.contains("NO_SHARED_GROUP") == true)
        #expect(refusal.map { String(describing: $0) }?.contains("SSLV3_ALERT_HANDSHAKE_FAILURE") == true)

        let optedBack = try ClientTLSContext(
            trust: authority.clientTrust, minimumVersion: .tls12, applicationProtocols: [],
            keyExchangeGroups: .libraryDefault)
        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: server.port, context: optedBack, serverHostname: "localhost", recording: recording)
        #expect(recording.serverHelloKeyShareGroup == group.codePoint)
        try await client.close()
        try await server.stop()
    }

    /// Under TLS 1.2 the client's group list is also the curves it accepts a certificate on, so
    /// the defaults have to agree with each other: the default list has secp384r1 and not
    /// secp256r1, and the leaf issued when no curve is named is on P-384. Before 2.0.0 that
    /// leaf was on P-256, and this handshake failed with nothing in the test saying why.
    @Test("With nothing named anywhere, the default leaf and the default client meet under TLS 1.2 too; a P-256 leaf asked for by name does not")
    func defaultsAgreeUnderTLS12() async throws {
        #expect(authority.keyCurve == .p384)
        #expect(leaf.keyCurve == .p384)
        let byDefault = try authority.clientContext()

        let capped = try leaf.bareServerContext(curves: nil, maximumVersion: .tlsv12)
        let server = try await LoopbackServer.start { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: capped))
        }
        let client = try await LoopbackClient.connect(port: server.port, context: byDefault, serverHostname: "localhost")
        #expect(client.report.tlsVersion == .tlsv12)
        #expect(client.report.peerCertificateSHA256 == leaf.certificateSHA256)
        try await client.close()
        try await server.stop()

        let p256Leaf = try authority.issueLeaf(keyCurve: .p256)
        let cappedP256 = try p256Leaf.bareServerContext(curves: nil, maximumVersion: .tlsv12)
        let (other, errors) = try await LoopbackServer.startReportingErrors { pipeline in
            try pipeline.addHandler(NIOSSLServerHandler(context: cappedP256))
        }
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: other.port, context: byDefault, serverHostname: "localhost")
        }
        #expect(await firstError(in: errors)?.contains("WRONG_CURVE") == true)
        #expect(refusal.map { String(describing: $0) }?.contains("SSLV3_ALERT_HANDSHAKE_FAILURE") == true)
        try await other.stop()
    }

    @Test("Two ends built with no list named settle on the hybrid")
    func defaultEndsUseTheHybrid() async throws {
        let server = try await LoopbackServer.start(serving: try leaf.serverContext(now: TestInstant.now))
        let recording = WireRecording()
        let client = try await LoopbackClient.connect(
            port: server.port, context: try authority.clientContext(), serverHostname: "localhost",
            recording: recording)
        #expect(client.report.tlsVersion == .tlsv13)
        #expect(recording.serverHelloKeyShareGroup == TLSWire.Group.x25519MLKEM768)
        try await client.close()
        try await server.stop()
    }
}
