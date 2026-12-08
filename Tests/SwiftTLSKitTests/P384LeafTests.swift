import Crypto
import Foundation
import NIOSSL
import SwiftASN1
import SwiftTLSKit
import SwiftTLSKitTestSupport
import Testing
import X509

/// SHA-256 as lowercase hex, computed by swift-crypto in the test target: the digests the tests
/// compare the package's against.
enum TestDigest {
    static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { byte in
            let text = String(byte, radix: 16)
            return text.count == 1 ? "0" + text : text
        }.joined()
    }

    static func sha256Hex(_ bytes: some Sequence<UInt8>) -> String {
        hex(SHA256.hash(data: Array(bytes)))
    }

    /// SHA-256 of the SubjectPublicKeyInfo in a PEM certificate, as swift-certificates
    /// serialises it: the digest a public-key pin takes, for a certificate that is not a leaf
    /// of the test-support product and so has no `publicKeySHA256` of its own.
    static func publicKeySHA256(ofCertificatePEM pem: String) throws -> String {
        var serializer = DER.Serializer()
        try serializer.serialize(try Certificate(pemEncoded: pem).publicKey)
        return sha256Hex(serializer.serializedBytes)
    }
}

/// The published points of P-384, for stating which key a given scalar must produce without
/// asking the library under test.
enum P384Vector {
    /// The DER that precedes the point in a P-384 SubjectPublicKeyInfo: `id-ecPublicKey` with
    /// the `secp384r1` curve, then a BIT STRING header and the uncompressed-point marker
    /// (RFC 5480 §2). Checked against `openssl ec -pubout`.
    static let subjectPublicKeyInfoPrefix: [UInt8] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
        0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
    ]

    /// The base point G — the public key of the private key 1 (FIPS 186-4 §D.1.2.4).
    static let basePoint =
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        + "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"

    /// 2G — the public key of the private key 2. Derived by doubling G with integer arithmetic
    /// outside this package (and found to be on the curve), and the same point OpenSSL gives
    /// for the private key 2.
    static let twiceBasePoint =
        "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61"
        + "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80"

    /// SHA-256 of the SubjectPublicKeyInfo whose uncompressed point is `point`, lowercase hex.
    static func publicKeySHA256(ofPoint point: String) throws -> String {
        var bytes = subjectPublicKeyInfoPrefix
        var remaining = Substring(point)
        while !remaining.isEmpty {
            bytes.append(try #require(UInt8(remaining.prefix(2), radix: 16)))
            remaining = remaining.dropFirst(2)
        }
        return TestDigest.sha256Hex(bytes)
    }
}

/// Nothing in SwiftTLSKit is about which curve a leaf's key is on: BoringSSL parses the key and
/// the certificate, and the package's digests are over bytes. These tests hold it to that with
/// a leaf asked for on P-384 by name. Since 2.0.0 that is also the curve a leaf is on when no
/// curve is named, which `defaultCurveIsP384` pins; the tests here name it all the same, so
/// that each still says what it is about if the default moves again. `P256LeafTests` is the
/// same ground for a leaf asked for on P-256.
@Suite("A P-384 leaf", .timeLimit(.minutes(1)))
struct P384LeafTests {
    /// Words that make a valid authority key (the scalar 7, as the six words a P-384 key takes:
    /// an authority made without naming a curve is on P-384) and its serial number.
    private static let authorityDraws: [UInt64] = [0, 0, 0, 0, 0, 7, 0x1111_1111_1111_1111, 0x2222_2222_2222_2222]
    /// The scalar 1 as the six words a P-384 key takes, then a serial number.
    private static let scalarOne: [UInt64] = [0, 0, 0, 0, 0, 1, 0x3333, 0x4444]
    private static let scalarTwo: [UInt64] = [0, 0, 0, 0, 0, 2, 0x5555, 0x6666]

    let authority: TestAuthority
    let fixture: Fixture

    init() throws {
        authority = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", generator: SeededGenerator(seed: TestSeed.authority))
        fixture = try Fixture()
    }

    // MARK: - Minting

    @Test("A P-384 leaf's key is the 48-byte scalar the generator supplied")
    func keyComesFromTheGenerator() throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne + Self.scalarTwo, thereafter: 0x7777))

        let first = try scripted.issueLeaf(keyCurve: .p384)
        let second = try scripted.issueLeaf(keyCurve: .p384)

        #expect(first.keyCurve == .p384)
        #expect(first.publicKeySHA256 == (try P384Vector.publicKeySHA256(ofPoint: P384Vector.basePoint)))
        #expect(second.publicKeySHA256 == (try P384Vector.publicKeySHA256(ofPoint: P384Vector.twiceBasePoint)))
    }

    @Test("A P-384 draw that is zero, or not below the order of the curve, is discarded")
    func invalidScalarsAreSkipped() throws {
        let zero: [UInt64] = [0, 0, 0, 0, 0, 0]
        let aboveTheOrder: [UInt64] = [.max, .max, .max, .max, .max, .max]
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(
                Self.authorityDraws + zero + aboveTheOrder + Self.scalarOne, thereafter: 0x7777))

        #expect(
            try scripted.issueLeaf(keyCurve: .p384).publicKeySHA256
                == (try P384Vector.publicKeySHA256(ofPoint: P384Vector.basePoint)))
    }

    @Test("A generator that never yields a valid P-384 scalar is an error, not a loop")
    func exhaustedGenerator() throws {
        let stuck = try TestAuthority(
            commonName: "Stuck", generator: ScriptedGenerator(Self.authorityDraws, thereafter: 0))
        #expect(throws: TestCertificateError.keyGenerationExhausted(attempts: 16)) {
            try stuck.issueLeaf(keyCurve: .p384)
        }
    }

    /// The default moved from P-256 to P-384 in 2.0.0. An authority and a leaf made without
    /// naming a curve are on P-384, and are the same keys as ones asked for on P-384 by name
    /// from the same seed; P-256 is still there for a test that asks for it.
    @Test("The default is P-384, for an authority and for a leaf; P-256 is there when asked for by name")
    func defaultCurveIsP384() throws {
        #expect(authority.keyCurve == .p384)
        #expect(try authority.issueLeaf().keyCurve == .p384)
        #expect(try authority.issueLeaf(keyCurve: .p384).keyCurve == .p384)
        #expect(try authority.issueLeaf(keyCurve: .p256).keyCurve == .p256)
        #expect(TestKeyCurve.p256.description == "P-256")
        #expect(TestKeyCurve.p384.description == "P-384")

        let named = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", keyCurve: .p384,
            generator: SeededGenerator(seed: TestSeed.authority))
        let unnamed = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", generator: SeededGenerator(seed: TestSeed.authority))
        #expect(
            try Certificate(pemEncoded: named.certificatePEM).publicKey
                == (try Certificate(pemEncoded: unnamed.certificatePEM).publicKey))
        #expect(try named.issueLeaf(keyCurve: .p384).publicKeySHA256 == (try unnamed.issueLeaf().publicKeySHA256))

        let onP256 = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", keyCurve: .p256,
            generator: SeededGenerator(seed: TestSeed.authority))
        #expect(onP256.keyCurve == .p256)
        #expect(
            try Certificate(pemEncoded: onP256.certificatePEM).publicKey
                != (try Certificate(pemEncoded: unnamed.certificatePEM).publicKey))
    }

    /// A certificate is signed by the authority's key, so the hash is the one that goes with
    /// the authority's curve whatever the leaf's: SHA-384 from the default authority, SHA-256
    /// from one asked for on P-256.
    @Test("A P-384 leaf read back by swift-certificates has a P-384 key, and the signature algorithm of the authority that issued it")
    func leafContents() throws {
        let leaf = try authority.issueLeaf(keyCurve: .p384, dnsNames: ["localhost", "tls.example"])
        let certificate = try Certificate(pemEncoded: leaf.certificatePEM)
        let key = try P384.Signing.PrivateKey(pemRepresentation: leaf.privateKeyPEM)

        #expect(certificate.publicKey == Certificate.PublicKey(key.publicKey))
        #expect(certificate.signatureAlgorithm == .ecdsaWithSHA384)
        #expect(try certificate.extensions.subjectAlternativeNames == SubjectAlternativeNames([
            .dnsName("localhost"), .dnsName("tls.example"),
        ]))

        let p256Authority = try TestAuthority(
            commonName: "P-256 Authority", keyCurve: .p256, generator: SeededGenerator(seed: TestSeed.stranger))
        let crossSigned = try Certificate(pemEncoded: try p256Authority.issueLeaf(keyCurve: .p384).certificatePEM)
        #expect(crossSigned.signatureAlgorithm == .ecdsaWithSHA256)
    }

    @Test("A renewal that keeps the key keeps a P-384 key")
    func renewalKeepsTheCurve() throws {
        let original = try authority.issueLeaf(keyCurve: .p384)
        let renewed = try authority.issueLeaf(reusingKeyOf: original)

        #expect(renewed.keyCurve == .p384)
        #expect(renewed.publicKeySHA256 == original.publicKeySHA256)
        #expect(renewed.certificateSHA256 != original.certificateSHA256)
    }

    /// The seed is the stranger's and not the suite's: the suite's authority is itself on P-384
    /// now, and the same seed would be the same key under another name.
    @Test("A P-384 authority asked for by name signs with SHA-384, and a client that trusts it accepts its P-384 leaf")
    func p384Authority() async throws {
        let p384Authority = try TestAuthority(
            commonName: "P-384 Authority", keyCurve: .p384, generator: SeededGenerator(seed: TestSeed.stranger))
        let leaf = try p384Authority.issueLeaf(keyCurve: .p384)

        #expect(p384Authority.keyCurve == .p384)
        #expect(try Certificate(pemEncoded: p384Authority.certificatePEM).signatureAlgorithm == .ecdsaWithSHA384)
        #expect(try Certificate(pemEncoded: leaf.certificatePEM).signatureAlgorithm == .ecdsaWithSHA384)

        let server = try await LoopbackServer.start(serving: try leaf.serverContext(now: TestInstant.now))
        let client = try await LoopbackClient.connect(
            port: server.port, context: try p384Authority.clientContext(), serverHostname: "localhost")
        #expect(client.report.peerCertificateSHA256 == leaf.certificateSHA256)
        try await client.close()

        // The authority the rest of the suite uses did not sign it, and says so.
        let stranger = try authority.clientContext()
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: server.port, context: stranger, serverHostname: "localhost")
        }
        #expect(refusal == .certificateNotTrusted)
        try await server.stop()
    }

    // MARK: - Loading

    @Test("A P-384 identity loads from disk, and its digests are the ones computed outside the package")
    func loadsFromDisk() throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne, thereafter: 0x7777))
        let leaf = try scripted.issueLeaf(keyCurve: .p384)

        let loaded = try fixture.install(leaf).load(now: TestInstant.now)

        #expect(loaded.leaf.certificateSHA256 == leaf.certificateSHA256)
        #expect(loaded.leaf.publicKeySHA256 == (try P384Vector.publicKeySHA256(ofPoint: P384Vector.basePoint)))
        #expect(loaded.leaf.subjectAlternativeNames == ["localhost"])
    }

    /// SEC 1 §C.4 `ECPrivateKey` for P-384, written out by hand: version 1, the 48-byte scalar,
    /// the curve's object identifier, the 97-byte uncompressed point. It is the form
    /// `openssl ecparam -genkey` and several ACME clients write, under the label
    /// `EC PRIVATE KEY`, where swift-crypto writes PKCS#8.
    private static func sec1PEM(for leaf: TestLeaf) throws -> String {
        let key = try P384.Signing.PrivateKey(pemRepresentation: leaf.privateKeyPEM)
        var der: [UInt8] = [0x30, 0x81, 0xA4, 0x02, 0x01, 0x01, 0x04, 0x30]
        der += Array(key.rawRepresentation)
        der += [0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0xA1, 0x64, 0x03, 0x62, 0x00]
        der += Array(key.publicKey.x963Representation)
        return PEMDocument(type: "EC PRIVATE KEY", derBytes: der).pemString + "\n"
    }

    @Test("A P-384 key in the SEC 1 form, as `EC PRIVATE KEY`, loads as the same identity")
    func loadsSEC1KeyFromDisk() throws {
        let leaf = try authority.issueLeaf(keyCurve: .p384)
        let identity = ServerIdentity(
            certificateChainPath: try fixture.write(leaf.chainPEM, to: "fullchain.pem", mode: 0o644),
            privateKeyPath: try fixture.write(try Self.sec1PEM(for: leaf), to: "privkey.pem", mode: 0o600))

        let loaded = try identity.load(now: TestInstant.now)

        #expect(loaded.leaf.publicKeySHA256 == leaf.publicKeySHA256)
        #expect(loaded.leaf.certificateSHA256 == leaf.certificateSHA256)
    }

    @Test("A P-256 key beside a P-384 certificate is a mismatch, as any other wrong key is")
    func keyOnAnotherCurveDoesNotMatch() throws {
        let p384 = try authority.issueLeaf(keyCurve: .p384)
        let p256 = try authority.issueLeaf(keyCurve: .p256)
        let chainPath = try fixture.write(p384.chainPEM, to: "fullchain.pem", mode: 0o644)
        let keyPath = try fixture.write(p256.privateKeyPEM, to: "privkey.pem", mode: 0o600)

        #expect(
            throws: ServerIdentityError.privateKeyDoesNotMatchCertificate(
                certificateChainPath: chainPath, privateKeyPath: keyPath)
        ) {
            try ServerIdentity(certificateChainPath: chainPath, privateKeyPath: keyPath).load(now: TestInstant.now)
        }
    }

    // MARK: - Serving, pinning, reloading

    @Test("A P-384 leaf loaded from disk is served, and is what the client sees")
    func servedFromDisk() async throws {
        let leaf = try authority.issueLeaf(keyCurve: .p384)
        let context = try ServerTLSContext.load(try fixture.install(leaf), now: TestInstant.now)
        let server = try await LoopbackServer.start(serving: context)

        let client = try await LoopbackClient.connect(
            port: server.port, context: try authority.clientContext(), serverHostname: "localhost")

        #expect(client.report.peerCertificateSHA256 == leaf.certificateSHA256)
        #expect(client.report.tlsVersion == .tlsv13)
        #expect(try await client.roundTrip("p-384") == "p-384")
        try await client.close()
        try await server.stop()
    }

    @Test("A public-key pin on a P-384 leaf matches that leaf and refuses another, naming what was served")
    func pinOnAP384Key() async throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne + Self.scalarTwo, thereafter: 0x7777))
        let pinnedLeaf = try scripted.issueLeaf(keyCurve: .p384)
        let otherLeaf = try scripted.issueLeaf(keyCurve: .p384)
        // The pin is the digest of the published base point's SubjectPublicKeyInfo, not a value
        // read back from the leaf.
        let pin = try CertificatePin.publicKey(sha256: try P384Vector.publicKeySHA256(ofPoint: P384Vector.basePoint))
        let pinned = try ClientTLSContext(trust: .pinned([pin], additionalRoots: [scripted.asRoot]))

        let matching = try await LoopbackServer.start(serving: try pinnedLeaf.serverContext(now: TestInstant.now))
        let client = try await LoopbackClient.connect(port: matching.port, context: pinned, serverHostname: "localhost")
        #expect(client.report.peerCertificateSHA256 == pinnedLeaf.certificateSHA256)
        try await client.close()
        try await matching.stop()

        let other = try await LoopbackServer.start(serving: try otherLeaf.serverContext(now: TestInstant.now))
        let refusal = await handshakeFailure {
            try await LoopbackClient.connect(port: other.port, context: pinned, serverHostname: "localhost")
        }
        #expect(
            refusal == .pinMismatch(
                certificateSHA256: otherLeaf.certificateSHA256,
                publicKeySHA256: try P384Vector.publicKeySHA256(ofPoint: P384Vector.twiceBasePoint)))
        try await other.stop()
    }

    @Test("A reload from a P-256 leaf to a P-384 leaf on disk replaces what is served")
    func reloadAcrossCurves() async throws {
        let old = try authority.issueLeaf(keyCurve: .p256)
        #expect(old.keyCurve == .p256)
        let tls = try ReloadableServerTLS(identity: try fixture.install(old), now: { TestInstant.now })
        let server = try await LoopbackServer.start { pipeline in try tls.addHandler(to: pipeline) }
        let trust = try authority.clientContext()

        let before = try await LoopbackClient.connect(port: server.port, context: trust, serverHostname: "localhost")
        #expect(before.report.peerCertificateSHA256 == old.certificateSHA256)
        try await before.close()

        let new = try authority.issueLeaf(keyCurve: .p384)
        _ = try fixture.install(new)
        #expect(tls.reloadIfChanged().suggestedLogLevel == .notice)
        #expect(tls.current.leaf.publicKeySHA256 == new.publicKeySHA256)

        let after = try await LoopbackClient.connect(port: server.port, context: trust, serverHostname: "localhost")
        #expect(after.report.peerCertificateSHA256 == new.certificateSHA256)
        try await after.close()
        try await server.stop()
    }

    @Test("An in-memory identity renews from P-256 to P-384")
    func inMemoryReloadAcrossCurves() throws {
        let old = try authority.issueLeaf(keyCurve: .p256)
        let identity = InMemoryServerIdentity(old)
        let tls = try identity.reloadableServerTLS(now: { TestInstant.now })
        let new = try authority.issueLeaf(keyCurve: .p384)
        #expect(tls.current.leaf.publicKeySHA256 == old.publicKeySHA256)

        identity.replace(with: new)

        #expect(tls.reloadIfChanged().suggestedLogLevel == .notice)
        #expect(tls.current.leaf.certificateSHA256 == new.certificateSHA256)
        #expect(try new.summary(now: TestInstant.now).publicKeySHA256 == new.publicKeySHA256)
    }
}
