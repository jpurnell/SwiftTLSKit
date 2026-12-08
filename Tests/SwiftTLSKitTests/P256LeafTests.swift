import Crypto
import Foundation
import NIOSSL
import SwiftASN1
import SwiftTLSKit
import SwiftTLSKitTestSupport
import Testing
import X509

/// The published points of P-256, for stating which key a given scalar must produce without
/// asking the library under test.
enum P256Vector {
    /// The DER that precedes the point in a P-256 SubjectPublicKeyInfo: `id-ecPublicKey` with
    /// the `prime256v1` curve, then a BIT STRING header (RFC 5480 §2).
    static let subjectPublicKeyInfoPrefix: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ]

    /// The base point G — the public key of the private key 1 (FIPS 186-4 §D.1.2.3).
    static let basePoint =
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        + "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"

    /// 2G — the public key of the private key 2. From NIST's P-256 point multiplication
    /// vectors, and re-derived by doubling G with integer arithmetic outside this package.
    static let twiceBasePoint =
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        + "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"

    /// SHA-256 of the SubjectPublicKeyInfo whose uncompressed point is `point`, lowercase hex.
    static func publicKeySHA256(ofPoint point: String) throws -> String {
        var bytes = subjectPublicKeyInfoPrefix + [0x04]
        var remaining = Substring(point)
        while !remaining.isEmpty {
            bytes.append(try #require(UInt8(remaining.prefix(2), radix: 16)))
            remaining = remaining.dropFirst(2)
        }
        return TestDigest.sha256Hex(bytes)
    }
}

/// Until 2.0.0 every leaf in this suite was on P-256 unless a test said otherwise, so loading,
/// serving, pinning and reloading a P-256 leaf were covered without anyone asking for it. The
/// default is P-384 now, and P-256 is what most certificates in the world are still on: these
/// tests ask for it by name, so that the kit stays held to a P-256 leaf.
///
/// What a restricted group list does with a P-256 leaf under TLS 1.2 is in
/// `KeyExchangeGroupTests`; every handshake here is TLS 1.3.
@Suite("A P-256 leaf, asked for by name", .timeLimit(.minutes(1)))
struct P256LeafTests {
    /// Words that make a valid authority key (the scalar 7, as the six words the default P-384
    /// authority key takes) and its serial number.
    private static let authorityDraws: [UInt64] = [0, 0, 0, 0, 0, 7, 0x1111_1111_1111_1111, 0x2222_2222_2222_2222]
    /// The scalar 1 as the four words a P-256 key takes, then a serial number.
    private static let scalarOne: [UInt64] = [0, 0, 0, 1, 0x3333, 0x4444]
    private static let scalarTwo: [UInt64] = [0, 0, 0, 2, 0x5555, 0x6666]

    let authority: TestAuthority
    let fixture: Fixture

    init() throws {
        authority = try TestAuthority(
            commonName: "SwiftTLSKit Test Authority", generator: SeededGenerator(seed: TestSeed.authority))
        fixture = try Fixture()
    }

    // MARK: - Minting

    /// The contract for a P-256 key: its scalar is the next 32 bytes, each generated word
    /// contributing its bytes most significant first. So the words 0, 0, 0, 1 are the private
    /// key 1, whose public key is the curve's base point — a value published with the curve.
    @Test("A P-256 leaf's key is the 32-byte scalar the generator supplied")
    func keyComesFromTheGenerator() throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne + Self.scalarTwo, thereafter: 0x7777))

        let first = try scripted.issueLeaf(keyCurve: .p256)
        let second = try scripted.issueLeaf(keyCurve: .p256)

        #expect(first.keyCurve == .p256)
        #expect(first.publicKeySHA256 == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.basePoint)))
        #expect(second.publicKeySHA256 == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.twiceBasePoint)))
    }

    @Test("A P-256 draw that is zero, or not below the order of the curve, is discarded")
    func invalidScalarsAreSkipped() throws {
        let zero: [UInt64] = [0, 0, 0, 0]
        let aboveTheOrder: [UInt64] = [.max, .max, .max, .max]
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(
                Self.authorityDraws + zero + aboveTheOrder + Self.scalarOne, thereafter: 0x7777))

        #expect(
            try scripted.issueLeaf(keyCurve: .p256).publicKeySHA256
                == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.basePoint)))
    }

    @Test("A generator that never yields a valid P-256 scalar is an error, not a loop")
    func exhaustedGenerator() throws {
        let stuck = try TestAuthority(
            commonName: "Stuck", generator: ScriptedGenerator(Self.authorityDraws, thereafter: 0))
        #expect(throws: TestCertificateError.keyGenerationExhausted(attempts: 16)) {
            try stuck.issueLeaf(keyCurve: .p256)
        }
        #expect(throws: TestCertificateError.keyGenerationExhausted(attempts: 16)) {
            try TestAuthority(commonName: "Stuck", keyCurve: .p256, generator: ScriptedGenerator([], thereafter: 0))
        }
    }

    /// The authority's own key is the first thing drawn: four words when it is asked for on
    /// P-256. Here they are the private key 2, so its certificate carries 2G.
    @Test("A P-256 authority's key is the 32-byte scalar the generator supplied")
    func authorityKeyComesFromTheGenerator() throws {
        let scripted = try TestAuthority(
            commonName: "Scripted", keyCurve: .p256,
            generator: ScriptedGenerator([0, 0, 0, 2, 0x1111, 0x2222] + Self.scalarOne, thereafter: 0x7777))

        #expect(scripted.keyCurve == .p256)
        #expect(
            try TestDigest.publicKeySHA256(ofCertificatePEM: scripted.certificatePEM)
                == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.twiceBasePoint)))
        #expect(
            try scripted.issueLeaf(keyCurve: .p256).publicKeySHA256
                == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.basePoint)))
    }

    /// What the migration note for 2.0.0 promises a consumer with pinned values: name P-256 for
    /// the authority and for the leaf, and a seed gives what it gave under 1.x.
    ///
    /// The values are not this package's word for it. The public-key digest is the one OpenSSL
    /// computed from a certificate 1.x issued by default from this seed — the constant in
    /// `DigestReferenceTests` — and the serial number is the one in that certificate
    /// (`openssl x509 -noout -serial`). Both were also re-derived outside the package: SplitMix64,
    /// 32 bytes as a big-endian scalar, the point by integer arithmetic, SHA-256 of its
    /// SubjectPublicKeyInfo. The second leaf's values are from that derivation alone.
    @Test("An authority and leaves all asked for on P-256 have the keys and serial numbers 1.x gave from the same seed")
    func namingP256GivesWhatOneXGaveByDefault() throws {
        let asBefore = try TestAuthority(
            commonName: "A", keyCurve: .p256, generator: SeededGenerator(seed: TestSeed.authority))
        let first = try asBefore.issueLeaf(keyCurve: .p256, dnsNames: ["pin.example"])
        let second = try asBefore.issueLeaf(keyCurve: .p256, dnsNames: ["pin.example"])

        #expect(
            try TestDigest.publicKeySHA256(ofCertificatePEM: asBefore.certificatePEM)
                == "5a43fab5ba0a3cb8b2b8f296ad39b5d056e632fcc1c2dfa987c186a74f5d866d")
        #expect(first.publicKeySHA256 == "5cb1c614f591a9eaf606ac5b7b47379bf4e5cf71493b078c1e561f67a3aee6d8")
        #expect(
            TestDigest.hex(try Certificate(pemEncoded: first.certificatePEM).serialNumber.bytes)
                == "79c138ce1b3dd590f753123ba447148c")
        #expect(second.publicKeySHA256 == "8393252a1414b5f2981848435577425dea0433b35b9fa80cba6e9c7fc704f021")
        #expect(
            TestDigest.hex(try Certificate(pemEncoded: second.certificatePEM).serialNumber.bytes)
                == "6d2c5c850f81f376cd0cd2d666dd0b34")
    }

    /// A certificate is signed by the authority's key, so the hash is the one that goes with
    /// the authority's curve whatever the leaf's.
    @Test("A P-256 leaf read back by swift-certificates has a P-256 key, and the signature algorithm of the authority that issued it")
    func leafContents() throws {
        let leaf = try authority.issueLeaf(keyCurve: .p256, dnsNames: ["localhost", "tls.example"])
        let certificate = try Certificate(pemEncoded: leaf.certificatePEM)
        let key = try P256.Signing.PrivateKey(pemRepresentation: leaf.privateKeyPEM)

        #expect(certificate.publicKey == Certificate.PublicKey(key.publicKey))
        #expect(certificate.signatureAlgorithm == .ecdsaWithSHA384)
        #expect(try certificate.extensions.subjectAlternativeNames == SubjectAlternativeNames([
            .dnsName("localhost"), .dnsName("tls.example"),
        ]))
    }

    @Test("A renewal that keeps the key keeps a P-256 key, though a new key would be on P-384")
    func renewalKeepsTheCurve() throws {
        let original = try authority.issueLeaf(keyCurve: .p256)
        let renewed = try authority.issueLeaf(reusingKeyOf: original)

        #expect(renewed.keyCurve == .p256)
        #expect(renewed.publicKeySHA256 == original.publicKeySHA256)
        #expect(renewed.privateKeyPEM == original.privateKeyPEM)
        #expect(renewed.certificateSHA256 != original.certificateSHA256)
        #expect(try authority.issueLeaf(reusingKeyOf: nil).keyCurve == .p384)
    }

    /// The seed is the stranger's and not the suite's, so that the suite's authority is a
    /// different authority and not this one's key on another curve.
    @Test("A P-256 authority asked for by name signs with SHA-256, and a client that trusts it accepts its P-256 leaf")
    func p256Authority() async throws {
        let p256Authority = try TestAuthority(
            commonName: "P-256 Authority", keyCurve: .p256, generator: SeededGenerator(seed: TestSeed.stranger))
        let leaf = try p256Authority.issueLeaf(keyCurve: .p256)

        #expect(p256Authority.keyCurve == .p256)
        #expect(try Certificate(pemEncoded: p256Authority.certificatePEM).signatureAlgorithm == .ecdsaWithSHA256)
        #expect(try Certificate(pemEncoded: leaf.certificatePEM).signatureAlgorithm == .ecdsaWithSHA256)

        let server = try await LoopbackServer.start(serving: try leaf.serverContext(now: TestInstant.now))
        let client = try await LoopbackClient.connect(
            port: server.port, context: try p256Authority.clientContext(), serverHostname: "localhost")
        #expect(client.report.peerCertificateSHA256 == leaf.certificateSHA256)
        #expect(client.report.tlsVersion == .tlsv13)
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

    @Test("A P-256 identity loads from disk, and its digests are the ones computed outside the package")
    func loadsFromDisk() throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne, thereafter: 0x7777))
        let leaf = try scripted.issueLeaf(keyCurve: .p256)

        let loaded = try fixture.install(leaf).load(now: TestInstant.now)

        #expect(loaded.leaf.certificateSHA256 == leaf.certificateSHA256)
        #expect(loaded.leaf.publicKeySHA256 == (try P256Vector.publicKeySHA256(ofPoint: P256Vector.basePoint)))
        #expect(loaded.leaf.subjectAlternativeNames == ["localhost"])
    }

    /// SEC 1 §C.4 `ECPrivateKey` for P-256, written out by hand: version 1, the 32-byte scalar,
    /// the curve's object identifier, the 65-byte uncompressed point. The form
    /// `openssl ecparam -genkey` writes, under the label `EC PRIVATE KEY`.
    private static func sec1PEM(for leaf: TestLeaf) throws -> String {
        let key = try P256.Signing.PrivateKey(pemRepresentation: leaf.privateKeyPEM)
        var der: [UInt8] = [0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]
        der += Array(key.rawRepresentation)
        der += [0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0xA1, 0x44, 0x03, 0x42, 0x00]
        der += Array(key.publicKey.x963Representation)
        return PEMDocument(type: "EC PRIVATE KEY", derBytes: der).pemString + "\n"
    }

    @Test("A P-256 key in the SEC 1 form, as `EC PRIVATE KEY`, loads as the same identity")
    func loadsSEC1KeyFromDisk() throws {
        let leaf = try authority.issueLeaf(keyCurve: .p256)
        let identity = ServerIdentity(
            certificateChainPath: try fixture.write(leaf.chainPEM, to: "fullchain.pem", mode: 0o644),
            privateKeyPath: try fixture.write(try Self.sec1PEM(for: leaf), to: "privkey.pem", mode: 0o600))

        let loaded = try identity.load(now: TestInstant.now)

        #expect(loaded.leaf.publicKeySHA256 == leaf.publicKeySHA256)
        #expect(loaded.leaf.certificateSHA256 == leaf.certificateSHA256)
    }

    @Test("A P-384 key beside a P-256 certificate is a mismatch, as any other wrong key is")
    func keyOnAnotherCurveDoesNotMatch() throws {
        let p256 = try authority.issueLeaf(keyCurve: .p256)
        let p384 = try authority.issueLeaf(keyCurve: .p384)
        let chainPath = try fixture.write(p256.chainPEM, to: "fullchain.pem", mode: 0o644)
        let keyPath = try fixture.write(p384.privateKeyPEM, to: "privkey.pem", mode: 0o600)

        #expect(
            throws: ServerIdentityError.privateKeyDoesNotMatchCertificate(
                certificateChainPath: chainPath, privateKeyPath: keyPath)
        ) {
            try ServerIdentity(certificateChainPath: chainPath, privateKeyPath: keyPath).load(now: TestInstant.now)
        }
    }

    // MARK: - Serving, pinning, reloading

    @Test("A P-256 leaf loaded from disk is served by a default server to a default client, and is what the client sees")
    func servedFromDisk() async throws {
        let leaf = try authority.issueLeaf(keyCurve: .p256)
        let context = try ServerTLSContext.load(try fixture.install(leaf), now: TestInstant.now)
        let server = try await LoopbackServer.start(serving: context)

        let client = try await LoopbackClient.connect(
            port: server.port, context: try authority.clientContext(), serverHostname: "localhost")

        #expect(client.report.peerCertificateSHA256 == leaf.certificateSHA256)
        #expect(client.report.tlsVersion == .tlsv13)
        #expect(try await client.roundTrip("p-256") == "p-256")
        try await client.close()
        try await server.stop()
    }

    @Test("A public-key pin on a P-256 leaf matches that leaf and refuses another, naming what was served")
    func pinOnAP256Key() async throws {
        let scripted = try TestAuthority(
            commonName: "Scripted",
            generator: ScriptedGenerator(Self.authorityDraws + Self.scalarOne + Self.scalarTwo, thereafter: 0x7777))
        let pinnedLeaf = try scripted.issueLeaf(keyCurve: .p256)
        let otherLeaf = try scripted.issueLeaf(keyCurve: .p256)
        // The pin is the digest of the published base point's SubjectPublicKeyInfo, not a value
        // read back from the leaf.
        let pin = try CertificatePin.publicKey(sha256: try P256Vector.publicKeySHA256(ofPoint: P256Vector.basePoint))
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
                publicKeySHA256: try P256Vector.publicKeySHA256(ofPoint: P256Vector.twiceBasePoint)))
        try await other.stop()
    }

    /// The other direction from `P384LeafTests.reloadAcrossCurves`: a server on the default
    /// leaf takes a P-256 one.
    @Test("A reload from a P-384 leaf to a P-256 leaf on disk replaces what is served")
    func reloadAcrossCurves() async throws {
        let old = try authority.issueLeaf()
        #expect(old.keyCurve == .p384)
        let tls = try ReloadableServerTLS(identity: try fixture.install(old), now: { TestInstant.now })
        let server = try await LoopbackServer.start { pipeline in try tls.addHandler(to: pipeline) }
        let trust = try authority.clientContext()

        let before = try await LoopbackClient.connect(port: server.port, context: trust, serverHostname: "localhost")
        #expect(before.report.peerCertificateSHA256 == old.certificateSHA256)
        try await before.close()

        let new = try authority.issueLeaf(keyCurve: .p256)
        _ = try fixture.install(new)
        #expect(tls.reloadIfChanged().suggestedLogLevel == .notice)
        #expect(tls.current.leaf.publicKeySHA256 == new.publicKeySHA256)

        let after = try await LoopbackClient.connect(port: server.port, context: trust, serverHostname: "localhost")
        #expect(after.report.peerCertificateSHA256 == new.certificateSHA256)
        try await after.close()
        try await server.stop()
    }
}
