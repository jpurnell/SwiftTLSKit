import Crypto
import NIOConcurrencyHelpers
import X509

/// Why a test certificate could not be made.
public enum TestCertificateError: Error, Sendable, Hashable {
    /// The generator did not produce a usable private key in the attempts allowed.
    ///
    /// A private key is a number from 1 to just under the order of the curve. For P-256, 32
    /// bytes from a generator are outside that range about once in four thousand million draws;
    /// for P-384, 48 bytes are outside it far less often still. A generator that fails this
    /// many times in a row is not producing random bytes.
    ///
    /// - Parameter attempts: How many draws were made.
    case keyGenerationExhausted(attempts: Int)
}

extension TestCertificateError: CustomStringConvertible {
    /// A sentence for a test failure.
    public var description: String {
        switch self {
        case .keyGenerationExhausted(let attempts):
            return "The generator produced no usable private key in \(attempts) attempts. "
                + "It is probably not producing random bytes."
        }
    }
}

/// The curve a test certificate's key is on.
///
/// P-384 is what an authority and a leaf get unless a test says otherwise: it is the curve
/// the package's own TLS defaults accept under every TLS version
/// (``SwiftTLSKit/KeyExchangeGroups/postQuantumHybridAndP384`` has secp384r1 and not secp256r1,
/// and under TLS 1.2 a client's group list is also the curves it accepts a certificate on).
/// P-256 is there to be asked for, because most certificates in use are still on it and a
/// consumer's tests should be able to serve one — including to see it refused.
///
/// Through 1.1.0 the default was P-256. A P-384 key draws 48 bytes from the generator where a
/// P-256 key draws 32, so every key and serial number a seeded test derives moved with the
/// default. Naming ``p256`` for the authority and for each leaf gives the values 1.x gave.
///
/// A structure with named values and not an enumeration, so that a curve added later is an
/// addition.
public struct TestKeyCurve: Sendable, Hashable {
    private enum Curve: Sendable, Hashable {
        case p256
        case p384
    }

    private let curve: Curve

    private init(_ curve: Curve) {
        self.curve = curve
    }

    /// NIST P-256 (`secp256r1`, `prime256v1`). The default through 1.1.0; since 2.0.0, only
    /// when asked for.
    public static let p256 = TestKeyCurve(.p256)

    /// NIST P-384 (`secp384r1`). The default.
    public static let p384 = TestKeyCurve(.p384)

    /// The curve an authority's or a leaf's key is on when no curve is named.
    static let unlessNamed = TestKeyCurve.p384

    /// How many bytes a private key on this curve is, which is how many are drawn for one.
    var scalarByteCount: Int {
        switch curve {
        case .p256: return Self.p256ScalarBytes
        case .p384: return Self.p384ScalarBytes
        }
    }

    /// The signature algorithm a key on this curve signs certificates with: the hash that
    /// matches the curve's strength (RFC 5758 §3.2).
    var signatureAlgorithm: Certificate.SignatureAlgorithm {
        switch curve {
        case .p256: return .ecdsaWithSHA256
        case .p384: return .ecdsaWithSHA384
        }
    }

    /// The key whose scalar is `bytes`, read as a big-endian number. Throws swift-crypto's
    /// error for a scalar that is zero or not below the order of the curve.
    func signingKey(scalar bytes: [UInt8]) throws -> TestSigningKey {
        switch curve {
        case .p256: return .p256(try P256.Signing.PrivateKey(rawRepresentation: bytes))
        case .p384: return .p384(try P384.Signing.PrivateKey(rawRepresentation: bytes))
        }
    }

    private static let p256ScalarBytes = 32
    private static let p384ScalarBytes = 48
}

extension TestKeyCurve: CustomStringConvertible {
    /// The curve's NIST name.
    public var description: String {
        switch curve {
        case .p256: return "P-256"
        case .p384: return "P-384"
        }
    }
}

/// A test certificate's private key, on whichever curve it was asked for.
enum TestSigningKey: Sendable {
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)

    var curve: TestKeyCurve {
        switch self {
        case .p256: return .p256
        case .p384: return .p384
        }
    }

    /// The key as unencrypted PKCS#8 PEM.
    var pemRepresentation: String {
        switch self {
        case .p256(let key): return key.pemRepresentation
        case .p384(let key): return key.pemRepresentation
        }
    }

    /// The public half's SubjectPublicKeyInfo, DER-encoded.
    var publicKeyDER: [UInt8] {
        switch self {
        case .p256(let key): return Array(key.publicKey.derRepresentation)
        case .p384(let key): return Array(key.publicKey.derRepresentation)
        }
    }

    /// The public half, as swift-certificates takes it for a certificate's subject.
    var certificatePublicKey: Certificate.PublicKey {
        switch self {
        case .p256(let key): return Certificate.PublicKey(key.publicKey)
        case .p384(let key): return Certificate.PublicKey(key.publicKey)
        }
    }

    /// The key, as swift-certificates takes it for signing a certificate.
    var certificatePrivateKey: Certificate.PrivateKey {
        switch self {
        case .p256(let key): return Certificate.PrivateKey(key)
        case .p384(let key): return Certificate.PrivateKey(key)
        }
    }
}

/// The caller's generator, shared by an authority and everything it issues.
///
/// All of the randomness in this module comes through here, from a generator the caller
/// supplied: nothing reaches for the system's. That is what lets a test choose between keys
/// that are the same on every run (a seeded generator) and keys nobody can predict (the
/// system's), and it is the caller's choice to make.
struct InjectedRandomness: Sendable {
    /// How many times a private key is drawn before giving up.
    static let maximumKeyAttempts = 16

    private static let bitsPerByte = 8

    private let generator: NIOLockedValueBox<any RandomNumberGenerator & Sendable>

    init(_ generator: some RandomNumberGenerator & Sendable) {
        self.generator = NIOLockedValueBox(generator)
    }

    /// `count` bytes: each value the generator returns contributes its eight bytes most
    /// significant first, and values are used in the order they are drawn.
    func bytes(count: Int) -> [UInt8] {
        generator.withLockedValue { generator in
            var bytes: [UInt8] = []
            bytes.reserveCapacity(count + MemoryLayout<UInt64>.size)
            while bytes.count < count {
                let word = generator.next()
                for shift in stride(from: UInt64.bitWidth - Self.bitsPerByte, through: 0, by: -Self.bitsPerByte) {
                    bytes.append(UInt8(truncatingIfNeeded: word >> UInt64(shift)))
                }
            }
            return Array(bytes.prefix(count))
        }
    }

    /// A private key on `curve` whose scalar is the next bytes drawn — 32 for P-256, 48 for
    /// P-384 — read as a big-endian number. A draw that is not a valid scalar — zero, or not
    /// below the order of the curve — is discarded and the next draw is tried.
    func signingKey(on curve: TestKeyCurve) throws(TestCertificateError) -> TestSigningKey {
        for _ in 0..<Self.maximumKeyAttempts {
            // The only way this fails for the right number of bytes is a scalar outside the valid
            // range, and the response to that is the next draw, so the error itself is not kept.
            let drawn = Result { try curve.signingKey(scalar: bytes(count: curve.scalarByteCount)) }
            if case .success(let key) = drawn {
                return key
            }
        }
        throw .keyGenerationExhausted(attempts: Self.maximumKeyAttempts)
    }
}
