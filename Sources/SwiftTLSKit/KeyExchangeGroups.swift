import NIOSSL

/// Which key-exchange groups a context offers and accepts, in order of preference.
///
/// A TLS handshake agrees a group before it agrees anything secret, and the secret is only as
/// strong as that group. There are two lists and no way to write a third:
///
/// - ``postQuantumHybridAndP384`` offers X25519MLKEM768, then secp384r1, and nothing else. A
///   peer that can only do x25519 or secp256r1 is refused during the handshake. **It is what
///   every context uses unless another list is named.**
/// - ``libraryDefault`` leaves the choice to swift-nio-ssl, whose list also carries the two
///   256-bit curves. It is the way back, for a server with a recorded need to serve a client
///   that has neither of the other two, or a client that must reach such a server, and it has
///   to be asked for by name.
///
/// ```swift
/// import SwiftTLSKit
///
/// let options = ServerTLSOptions(
///     minimumVersion: .tls13, applicationProtocols: [], keyExchangeGroups: .postQuantumHybridAndP384)
/// print(options.keyExchangeGroups)
/// // Prints "X25519MLKEM768, secp384r1"
/// ```
///
/// The list applies under TLS 1.2 as well as 1.3. X25519MLKEM768 exists only in TLS 1.3, so a
/// TLS 1.2 handshake on the restricted list is secp384r1 or nothing.
///
/// It is a structure with named values and not an enumeration, so that a list added later is
/// an addition: the package's enumerations are closed for the whole of a major version.
public struct KeyExchangeGroups: Sendable, Hashable {
    private enum Selection: Sendable, Hashable {
        case postQuantumHybridAndP384
        case libraryDefault
    }

    private let selection: Selection

    private init(_ selection: Selection) {
        self.selection = selection
    }

    /// X25519MLKEM768, then secp384r1, and nothing else.
    ///
    /// The first is a hybrid: X25519 and ML-KEM-768 together, so the exchange holds unless both
    /// are broken. The second is the classical fallback for a peer without the hybrid, and is
    /// the 384-bit curve because the 256-bit ones are what this list exists to leave out.
    public static let postQuantumHybridAndP384 = KeyExchangeGroups(.postQuantumHybridAndP384)

    /// Whatever swift-nio-ssl offers when it is told nothing.
    ///
    /// In swift-nio-ssl 2.37 that is X25519MLKEM768, x25519, secp256r1, secp384r1. It is the
    /// library's list and moves with the library; this package does not write it down.
    public static let libraryDefault = KeyExchangeGroups(.libraryDefault)

    /// The list every entry point that is not given one uses.
    static let packageDefault = KeyExchangeGroups.postQuantumHybridAndP384

    /// What `TLSConfiguration.curves` is set to: the groups by their IANA code points, or `nil`
    /// to leave NIOSSL's own list in place.
    var nioCurves: [NIOTLSCurve]? {
        switch selection {
        case .postQuantumHybridAndP384: return [.x25519_MLKEM768, .secp384r1]
        case .libraryDefault: return nil
        }
    }
}

extension KeyExchangeGroups: CustomStringConvertible {
    /// The groups by their IANA names, most preferred first, for a start-up log line.
    public var description: String {
        switch selection {
        case .postQuantumHybridAndP384: return "X25519MLKEM768, secp384r1"
        case .libraryDefault: return "the TLS library's default groups"
        }
    }
}
