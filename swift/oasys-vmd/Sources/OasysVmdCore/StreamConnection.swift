import Darwin
import Foundation
import Synchronization

/// Connexion (vsock, socket Unix ou TCP) utilisée par plusieurs tâches : lecture, écriture, arrêt.
///
/// `FileHandle` lève une exception Objective-C, impossible à intercepter en Swift, quand on lit
/// (`availableData`) une connexion rompue ou qu'on écrit sur un descripteur fermé entre-temps :
/// tout oasys-vmd s'arrêtait alors avec ses VM. Ici les E/S passent par read(2)/write(2), et le
/// descripteur n'est fermé que lorsque plus personne ne l'utilise : son numéro ne peut pas être
/// réattribué à une autre connexion pendant une opération.
final class StreamConnection: Sendable {
    private struct State {
        var uses = 0
        var closing = false
        var closed = false
    }

    enum ReadResult {
        case data(Data)
        /// Rien à lire pour l'instant.
        case none
        /// Fin du flux, erreur ou connexion fermée localement.
        case end
    }

    /// Écrire à un pair déconnecté renvoie EPIPE au lieu d'arrêter le processus. SO_NOSIGPIPE ne
    /// suffit pas : macOS le refuse (EINVAL) quand le pair est déjà parti.
    private static let ignoreSigpipe: Void = { _ = signal(SIGPIPE, SIG_IGN) }()

    private let handle: FileHandle
    private let fd: Int32
    private let state = Mutex(State())

    /// Prend possession de `handle`, qui ne doit plus être utilisé ni fermé directement.
    init(_ handle: FileHandle) {
        self.handle = handle
        self.fd = handle.fileDescriptor
        _ = Self.ignoreSigpipe
    }

    /// Exécute `body` en garantissant que le descripteur reste ouvert ; `nil` s'il est fermé.
    private func withDescriptor<T>(_ body: (Int32) throws -> T) rethrows -> T? {
        guard state.withLock({ state in
            if state.closing { return false }
            state.uses += 1
            return true
        }) else { return nil }
        defer {
            let last = state.withLock { state -> Bool in
                state.uses -= 1
                return Self.claimClose(&state)
            }
            if last { closeDescriptor() }
        }
        return try body(fd)
    }

    private static func claimClose(_ state: inout State) -> Bool {
        guard state.closing, state.uses == 0, !state.closed else { return false }
        state.closed = true
        return true
    }

    private func closeDescriptor() {
        handle.readabilityHandler = nil
        try? handle.close()
    }

    /// Ferme la connexion, tout de suite ou à la fin des opérations en cours (interrompues).
    func close() {
        let last = state.withLock { state -> Bool in
            state.closing = true
            if state.uses > 0 { shutdown(fd, SHUT_RDWR) }
            return Self.claimClose(&state)
        }
        if last { closeDescriptor() }
    }

    /// Signale la fin des envois ; la lecture continue.
    func finishWriting() {
        withDescriptor { _ = shutdown($0, SHUT_WR) }
    }

    func read() -> ReadResult {
        withDescriptor { fd -> ReadResult in
            var buffer = [UInt8](repeating: 0, count: 65536)
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count > 0 { return .data(Data(buffer[..<count])) }
            if count < 0, errno == EINTR || errno == EAGAIN { return .none }
            return .end
        } ?? .end
    }

    /// Écrit tout `data` ; échoue si la connexion est fermée ou rompue.
    func write(_ data: Data) throws {
        let written: Void? = try withDescriptor { fd in
            try data.withUnsafeBytes { bytes in
                var offset = 0
                while offset < bytes.count {
                    let count = Darwin.write(fd, bytes.baseAddress! + offset, bytes.count - offset)
                    if count >= 0 {
                        offset += count
                    } else if errno == EAGAIN {
                        var waiting = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                        _ = poll(&waiting, 1, -1)
                    } else if errno != EINTR {
                        throw VmdError.backend("écriture interrompue: \(String(cString: strerror(errno)))")
                    }
                }
            }
        }
        if written == nil { throw VmdError.failedPrecondition("connexion fermée") }
    }

    /// Appelle `onData` pour chaque bloc reçu, puis `onEnd` une seule fois à la fin du flux. Après
    /// un `close()` local, plus aucun appel n'est garanti.
    func pump(onData: @escaping @Sendable (Data) -> Void, onEnd: @escaping @Sendable () -> Void) {
        withDescriptor { _ in
            handle.readabilityHandler = { [self] _ in
                switch read() {
                case .data(let data): onData(data)
                case .none: break
                case .end:
                    withDescriptor { _ in handle.readabilityHandler = nil }
                    onEnd()
                }
            }
        }
    }
}
