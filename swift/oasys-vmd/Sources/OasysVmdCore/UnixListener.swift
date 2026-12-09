import Darwin
import Foundation
import Synchronization

/// Socket Unix en écoute côté hôte : chaque client accepté est remis à `onAccept`.
/// Sert à exposer l'agent vsock d'une VM macOS et le `-netdev stream` de QEMU.
public final class UnixListener: Sendable {
    public let path: String
    private let fd: Int32
    private let closed = Atomic<Bool>(false)

    public init(path: String, onAccept: @escaping @Sendable (FileHandle) -> Void) throws {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw VmdError.backend("socket(AF_UNIX): \(String(cString: strerror(errno)))") }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else {
            Darwin.close(fd)
            throw VmdError.invalidArgument("chemin de socket trop long: \(path)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: path.utf8)
            buffer[path.utf8.count] = 0
        }
        unlink(path)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0, chmod(path, 0o600) == 0, Darwin.listen(fd, 16) == 0 else {
            let message = String(cString: strerror(errno))
            Darwin.close(fd)
            throw VmdError.backend("écoute sur \(path) impossible: \(message)")
        }
        self.path = path
        self.fd = fd
        // `close()` ferme le descripteur : `accept` échoue alors et la boucle se termine.
        Thread.detachNewThread {
            while true {
                let client = accept(fd, nil, nil)
                if client < 0 {
                    if errno == EINTR { continue }
                    return
                }
                onAccept(FileHandle(fileDescriptor: client, closeOnDealloc: true))
            }
        }
    }

    /// Arrête l'écoute et supprime le socket (idempotent).
    public func close() {
        guard !closed.exchange(true, ordering: .relaxed) else { return }
        shutdown(fd, SHUT_RDWR)
        Darwin.close(fd)
        unlink(path)
    }

    deinit { close() }
}
