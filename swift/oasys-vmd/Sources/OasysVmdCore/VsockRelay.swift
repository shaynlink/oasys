import Containerization
import Darwin
import Foundation
import Synchronization

/// Pont socket Unix (dans la VM) → vsock → socket Unix (hôte).
/// `vminitd` écoute `guest_path` dans la VM et ouvre une connexion vsock vers l'hôte pour
/// chaque client ; le démon relaie chacune vers `host_unix_path`. Sert au kubelet de la
/// node-vm pour joindre oasys-cri (`/run/oasys/cri.sock` → `/var/run/oasys/cri.sock`).
public final class VsockRelays: Sendable {
    private let tasks = Mutex<[String: Task<Void, Never>]>([:])

    public init() {}

    public static func connectUnix(_ path: String) throws -> FileHandle {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw VmdError.backend("socket(AF_UNIX): \(String(cString: strerror(errno)))") }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.utf8.count < capacity else {
            close(fd)
            throw VmdError.invalidArgument("chemin de socket trop long: \(path)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: path.utf8)
            buffer[path.utf8.count] = 0
        }
        let status = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard status == 0 else {
            let message = String(cString: strerror(errno))
            close(fd)
            throw VmdError.failedPrecondition("connexion à \(path) impossible: \(message)")
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    /// Relie deux descripteurs jusqu'à fermeture de l'un d'eux.
    static func splice(_ a: FileHandle, _ b: FileHandle) {
        let closed = Mutex(false)
        let closeBoth: @Sendable () -> Void = {
            let first = closed.withLock { done -> Bool in
                defer { done = true }
                return !done
            }
            guard first else { return }
            a.readabilityHandler = nil
            b.readabilityHandler = nil
            try? a.close()
            try? b.close()
        }
        pump(a, onData: { try? b.write(contentsOf: $0) }, onEnd: closeBoth)
        pump(b, onData: { try? a.write(contentsOf: $0) }, onEnd: closeBoth)
    }

    public func start(_ request: Oasys_Vmd_V1_RelayVsockRequest, machine: any Machine) async throws {
        let guestPath = request.guestUnixPath
        guard request.hostUnixPath.hasPrefix("/"), guestPath.hasPrefix("/") else {
            throw VmdError.invalidArgument("relay : chemins absolus requis")
        }
        let key = "\(request.vmID):\(guestPath)"
        if tasks.withLock({ $0[key] != nil }) { return }
        let listener = try machine.listen(request.port)
        let configuration = UnixSocketConfiguration(
            source: URL(fileURLWithPath: request.hostUnixPath),
            destination: URL(fileURLWithPath: guestPath),
            direction: .into
        )
        let parent = (guestPath as NSString).deletingLastPathComponent
        try await machine.withAgent { agent in
            if !parent.isEmpty, parent != "/" {
                try await agent.mkdir(path: parent, all: true, perms: 0o755)
            }
            guard let relay = agent as? any SocketRelayAgent else {
                throw VmdError.failedPrecondition("l'agent de la vm \(request.vmID) ne sait pas relayer de socket")
            }
            try await relay.relaySocket(port: request.port, configuration: configuration)
        }
        let hostPath = request.hostUnixPath
        let task = Task.detached {
            for await guest in listener {
                guard let host = try? Self.connectUnix(hostPath) else {
                    try? guest.close()
                    continue
                }
                Self.splice(guest, host)
            }
        }
        tasks.withLock { $0[key] = task }
    }

    public func stopAll(vmID: String) {
        tasks.withLock { tasks in
            for (key, task) in tasks where key.hasPrefix("\(vmID):") {
                task.cancel()
                tasks.removeValue(forKey: key)
            }
        }
    }
}
