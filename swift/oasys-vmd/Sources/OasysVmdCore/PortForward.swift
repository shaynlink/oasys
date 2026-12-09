import Darwin
import Foundation
import GRPCCore

/// Chaque pod-vm a une IP routée depuis l'hôte (passerelle du réseau vmnet) : le
/// port-forward est donc une simple connexion TCP hôte → IP du pod, relayée sur le flux gRPC.
public enum PortForwardSession {
    public static func connect(host: String, port: UInt16) throws -> FileHandle {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VmdError.backend("socket(): \(String(cString: strerror(errno)))")
        }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
            close(fd)
            throw VmdError.invalidArgument("adresse \(host) invalide")
        }
        let status = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard status == 0 else {
            let message = String(cString: strerror(errno))
            close(fd)
            throw VmdError.failedPrecondition("connexion à \(host):\(port) impossible: \(message)")
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    public static func run(
        open: Oasys_Vmd_V1_PortForwardOpen,
        requests: RPCAsyncSequence<Oasys_Vmd_V1_PortForwardChunk, any Error>.AsyncIterator,
        response: RPCWriter<Oasys_Vmd_V1_PortForwardChunk>,
        spec: Oasys_Vmd_V1_VmSpec
    ) async throws {
        let requests = ExclusiveIterator(requests)
        guard open.port > 0, open.port <= UInt32(UInt16.max) else {
            throw VmdError.invalidArgument("port \(open.port) invalide")
        }
        guard let nic = spec.nics.first, let address = nic.addressCidr.split(separator: "/").first else {
            throw VmdError.failedPrecondition("vm \(spec.id) sans adresse réseau")
        }
        let connection = try connect(host: String(address), port: UInt16(open.port))
        let (incoming, continuation) = AsyncStream<Data>.makeStream()
        pump(connection, onData: { continuation.yield($0) }, onEnd: { continuation.finish() })
        let downstream = Task {
            for await data in incoming {
                try await response.write(.with { $0.kind = .data(data) })
            }
        }
        do {
            while let chunk = try await requests.next() {
                guard case .data(let data) = chunk.kind else {
                    throw VmdError.invalidArgument("port-forward : message client inattendu")
                }
                try connection.write(contentsOf: data)
            }
            shutdown(connection.fileDescriptor, SHUT_WR)
            try await downstream.value
        } catch {
            downstream.cancel()
            try? connection.close()
            throw error
        }
        try? connection.close()
    }
}
