import Darwin
import Foundation
import GRPCCore

/// Chaque pod-vm a une IP routée depuis l'hôte (passerelle du réseau vmnet) : le
/// port-forward est donc une simple connexion TCP hôte → IP du pod, relayée sur le flux gRPC.
///
/// Une application peut aussi n'écouter que la boucle locale de sa VM. La connexion est alors refaite
/// avec un DSCP que le ruleset de l'invité (`oasys-loopback`, crate `oasys-net`) redirige vers
/// 127.0.0.1, pour la seule passerelle.
public enum PortForwardSession {
    /// Le même que `LOOPBACK_DSCP` dans `oasys-net` ; les deux bits de poids faible sont ceux d'ECN.
    static let loopbackTypeOfService: Int32 = 0x2f << 2

    public static func connect(host: String, port: UInt16) throws -> FileHandle {
        do {
            return try connect(host: host, port: port, typeOfService: nil)
        } catch let refused as VmdError {
            do {
                return try connect(host: host, port: port, typeOfService: loopbackTypeOfService)
            } catch {
                throw refused
            }
        }
    }

    private static func connect(host: String, port: UInt16, typeOfService: Int32?) throws -> FileHandle {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VmdError.backend("socket(): \(String(cString: strerror(errno)))")
        }
        if var typeOfService {
            guard setsockopt(fd, IPPROTO_IP, IP_TOS, &typeOfService, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                let message = String(cString: strerror(errno))
                close(fd)
                throw VmdError.backend("setsockopt(IP_TOS): \(message)")
            }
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
        let connection = StreamConnection(try connect(host: String(address), port: UInt16(open.port)))
        defer { connection.close() }
        let (incoming, continuation) = AsyncStream<Data>.makeStream()
        connection.pump(onData: { continuation.yield($0) }, onEnd: { continuation.finish() })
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
                try connection.write(data)
            }
            connection.finishWriting()
            try await downstream.value
        } catch {
            downstream.cancel()
            throw error
        }
    }
}
