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

    /// Une VM répond en moins d'une milliseconde : au-delà, elle s'arrête ou n'a pas encore démarré.
    public static let connectTimeout: Duration = .seconds(5)

    /// Les tentatives attendent ici. Dans le pool de Swift, qui n'a qu'un thread par cœur, quelques
    /// VM à l'arrêt suffiraient à figer tout le démon.
    private static let connecting = DispatchQueue(label: "oasys.vmd.port-forward.connect", attributes: .concurrent)

    public static func connect(
        host: String, port: UInt16, timeout: Duration = connectTimeout
    ) async throws -> FileHandle {
        try await withCheckedThrowingContinuation { continuation in
            connecting.async {
                continuation.resume(
                    with: Result {
                        if let direct = try open(host: host, port: port, typeOfService: nil, timeout: timeout) {
                            return direct
                        }
                        if let loopback = try open(
                            host: host, port: port, typeOfService: loopbackTypeOfService, timeout: timeout)
                        {
                            return loopback
                        }
                        throw failure(host: host, port: port, code: ECONNREFUSED)
                    })
            }
        }
    }

    private static func failure(host: String, port: UInt16, code: Int32) -> VmdError {
        .failedPrecondition("connexion à \(host):\(port) impossible: \(String(cString: strerror(code)))")
    }

    /// `nil` si l'application refuse la connexion.
    private static func open(
        host: String, port: UInt16, typeOfService: Int32?, timeout: Duration
    ) throws -> FileHandle? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VmdError.backend("socket(): \(String(cString: strerror(errno)))")
        }
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            let message = String(cString: strerror(errno))
            close(fd)
            throw VmdError.backend("fcntl(O_NONBLOCK): \(message)")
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
        var code = status == 0 ? 0 : errno
        if code == EINPROGRESS {
            var waiting = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let milliseconds = Int32(timeout / .milliseconds(1))
            var size = socklen_t(MemoryLayout<Int32>.size)
            switch poll(&waiting, 1, milliseconds) {
            case 0: code = ETIMEDOUT
            case 1...: getsockopt(fd, SOL_SOCKET, SO_ERROR, &code, &size)
            default: code = errno
            }
        }
        guard code == 0, fcntl(fd, F_SETFL, flags) == 0 else {
            if code == 0 { code = errno }
            close(fd)
            if code == ECONNREFUSED { return nil }
            throw failure(host: host, port: port, code: code)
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
        let connection = StreamConnection(try await connect(host: String(address), port: UInt16(open.port)))
        let (incoming, continuation) = AsyncStream<Data>.makeStream()
        connection.pump(onData: { continuation.yield($0) }, onEnd: { continuation.finish() })
        try await withThrowingTaskGroup(of: Side.self) { group in
            // Interrompt le sens encore actif, y compris une écriture bloquée vers le pod.
            defer {
                group.cancelAll()
                connection.close()
            }
            group.addTask {
                for await data in incoming {
                    try await response.write(.with { $0.kind = .data(data) })
                }
                return .pod
            }
            group.addTask {
                while let chunk = try await requests.next() {
                    guard case .data(let data) = chunk.kind else {
                        throw VmdError.invalidArgument("port-forward : message client inattendu")
                    }
                    try connection.write(data)
                }
                connection.finishWriting()
                return .client
            }
            // Le client peut finir d'envoyer avant d'avoir tout reçu. Quand c'est le pod qui
            // ferme, le flux se termine aussitôt : le client garderait sinon une connexion morte.
            while let finished = try await group.next(), finished != .pod {}
        }
    }

    /// Côté qui a fini d'envoyer.
    private enum Side {
        case client
        case pod
    }
}
