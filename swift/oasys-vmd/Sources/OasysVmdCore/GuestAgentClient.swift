import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2

/// Joindre l'agent `oasys-guest-agent` d'une VM macOS ou Windows (`proto/guest/v1/agent.proto`).
public enum GuestAgentEndpoint: Sendable, Equatable {
    /// Socket Unix hôte relayé vers le vsock de la VM (macOS, Virtualization.framework).
    case unixSocket(path: String)
    /// TCP sur l'IP du pod, en mTLS (Windows sous QEMU : pas de vsock côté hôte).
    case mutualTLS(host: String, port: Int, caCertificate: String, clientCertificate: String, clientKey: String)
}

/// Port vsock de l'agent dans les invités macOS (« OG »), identique au crate Rust.
public let guestAgentVsockPort: UInt32 = 0x4f47
/// Port TCP de l'agent dans les invités Windows.
public let guestAgentTcpPort = 7447

public typealias GuestAgent = Oasys_Guest_V1_GuestAgent.Client<HTTP2ClientTransport.Posix>

public enum GuestAgentClient {
    /// Ouvre une connexion à l'agent, exécute `body`, puis la ferme.
    public static func with<T: Sendable>(
        _ endpoint: GuestAgentEndpoint, _ body: @Sendable (GuestAgent) async throws -> T
    ) async throws -> T {
        let transport: HTTP2ClientTransport.Posix
        switch endpoint {
        case .unixSocket(let path):
            // L'autorité dérivée d'un socket Unix est son chemin, refusé par hyper (tonic) :
            // `:authority` explicite et valide.
            var config = HTTP2ClientTransport.Posix.Config.defaults
            config.http2.authority = "oasys-guest-agent"
            transport = try .http2NIOPosix(
                target: .unixDomainSocket(path: path), transportSecurity: .plaintext, config: config)
        case .mutualTLS(let host, let port, let ca, let certificate, let key):
            transport = try .http2NIOPosix(
                target: .ipv4(address: host, port: port),
                transportSecurity: .mTLS(
                    certificateChain: [.file(path: certificate, format: .pem)],
                    privateKey: .file(path: key, format: .pem)
                ) { config in
                    config.trustRoots = .certificates([.file(path: ca, format: .pem)])
                })
        }
        return try await withGRPCClient(transport: transport) { client in
            try await body(GuestAgent(wrapping: client))
        }
    }

    /// Attend que l'agent réponde (démarrage de l'invité), au plus `timeout`.
    public static func waitReady(
        _ endpoint: GuestAgentEndpoint, timeout: Duration
    ) async throws -> Oasys_Guest_V1_AgentInfo {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        var lastError: any Error = VmdError.failedPrecondition("agent invité injoignable")
        while clock.now < deadline {
            do {
                return try await with(endpoint) { agent in
                    try await agent.info(Oasys_Guest_V1_Empty(), options: .withTimeout(.seconds(5)))
                }
            } catch {
                lastError = error
                try await Task.sleep(for: .seconds(2))
            }
        }
        throw VmdError.failedPrecondition("agent invité injoignable après \(timeout) : \(lastError)")
    }

    /// Conversion d'un `ProcessSpec` vmd vers l'agent : pas de rootfs, de montages, de limites
    /// cgroup ni de capabilities hors Linux (la VM entière est le conteneur).
    public static func processSpec(_ spec: Oasys_Vmd_V1_ProcessSpec) throws -> Oasys_Guest_V1_ProcessSpec {
        guard !spec.args.isEmpty else {
            throw VmdError.invalidArgument("processus \(spec.processID) : args vide")
        }
        guard spec.mounts.isEmpty else {
            throw VmdError.unsupported("montages de volumes hors invité Linux")
        }
        return .with {
            $0.processID = spec.processID
            $0.args = spec.args
            $0.env = spec.env
            $0.cwd = spec.cwd
            $0.terminal = spec.terminal
            if !spec.user.username.isEmpty {
                $0.user = .with { $0.username = spec.user.username }
            }
        }
    }
}

extension CallOptions {
    static func withTimeout(_ timeout: Duration) -> CallOptions {
        var options = CallOptions.defaults
        options.timeout = timeout
        return options
    }
}
