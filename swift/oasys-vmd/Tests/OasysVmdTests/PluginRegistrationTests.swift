import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2
import Logging
import Testing

@testable import OasysVmdCore

@Suite struct PluginRegistrationTests {
    /// Le kubelet (grpc-go) envoie le chemin du socket encodé comme `:authority`.
    @Test func answersTheKubeletWithItsSocketPathAsAuthority() async throws {
        let socket = "/tmp/oasys-reg-test-\(UUID().uuidString.prefix(8)).sock"
        let service = PluginRegistrationService(
            type: "CSIPlugin",
            name: "oasys.dev",
            endpoint: "/var/lib/kubelet/plugins/oasys.dev/csi.sock",
            supportedVersions: ["1.0.0"],
            logger: Logger(label: "test"))
        let server = GRPCServer(
            transport: .http2NIOPosix(address: .unixDomainSocket(path: socket), transportSecurity: .plaintext),
            services: [service]
        )
        var config = HTTP2ClientTransport.Posix.Config.defaults
        config.http2.authority = "%2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Foasys.dev-reg.sock"
        try await withThrowingDiscardingTaskGroup { group in
            group.addTask { try await server.serve() }
            _ = try await server.listeningAddress
            try await withGRPCClient(
                transport: .http2NIOPosix(
                    target: .unixDomainSocket(path: socket), transportSecurity: .plaintext, config: config)
            ) { client in
                let registration = Pluginregistration_Registration.Client(wrapping: client)
                let info = try await registration.getInfo(Pluginregistration_InfoRequest())
                #expect(info.type == "CSIPlugin")
                #expect(info.name == "oasys.dev")
                #expect(info.endpoint == "/var/lib/kubelet/plugins/oasys.dev/csi.sock")
                #expect(info.supportedVersions == ["1.0.0"])
                _ = try await registration.notifyRegistrationStatus(.with { $0.pluginRegistered = true })
            }
            server.beginGracefulShutdown()
        }
        try? FileManager.default.removeItem(atPath: socket)
    }
}
