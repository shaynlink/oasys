import Darwin
import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2
import GRPCProtobuf
import Testing

@testable import OasysVmdCore

private typealias Chunk = Oasys_Vmd_V1_PortForwardChunk

/// Seule la méthode PortForward d'oasys-vmd, vers une « VM » à l'adresse 127.0.0.1.
private struct ForwardService: RegistrableRPCService {
    func registerMethods<Transport: ServerTransport>(with router: inout RPCRouter<Transport>) {
        router.registerHandler(
            forMethod: Oasys_Vmd_V1_Vmd.Method.PortForward.descriptor,
            deserializer: ProtobufDeserializer<Chunk>(),
            serializer: ProtobufSerializer<Chunk>()
        ) { request, _ in
            StreamingServerResponse { response in
                var requests = request.messages.makeAsyncIterator()
                guard case .open(let open) = try await requests.next()?.kind else {
                    throw RPCError(code: .invalidArgument, message: "`open` attendu")
                }
                try await PortForwardSession.run(
                    open: open, requests: requests, response: response,
                    spec: .with { $0.nics = [.with { $0.addressCidr = "127.0.0.1/8" }] }
                )
                return [:]
            }
        }
    }
}

@Suite struct PortForwardTests {
    /// Prise d'écoute sur la boucle locale, et son port.
    private func listener() throws -> (FileHandle, UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let status = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, size) | listen(fd, 1) | getsockname(fd, $0, &size)
            }
        }
        try #require(status == 0)
        return (FileHandle(fileDescriptor: fd, closeOnDealloc: true), UInt16(bigEndian: address.sin_port))
    }

    @Test func anApplicationThatListensIsReached() async throws {
        let (listening, port) = try listener()
        let connection = try await PortForwardSession.connect(host: "127.0.0.1", port: port)
        #expect(fcntl(connection.fileDescriptor, F_GETFL) & O_NONBLOCK == 0)
        try listening.close()
        await #expect(throws: VmdError.self) {
            try await PortForwardSession.connect(host: "127.0.0.1", port: port)
        }
    }

    /// 192.0.2.0/24 est réservé aux exemples : personne n'y répond.
    @Test func silentMachinesDoNotHoldTheOthers() async throws {
        let (listening, port) = try listener()
        let silent = (0..<ProcessInfo.processInfo.activeProcessorCount * 2).map { _ in
            Task {
                _ = try? await PortForwardSession.connect(host: "192.0.2.1", port: 9, timeout: .seconds(2))
            }
        }
        let started = ContinuousClock.now
        _ = try await PortForwardSession.connect(host: "127.0.0.1", port: port)
        #expect(ContinuousClock.now - started < .seconds(1))
        for task in silent { await task.value }
        #expect(ContinuousClock.now - started < .seconds(10))
        try listening.close()
    }

    /// Le « pod » : traite une seule connexion, puis la ferme.
    private func serve(_ listening: FileHandle, _ body: @escaping @Sendable (Int32) -> Void) {
        Thread.detachNewThread {
            let connection = accept(listening.fileDescriptor, nil, nil)
            body(connection)
            close(connection)
            try? listening.close()
        }
    }

    /// Ouvre un port-forward par un vrai transport HTTP/2 et renvoie tout ce que le pod a envoyé.
    private func forward(
        to port: UInt16, sending: @escaping @Sendable (RPCWriter<Chunk>) async throws -> Void
    ) async throws -> Data {
        let path = "/tmp/oasys-pf-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(path) }
        let server = GRPCServer(
            transport: .http2NIOPosix(
                address: .unixDomainSocket(path: path), transportSecurity: .plaintext),
            services: [ForwardService()]
        )
        return try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { try await server.serve() }
            _ = try await server.listeningAddress
            let received = try await withGRPCClient(
                transport: .http2NIOPosix(
                    target: .unixDomainSocket(path: path), transportSecurity: .plaintext)
            ) { client in
                try await client.bidirectionalStreaming(
                    request: StreamingClientRequest { writer in
                        try await writer.write(.with { $0.open = .with { $0.port = UInt32(port) } })
                        try await sending(writer)
                    },
                    descriptor: Oasys_Vmd_V1_Vmd.Method.PortForward.descriptor,
                    serializer: ProtobufSerializer<Chunk>(),
                    deserializer: ProtobufDeserializer<Chunk>(),
                    options: .defaults
                ) { response in
                    var received = Data()
                    for try await chunk in response.messages { received.append(chunk.data) }
                    return received
                }
            }
            server.beginGracefulShutdown()
            try await group.waitForAll()
            return received
        }
    }

    /// Connexion keep-alive fermée par le pod : le client n'a rien envoyé de plus ni fermé son côté.
    @Test(.timeLimit(.minutes(1))) func endsWhenThePodCloses() async throws {
        let (listening, port) = try listener()
        serve(listening) { connection in
            var buffer = [UInt8](repeating: 0, count: 16)
            _ = read(connection, &buffer, buffer.count)
            _ = write(connection, "pong", 4)
        }
        let received = try await forward(to: port) { writer in
            try await writer.write(.with { $0.data = Data("ping".utf8) })
            try await Task.sleep(for: .seconds(600))
        }
        #expect(received == Data("pong".utf8))
    }

    /// Client qui a fini d'envoyer : la réponse du pod arrive quand même en entier.
    @Test(.timeLimit(.minutes(1))) func deliversTheAnswerAfterTheClientFinished() async throws {
        let answer = [UInt8](repeating: 7, count: 300_000)
        let (listening, port) = try listener()
        serve(listening) { connection in
            var buffer = [UInt8](repeating: 0, count: 16)
            while read(connection, &buffer, buffer.count) > 0 {}
            var sent = 0
            while sent < answer.count {
                let count = answer[sent...].withUnsafeBytes { write(connection, $0.baseAddress, $0.count) }
                guard count > 0 else { return }
                sent += count
            }
        }
        let received = try await forward(to: port) { writer in
            try await writer.write(.with { $0.data = Data("ping".utf8) })
        }
        #expect(received == Data(answer))
    }
}
