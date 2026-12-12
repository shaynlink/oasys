import Darwin
import Foundation
import Testing

@testable import OasysVmdCore

@Suite struct StreamConnectionTests {
    private func socketPair() throws -> (FileHandle, FileHandle) {
        var fds: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        return (
            FileHandle(fileDescriptor: fds[0], closeOnDealloc: false),
            FileHandle(fileDescriptor: fds[1], closeOnDealloc: false)
        )
    }

    @Test func operationsOnAClosedConnectionFailWithoutCrashing() throws {
        let (a, b) = try socketPair()
        defer { try? b.close() }
        let connection = StreamConnection(a)
        connection.close()
        connection.close()
        connection.finishWriting()
        #expect(throws: VmdError.self) { try connection.write(Data("x".utf8)) }
        guard case .end = connection.read() else {
            Issue.record("lecture acceptée sur une connexion fermée")
            return
        }
    }

    @Test func writingToADisconnectedPeerThrows() throws {
        let (a, b) = try socketPair()
        try b.close()
        let connection = StreamConnection(a)
        defer { connection.close() }
        #expect(throws: VmdError.self) { try connection.write(Data("x".utf8)) }
    }

    @Test func pumpDeliversEverythingThenEnds() async throws {
        let (a, b) = try socketPair()
        let connection = StreamConnection(a)
        let (chunks, continuation) = AsyncStream<Data>.makeStream()
        connection.pump(onData: { continuation.yield($0) }, onEnd: { continuation.finish() })
        let sent = Data((0..<300_000).map { UInt8(truncatingIfNeeded: $0) })
        let writer = StreamConnection(b)
        Task.detached {
            try? writer.write(sent)
            writer.close()
        }
        var received = Data()
        for await chunk in chunks { received.append(chunk) }
        connection.close()
        #expect(received == sent)
    }

    /// Reproduit l'arrêt d'oasys-vmd : les deux côtés d'un relais se ferment pendant les échanges.
    @Test func splicedConnectionsSurviveConcurrentCloses() async throws {
        for _ in 0..<300 {
            let (clientA, relayA) = try socketPair()
            let (clientB, relayB) = try socketPair()
            VsockRelays.splice(relayA, relayB)
            await withTaskGroup(of: Void.self) { group in
                for client in [StreamConnection(clientA), StreamConnection(clientB)] {
                    group.addTask {
                        for _ in 0..<20 {
                            guard (try? client.write(Data(repeating: 7, count: 512))) != nil else { break }
                        }
                        client.close()
                    }
                }
            }
        }
    }
}
