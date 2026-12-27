import Darwin
import Foundation
import Testing

@testable import OasysVmdCore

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
}
