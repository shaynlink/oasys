import Containerization
import Foundation
import GRPCCore
import Synchronization

/// Exec interactif ou non : le premier message client porte `start`, puis stdin/resize/close_stdin.
/// Le serveur renvoie stdout/stderr au fil de l'eau, puis un unique `exit`.
public enum ExecSession {
    public static func run(
        start: Oasys_Vmd_V1_ExecStart,
        requests: RPCAsyncSequence<Oasys_Vmd_V1_ExecChunk, any Error>.AsyncIterator,
        response: RPCWriter<Oasys_Vmd_V1_ExecChunk>,
        machine: any Machine
    ) async throws {
        let requests = ExclusiveIterator(requests)
        let spec = start.process
        try validateIdentifier(spec.processID, kind: "exec")
        if machine.guestOS != .linux {
            return try await GuestAgentOperations.exec(
                start: start, requests: requests, response: response, machine: machine)
        }
        let role = ProcessRole(spec)
        if case .containerInit = role {
            throw VmdError.invalidArgument("exec : process_id doit différer du container_id")
        }
        let oci = try OciSpecBuilder.build(spec, role: role)

        let stdinPort = start.stdin ? StdioPorts.allocate() : nil
        let stdoutPort = StdioPorts.allocate()
        let stderrPort = spec.terminal ? nil : StdioPorts.allocate()
        let stdinListener = try stdinPort.map { try machine.listen($0) }
        let stdoutListener = try machine.listen(stdoutPort)
        let stderrListener = try stderrPort.map { try machine.listen($0) }

        let agent = try await machine.dialAgent()
        defer { Task { try? await agent.close() } }

        async let stdinHandle = acceptOptional(stdinListener)
        async let stdoutHandle = acceptFirst(stdoutListener)
        async let stderrHandle = acceptOptional(stderrListener)
        try await agent.createProcess(
            id: spec.processID,
            containerID: role.containerID,
            stdinPort: stdinPort,
            stdoutPort: stdoutPort,
            stderrPort: stderrPort,
            ociRuntimePath: nil,
            configuration: oci,
            options: nil
        )
        let stdin = try await stdinHandle.map(StreamConnection.init)
        defer { stdin?.close() }
        let outputs: [(StreamConnection, Bool)] =
            [(StreamConnection(try await stdoutHandle), false)]
            + [try await stderrHandle].compactMap { $0.map { (StreamConnection($0), true) } }
        _ = try await agent.startProcess(id: spec.processID, containerID: role.containerID)

        let (chunks, continuation) = AsyncStream<Oasys_Vmd_V1_ExecChunk>.makeStream()
        let remaining = Mutex(outputs.count)
        for (connection, isStderr) in outputs {
            connection.pump(
                onData: { data in
                    continuation.yield(.with { $0.kind = isStderr ? .stderr(data) : .stdout(data) })
                },
                onEnd: {
                    // Les connexions vsock du `VsockListener` ne se ferment pas seules.
                    connection.close()
                    let done = remaining.withLock { count -> Bool in
                        count -= 1
                        return count == 0
                    }
                    if done { continuation.finish() }
                }
            )
        }

        let writer = Task {
            for await chunk in chunks {
                try await response.write(chunk)
            }
        }
        let processID = spec.processID
        let containerID = role.containerID
        let input = Task {
            while let chunk = try await requests.next() {
                switch chunk.kind {
                case .stdin(let data):
                    try stdin?.write(data)
                case .resize(let size):
                    try await agent.resizeProcess(
                        id: processID, containerID: containerID, columns: size.width, rows: size.height)
                case .closeStdin:
                    stdin?.close()
                    try await agent.closeProcessStdin(id: processID, containerID: containerID)
                default:
                    throw VmdError.invalidArgument("exec : message client inattendu")
                }
            }
        }
        let status: ExitStatus
        do {
            status = try await agent.waitProcess(id: processID, containerID: containerID, timeoutInSeconds: nil)
        } catch {
            input.cancel()
            writer.cancel()
            throw error
        }
        input.cancel()
        // Les flux se ferment quand la VM a tout envoyé ; au-delà de 2 s on clôt la sortie.
        Task {
            try? await Task.sleep(for: .seconds(2))
            continuation.finish()
        }
        try await writer.value
        try await response.write(
            .with {
                $0.kind = .exit(
                    .with {
                        $0.exitCode = status.exitCode
                        $0.finishedAtNs = status.exitedAt.unixNanos
                    })
            })
        try? await agent.deleteProcess(id: processID, containerID: containerID)
    }
}
