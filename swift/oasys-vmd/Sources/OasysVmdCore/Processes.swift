import Containerization
import ContainerizationOCI
import Foundation
import GRPCCore
import Synchronization

/// Ports vsock hôte pour le stdio des processus, hors de la plage de Containerization (0x1000_0000+).
public enum StdioPorts {
    private static let next = Atomic<UInt32>(0x2000_0000)
    public static func allocate() -> UInt32 {
        next.wrappingAdd(1, ordering: .relaxed).oldValue
    }
}

/// Relie un flux stdio (connexion vsock ouverte par la VM) à un consommateur d'octets.
/// `onData` reçoit chaque bloc ; `onEnd` est appelé une seule fois à la fin du flux.
func pump(_ handle: FileHandle, onData: @escaping @Sendable (Data) -> Void, onEnd: @escaping @Sendable () -> Void) {
    handle.readabilityHandler = { handle in
        let data = handle.availableData
        if data.isEmpty {
            handle.readabilityHandler = nil
            onEnd()
        } else {
            onData(data)
        }
    }
}

/// Accepte la première connexion de la VM sur `listener` (avec délai maximal).
func acceptFirst(_ listener: VsockListener, timeoutSeconds: UInt64 = 30) async throws -> FileHandle {
    try await withThrowingTaskGroup(of: FileHandle?.self) { group in
        group.addTask {
            for await handle in listener { return handle }
            return nil
        }
        group.addTask {
            try await Task.sleep(nanoseconds: timeoutSeconds * 1_000_000_000)
            return nil
        }
        defer {
            group.cancelAll()
            try? listener.finish()
        }
        guard let first = try await group.next(), let handle = first else {
            throw VmdError.failedPrecondition("la VM ne s'est pas connectée au port vsock \(listener.port)")
        }
        return handle
    }
}

/// Variante de `acceptFirst` pour un flux optionnel (stdin absent, stderr fusionné au TTY).
func acceptOptional(_ listener: VsockListener?) async throws -> FileHandle? {
    guard let listener else { return nil }
    return try await acceptFirst(listener)
}

/// Itérateur de requêtes gRPC confié à une seule tâche enfant. `@unchecked Sendable` est
/// sûr ici : la tâche qui le crée ne l'utilise plus après l'avoir transmis.
final class ExclusiveIterator<Element: Sendable>: @unchecked Sendable {
    private var base: RPCAsyncSequence<Element, any Error>.AsyncIterator

    init(_ base: RPCAsyncSequence<Element, any Error>.AsyncIterator) {
        self.base = base
    }

    func next() async throws -> Element? {
        try await base.next()
    }
}

/// Clé d'un processus : unique par VM.
public struct ProcessKey: Hashable, Sendable {
    public let vmID: String
    public let containerID: String
    public let processID: String

    public init(vmID: String, containerID: String, processID: String) {
        self.vmID = vmID
        self.containerID = containerID
        self.processID = processID
    }
}

/// Processus lancé par `Spawn` : PID, journal CRI, statut de sortie.
final class ManagedProcess: Sendable {
    struct State {
        var exit: Oasys_Vmd_V1_WaitEvent?
        var waiters: [CheckedContinuation<Oasys_Vmd_V1_WaitEvent, Never>] = []
        var openStreams: Int
        var handles: [FileHandle] = []
    }

    let pid: Int32
    let log: CriLogWriter?
    let state: Mutex<State>

    init(pid: Int32, log: CriLogWriter?, openStreams: Int, handles: [FileHandle]) {
        self.pid = pid
        self.log = log
        self.state = Mutex(State(openStreams: openStreams, handles: handles))
    }

    func streamEnded() {
        state.withLock { $0.openStreams -= 1 }
    }

    func complete(_ event: Oasys_Vmd_V1_WaitEvent) {
        let waiters = state.withLock { state -> [CheckedContinuation<Oasys_Vmd_V1_WaitEvent, Never>] in
            state.exit = event
            for handle in state.handles {
                handle.readabilityHandler = nil
                try? handle.close()
            }
            state.handles = []
            defer { state.waiters = [] }
            return state.waiters
        }
        log?.finish(stream: .stdout)
        log?.finish(stream: .stderr)
        log?.close()
        for waiter in waiters { waiter.resume(returning: event) }
    }

    func waitForExit() async -> Oasys_Vmd_V1_WaitEvent {
        await withCheckedContinuation { continuation in
            let ready = state.withLock { state -> Oasys_Vmd_V1_WaitEvent? in
                if let exit = state.exit { return exit }
                state.waiters.append(continuation)
                return nil
            }
            if let ready { continuation.resume(returning: ready) }
        }
    }

    /// Laisse aux flux stdio le temps de se vider après la sortie (au plus `timeout`).
    func drain(timeout: Duration = .seconds(2)) async {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        while state.withLock({ $0.openStreams > 0 }) && clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(20))
        }
    }
}

/// Table des processus de toutes les VM.
public actor ProcessTable {
    private var processes: [ProcessKey: ManagedProcess] = [:]

    public init() {}

    /// Lance un processus non interactif dont stdout/stderr vont dans `log_path` (format CRI).
    public func spawn(_ spec: Oasys_Vmd_V1_ProcessSpec, machine: any Machine) async throws -> Int32 {
        try validateIdentifier(spec.processID, kind: "processus")
        let key = ProcessKey(vmID: spec.vmID, containerID: spec.containerID, processID: spec.processID)
        if let existing = processes[key], existing.state.withLock({ $0.exit == nil }) {
            throw VmdError.alreadyExists(kind: "processus", id: spec.processID)
        }
        if machine.guestOS != .linux {
            let log = spec.logPath.isEmpty ? nil : try CriLogWriter(path: spec.logPath)
            do {
                let (pid, process) = try await GuestAgentOperations.spawn(spec, machine: machine, log: log)
                processes[key] = process
                return pid
            } catch {
                log?.close()
                throw error
            }
        }
        let role = ProcessRole(spec)
        let oci = try OciSpecBuilder.build(spec, role: role)
        let log = spec.logPath.isEmpty ? nil : try CriLogWriter(path: spec.logPath)

        let stdoutPort = StdioPorts.allocate()
        let stderrPort = spec.terminal ? nil : StdioPorts.allocate()
        let stdoutListener = try machine.listen(stdoutPort)
        let stderrListener = try stderrPort.map { try machine.listen($0) }

        let agent = try await machine.dialAgent()
        let pid: Int32
        let handles: [FileHandle]
        do {
            // emptyDir sur le disque scratch : le dossier source est créé à la demande (ADR-009).
            for mount in spec.mounts where mount.ensureSource {
                try await agent.mkdir(path: mount.source, all: true, perms: 0o777)
            }
            async let stdoutHandle = acceptFirst(stdoutListener)
            async let stderrHandle = acceptOptional(stderrListener)
            try await agent.createProcess(
                id: spec.processID,
                containerID: role.containerID,
                stdinPort: nil,
                stdoutPort: stdoutPort,
                stderrPort: stderrPort,
                ociRuntimePath: nil,
                configuration: oci,
                options: nil
            )
            handles = [try await stdoutHandle] + [try await stderrHandle].compactMap { $0 }
            pid = try await agent.startProcess(id: spec.processID, containerID: role.containerID)
        } catch {
            try? stdoutListener.finish()
            try? stderrListener?.finish()
            try? await agent.close()
            log?.close()
            throw error
        }

        let managed = ManagedProcess(pid: pid, log: log, openStreams: handles.count, handles: handles)
        let streams: [CriStream] = spec.terminal ? [.stdout] : [.stdout, .stderr]
        for (handle, stream) in zip(handles, streams) {
            pump(
                handle,
                onData: { data in log?.write(data, stream: stream) },
                onEnd: { managed.streamEnded() }
            )
        }
        processes[key] = managed

        let processID = spec.processID
        let containerID = role.containerID
        Task.detached {
            let status: ExitStatus
            do {
                status = try await agent.waitProcess(id: processID, containerID: containerID, timeoutInSeconds: nil)
            } catch {
                status = ExitStatus(exitCode: 255, exitedAt: Date())
            }
            await managed.drain()
            managed.complete(
                .with {
                    $0.exitCode = status.exitCode
                    $0.finishedAtNs = status.exitedAt.unixNanos
                })
            try? await agent.deleteProcess(id: processID, containerID: containerID)
            try? await agent.close()
        }
        return pid
    }

    public func wait(_ key: ProcessKey) async throws -> Oasys_Vmd_V1_WaitEvent {
        let process = try lookup(key)
        return await process.waitForExit()
    }

    public func signal(_ key: ProcessKey, signal: Int32, machine: any Machine) async throws {
        let process = try lookup(key)
        guard process.state.withLock({ $0.exit == nil }) else { return }
        if machine.guestOS != .linux {
            return try await GuestAgentOperations.signal(key, signal: signal, machine: machine)
        }
        try await machine.withAgent { agent in
            try await agent.signalProcess(
                id: key.processID, containerID: key.containerID.isEmpty ? nil : key.containerID, signal: signal)
        }
    }

    public func reopenLog(_ key: ProcessKey) throws {
        let process = try lookup(key)
        guard let log = process.log else {
            throw VmdError.failedPrecondition("processus \(key.processID) sans journal")
        }
        try log.reopen()
    }

    /// Conteneurs ayant un processus principal en cours dans la VM.
    public func runningContainers(vmID: String) -> [String] {
        processes
            .filter { $0.key.vmID == vmID && $0.key.containerID == $0.key.processID }
            .filter { $0.value.state.withLock { $0.exit == nil } }
            .map(\.key.containerID)
            .sorted()
    }

    /// Oublie les processus d'une VM supprimée.
    public func forget(vmID: String) {
        processes = processes.filter { $0.key.vmID != vmID }
    }

    private func lookup(_ key: ProcessKey) throws -> ManagedProcess {
        guard let process = processes[key] else {
            throw VmdError.notFound(kind: "processus", id: "\(key.vmID)/\(key.containerID)/\(key.processID)")
        }
        return process
    }
}
