import Containerization
import ContainerizationExtras
import Foundation
import Logging
import Synchronization
import Virtualization

/// Ajoute un ballon mémoire virtio aux VM Linux : Containerization n'en configure pas.
struct MemoryBalloonExtension: VZInstanceExtension {
    func configureVZ(
        _ config: inout VZVirtualMachineConfiguration,
        allocator: any AddressAllocator<Character>,
        storageDeviceCount: Int,
        mountsByID: [String: [Containerization.Mount]]
    ) throws {
        config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
    }
}

/// Mémoire d'une VM à un instant donné, vue de l'hôte (empreinte) et de l'invité (cgroups).
public struct MemorySample: Sendable, Equatable {
    public var configuredBytes: UInt64
    public var footprintBytes: UInt64
    public var usageBytes: UInt64
    public var inactiveFileBytes: UInt64
    public var cpuUsec: UInt64
    public var takenAt: ContinuousClock.Instant

    /// Pages de fichiers que Linux a dû relire après éviction.
    var fileRefaults: UInt64 = 0

    /// Mémoire que les conteneurs utilisent vraiment : leur cache de fichiers inactif se relit.
    public var workingSetBytes: UInt64 {
        usageBytes > inactiveFileBytes ? usageBytes - inactiveFileBytes : 0
    }
}

/// Décide si une VM garde assez de mémoire inutilisée pour justifier une récupération (ADR-018).
public struct ReclaimPolicy: Sendable {
    static let mib: UInt64 = 1 << 20
    /// Noyau, vminitd et tables de pages : hors des cgroups des conteneurs.
    static let systemReserveBytes = 192 * mib
    /// En deçà, le gain ne vaut pas les relectures de cache.
    static let minimumGainBytes = 256 * mib
    /// Au-delà, les conteneurs sont en train d'allouer.
    static let maximumGrowthBytes = 64 * mib
    /// Cœurs utilisés en moyenne au-delà desquels la VM travaille (compilation…).
    static let maximumCores = 1.0
    /// Pour une VM active, exiger à la fois un cache inactif et un écart d'au moins 512 Mio.
    static let minimumBusyGainBytes = 512 * mib
    /// 64 Mio de relectures sur le noyau Oasys à pages de 4 Kio.
    static let maximumFileRefaults: UInt64 = 16_384

    struct Plan: Sendable {
        let targetBytes: UInt64
        let ceilingBytes: UInt64
        let busy: Bool
    }

    /// Taille à laisser à la VM, ou nil si la marge est insuffisante.
    public static func target(current: MemorySample, previous: MemorySample) -> UInt64? {
        plan(current: current, previous: previous)?.targetBytes
    }

    /// Une compilation peut conserver un gros cache de fichiers inactifs. Laisser une
    /// marge pour le prochain compilateur et surveiller les relectures des pages évincées.
    static func plan(current: MemorySample, previous: MemorySample, includeBusy: Bool = true) -> Plan? {
        let elapsed = previous.takenAt.duration(to: current.takenAt) / .seconds(1)
        guard elapsed > 0, current.configuredBytes == previous.configuredBytes, current.cpuUsec >= previous.cpuUsec,
            current.fileRefaults >= previous.fileRefaults,
            current.fileRefaults - previous.fileRefaults < maximumFileRefaults
        else { return nil }
        let busy = Double(current.cpuUsec - previous.cpuUsec) / 1_000_000 / elapsed >= maximumCores
        let reserve = busy ? max(current.configuredBytes / 4, 768 * mib) : current.configuredBytes / 8
        if busy {
            guard includeBusy, current.inactiveFileBytes >= minimumBusyGainBytes,
                current.workingSetBytes <= previous.workingSetBytes + reserve / 2
            else { return nil }
        } else if current.workingSetBytes > previous.workingSetBytes + maximumGrowthBytes {
            return nil
        }

        let used = busy ? max(previous.workingSetBytes, current.workingSetBytes) : current.workingSetBytes
        let wanted = used + systemReserveBytes + reserve
        let target = (wanted + mib - 1) / mib * mib
        guard target < current.configuredBytes,
            current.footprintBytes >= target + (busy ? minimumBusyGainBytes : minimumGainBytes)
        else { return nil }
        // Pendant une compilation, garder du cache en plus si le seuil de gain reste atteint.
        let extra = busy ? min(reserve / 2, current.footprintBytes - target - minimumBusyGainBytes) : 0
        let adjusted = target + extra / mib * mib
        guard adjusted < current.configuredBytes else { return nil }
        return Plan(targetBytes: adjusted, ceilingBytes: used + reserve / 2, busy: busy)
    }
}

/// Une VM à la fois. Les relevés macOS seuls ne permettent pas de déterminer
/// si Linux a gonflé le ballon ni si l'invité a de nouveau besoin de sa mémoire.
public actor MemoryReclaimer {
    static let pulseTimeout: Duration = .seconds(20)
    static let pulsePoll: Duration = .milliseconds(100)
    /// Délai en plus de la pause normale entre deux mesures.
    static let sampleTimeout: Duration = .milliseconds(90)
    static let busyCooldown: Duration = .seconds(60)
    static let cooldown: Duration = .seconds(600)
    static let fruitlessCooldown: Duration = .seconds(3600)

    struct History {
        let pid: Int32
        let containers: [String]
        let sample: MemorySample
        var nextAttempt: ContinuousClock.Instant?

        func matches(pid: Int32, containers: [String]) -> Bool {
            self.pid == pid && self.containers == containers && nextAttempt == nil
        }
    }

    private let registry: VmRegistry
    private let processes: ProcessTable
    private let logger: Logger
    private let includeBusy: Bool
    private var history: [String: History] = [:]

    public init(registry: VmRegistry, processes: ProcessTable, logger: Logger, includeBusy: Bool = true) {
        self.registry = registry
        self.processes = processes
        self.logger = logger
        self.includeBusy = includeBusy
    }

    /// Examine les VM à chaque `interval`, jusqu'à l'annulation de la tâche.
    public func run(every interval: Duration) async {
        while !Task.isCancelled {
            do { try await Task.sleep(for: interval) } catch { return }
            await sweep()
        }
    }

    /// Examine chaque VM, une à la fois : une seule subit une récupération à un instant donné.
    func sweep() async {
        let machines = await registry.runningLinuxMachines()
        history = history.filter { machines[$0.key] != nil }
        for (id, vm) in machines.sorted(by: { $0.key < $1.key }) where !Task.isCancelled {
            do {
                try await examine(id: id, machine: vm.machine, configuredBytes: vm.memoryBytes)
            } catch {
                history[id] = nil
                logger.debug("mémoire de \(id) non examinée : \(error)")
            }
        }
    }

    private func examine(id: String, machine: any Machine, configuredBytes: UInt64) async throws {
        guard let pid = machine.hostPid else {
            history[id] = nil
            return
        }
        let previous = history[id]
        if previous?.pid == pid, let next = previous?.nextAttempt, next > .now { return }
        let containers = await processes.runningContainers(vmID: id)
        let minimum = ReclaimPolicy.systemReserveBytes + configuredBytes / 8 + ReclaimPolicy.minimumGainBytes
        guard !containers.isEmpty, let usage = VirtualizationProcesses.usage(pid: pid),
            usage.footprintBytes >= minimum
        else {
            history[id] = nil
            return
        }
        history[id] = try await machine.withAgent { [processes, logger, includeBusy] agent -> History? in
            guard
                let sample = try await Self.sample(
                    agent: agent, containers: containers, configuredBytes: configuredBytes,
                    footprint: usage.footprintBytes)
            else { return nil }

            var entry = History(pid: pid, containers: containers, sample: sample)
            guard let previous, previous.matches(pid: pid, containers: containers),
                let plan = ReclaimPolicy.plan(current: sample, previous: previous.sample, includeBusy: includeBusy)
            else { return entry }

            let stop = try await Self.pulse(machine: machine, plan: plan, initial: sample) {
                guard machine.hostPid == pid, await processes.runningContainers(vmID: id) == containers,
                    let current = VirtualizationProcesses.usage(pid: pid)
                else { return nil }
                return try await Self.sample(
                    agent: agent, containers: containers, configuredBytes: configuredBytes,
                    footprint: current.footprintBytes)
            }
            guard let after = VirtualizationProcesses.usage(pid: pid)?.footprintBytes else { return nil }
            let gained = sample.footprintBytes > after ? sample.footprintBytes - after : 0
            let fruitful = gained >= ReclaimPolicy.minimumGainBytes / 2
            let cooldown = plan.busy ? Self.busyCooldown : (fruitful ? Self.cooldown : Self.fruitlessCooldown)
            entry.nextAttempt = .now + cooldown
            let change = "\(sample.footprintBytes >> 20) → \(after >> 20) MiB"
            logger.info(
                "ballon de \(id) : cible \(plan.targetBytes >> 20) MiB, empreinte hôte \(change), arrêt \(stop.rawValue)"
            )
            return entry
        }
    }

    private static func sample(
        agent: any VirtualMachineAgent, containers: [String], configuredBytes: UInt64, footprint: UInt64
    ) async throws -> MemorySample? {
        let statistics = try await agent.containerStatistics(containerIDs: containers, categories: [.cpu, .memory])
        // runningContainers renvoie des identifiants triés. Un relevé partiel, dupliqué ou
        // portant sur un autre conteneur peut sous-estimer la mémoire à préserver.
        guard statistics.map(\.id).sorted() == containers else { return nil }
        var sample = MemorySample(
            configuredBytes: configuredBytes, footprintBytes: footprint, usageBytes: 0, inactiveFileBytes: 0,
            cpuUsec: 0, takenAt: .now)
        for container in statistics {
            guard let memory = container.memory, let cpu = container.cpu else { return nil }
            sample.usageBytes += memory.usageBytes
            sample.inactiveFileBytes += min(memory.usageBytes, memory.inactiveFile)
            sample.cpuUsec += cpu.usageUsec
            sample.fileRefaults += memory.workingsetRefaultFile
        }
        return sample
    }

    enum Stop: String { case target, plateau, growth, refaults, idle, unavailable, timeout, deadline }

    /// Sur une VM active, le plateau de l'empreinte est attendu tant que Linux recycle
    /// les pages du cache. Surveiller la demande de l'invité pendant cette période.
    private static func monitor(
        plan: ReclaimPolicy.Plan, initial: MemorySample, heartbeat: borrowing Mutex<ContinuousClock.Instant>,
        read: @Sendable () async throws -> MemorySample?
    ) async throws -> Stop {
        var lowest = initial.footprintBytes
        var lastProgress = initial.takenAt
        var activity = initial
        var previous = initial
        while true {
            try await Task.sleep(for: pulsePoll)
            guard let current = try await read(), current.cpuUsec >= previous.cpuUsec,
                current.fileRefaults >= previous.fileRefaults
            else { return .unavailable }
            previous = current
            heartbeat.withLock { $0 = .now }
            if current.workingSetBytes > plan.ceilingBytes { return .growth }
            if current.fileRefaults - initial.fileRefaults >= ReclaimPolicy.maximumFileRefaults { return .refaults }
            if plan.busy {
                if current.takenAt - activity.takenAt >= .seconds(2) {
                    if current.cpuUsec - activity.cpuUsec < 200_000 { return .idle }
                    activity = current
                }
            } else {
                if current.footprintBytes <= plan.targetBytes { return .target }
                if current.footprintBytes + (8 << 20) <= lowest {
                    lowest = current.footprintBytes
                    lastProgress = current.takenAt
                }
                if current.takenAt - lastProgress >= .seconds(3) { return .plateau }
            }
        }
    }

    /// La surveillance de l'agent et le délai sont indépendants. Dégonfler dans le groupe,
    /// avant d'attendre la fin d'un RPC qui pourrait ignorer l'annulation sous pression.
    static func pulse(
        machine: any Machine, plan: ReclaimPolicy.Plan, initial: MemorySample,
        read: @escaping @Sendable () async throws -> MemorySample?
    ) async throws -> Stop {
        try Task.checkCancellation()
        return try await withThrowingTaskGroup(of: Stop.self) { group in
            let stop: Stop
            do {
                try await machine.setMemoryTarget(plan.targetBytes)
                let deadline = ContinuousClock.now + pulseTimeout
                let heartbeat = Mutex(ContinuousClock.now)
                group.addTask { try await monitor(plan: plan, initial: initial, heartbeat: heartbeat, read: read) }
                group.addTask {
                    while true {
                        let expiry = heartbeat.withLock { $0 } + pulsePoll + sampleTimeout
                        if .now >= deadline { return .deadline }
                        if .now >= expiry { return .timeout }
                        try await Task.sleep(until: min(deadline, expiry), clock: .continuous)
                    }
                }
                stop = try await group.next() ?? .unavailable
                try Task.checkCancellation()
            } catch {
                group.cancelAll()
                try await machine.setMemoryTarget(initial.configuredBytes)
                throw error
            }
            group.cancelAll()
            try await machine.setMemoryTarget(initial.configuredBytes)
            return stop
        }
    }
}
