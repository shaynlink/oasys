import Containerization
import ContainerizationExtras
import Foundation
import Logging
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

    /// Mémoire que les conteneurs utilisent vraiment : leur cache de fichiers inactif se relit.
    public var workingSetBytes: UInt64 {
        usageBytes > inactiveFileBytes ? usageBytes - inactiveFileBytes : 0
    }
}

/// Décide de la taille laissée à une VM ; le ballon occupe le reste, que macOS peut reprendre à tout
/// moment (ADR-018).
public struct ReclaimPolicy: Sendable {
    static let mib: UInt64 = 1 << 20
    /// Noyau, vminitd et tables de pages : hors des cgroups des conteneurs.
    static let systemReserveBytes = 192 * mib
    /// En deçà, le gain ne vaut pas les relectures de cache.
    static let minimumGainBytes = 256 * mib
    /// Une VM qui travaille relira son cache : il faut un gain plus net.
    static let minimumWorkingGainBytes = 512 * mib

    /// Mémoire laissée à une VM au-delà de sa mémoire utile. Une VM qui travaille en garde plus, et
    /// autant que ce qu'elle vient de prendre : elle peut le reprendre encore d'un coup.
    static func reserve(current: MemorySample, previous: MemorySample?, working: Bool) -> UInt64 {
        guard working else { return current.configuredBytes / 8 }
        let before = previous?.workingSetBytes ?? current.workingSetBytes
        let growth = current.workingSetBytes > before ? current.workingSetBytes - before : 0
        return max(current.configuredBytes / 4, growth)
    }

    /// Taille à laquelle réduire une VM qui a `heldBytes`, `nil` si elle doit la garder. `peakBytes` est
    /// sa mémoire utile récente la plus haute.
    public static func shrunkSize(
        current: MemorySample, previous: MemorySample, peakBytes: UInt64, heldBytes: UInt64, working: Bool
    ) -> UInt64? {
        // Un compteur CPU qui recule signale un conteneur redémarré.
        guard current.takenAt > previous.takenAt, current.cpuUsec >= previous.cpuUsec else { return nil }
        let wanted =
            max(current.workingSetBytes, peakBytes) + systemReserveBytes
            + reserve(current: current, previous: previous, working: working)
        let size = (wanted + mib - 1) / mib * mib
        let gain = working ? minimumWorkingGainBytes : minimumGainBytes
        return heldBytes >= size + gain && current.footprintBytes >= size + gain ? size : nil
    }

    /// Une VM qui a entamé la moitié de sa réserve risque de manquer de mémoire.
    public static func isShort(current: MemorySample, previous: MemorySample?, heldBytes: UInt64) -> Bool {
        let reserve = reserve(current: current, previous: previous, working: true)
        return heldBytes < current.workingSetBytes + systemReserveBytes + reserve / 2
    }
}

/// Règle le ballon d'une VM. Il reste gonflé : macOS ne peut reprendre les pages rendues que tant que
/// la VM ne les a pas réclamées, et il ne les reprend que lorsqu'il en a besoin.
actor MemoryBalloon {
    /// Une VM peut réclamer plusieurs Gio par seconde : la surveillance doit aller plus vite.
    static let watchInterval: Duration = .milliseconds(250)
    /// Un invité plus lent à répondre manque sans doute de mémoire : il la retrouve sans attendre.
    static let answerTimeout: Duration = .milliseconds(150)
    /// Part d'un cœur au-delà de laquelle une VM travaille.
    static let workingCores = 0.2

    private let id: String
    private let machine: any Machine
    private let configuredBytes: UInt64
    private let logger: Logger
    /// Gonfler le ballon occupe l'invité : pendant ce temps, son activité n'est pas un réveil.
    private let inflationTime: Duration
    private let probe: @Sendable () async throws -> MemorySample?
    private let cpuTime: @Sendable () -> Duration?

    private var heldBytes: UInt64
    /// Réduite pendant son sommeil : sa réserve est trop petite pour un réveil.
    private var shrunkAsleep = false
    private var inflatedAt: ContinuousClock.Instant?
    private var worked = false
    private var peakBytes: UInt64 = 0
    private var sample: MemorySample?
    private var cpu: (time: Duration, readAt: ContinuousClock.Instant)?

    init(
        id: String, machine: any Machine, configuredBytes: UInt64, logger: Logger, inflationTime: Duration = .seconds(2),
        probe: @escaping @Sendable () async throws -> MemorySample?, cpuTime: @escaping @Sendable () -> Duration?
    ) {
        self.id = id
        self.machine = machine
        self.configuredBytes = configuredBytes
        self.heldBytes = configuredBytes
        self.logger = logger
        self.inflationTime = inflationTime
        self.probe = probe
        self.cpuTime = cpuTime
    }

    /// Réduit la VM à chaque `interval`, et lui rend entre-temps sa mémoire si elle en a besoin,
    /// jusqu'à l'annulation de la tâche.
    func run(every interval: Duration) async {
        var nextShrink = ContinuousClock.now
        while !Task.isCancelled {
            await watch()
            if ContinuousClock.now >= nextShrink {
                await shrink()
                nextShrink = .now + interval
            }
            do { try await Task.sleep(for: Self.watchInterval) } catch { return }
        }
    }

    /// Mesure la VM et la réduit si elle garde de la mémoire inutilisée.
    func shrink() async {
        let previous = sample
        await measure()
        if let sample, let previous,
            let size = ReclaimPolicy.shrunkSize(
                current: sample, previous: previous, peakBytes: peakBytes, heldBytes: heldBytes, working: worked)
        {
            await resize(to: size)
            shrunkAsleep = !worked
            inflatedAt = .now
        }
        peakBytes = sample?.workingSetBytes ?? 0
        worked = false
    }

    /// Repère un réveil au temps processeur que voit l'hôte : une VM qui dort n'est pas dérangée.
    func watch() async {
        guard let time = cpuTime() else { return }
        let now = ContinuousClock.now
        let last = cpu
        cpu = (time, now)
        guard let last, (time - last.time) / last.readAt.duration(to: now) >= Self.workingCores else { return }
        let inflating = inflatedAt.map { now < $0 + inflationTime } ?? false
        if !inflating { worked = true }
        guard heldBytes < configuredBytes else { return }
        if shrunkAsleep, !inflating {
            await resize(to: configuredBytes)
        } else {
            await measure()
        }
    }

    /// Relève la mémoire de la VM, et la lui rend toute si elle en manque, tarde à répondre ou n'est
    /// plus mesurable.
    private func measure() async {
        let previous = sample
        let rescue = Task { [machine, configuredBytes, reduced = heldBytes < configuredBytes] in
            try await Task.sleep(for: Self.answerTimeout)
            if reduced { try await machine.setMemoryTarget(configuredBytes) }
            return reduced
        }
        do {
            sample = try await probe()
        } catch {
            sample = nil
            logger.debug("mémoire de \(id) non examinée : \(error)")
        }
        rescue.cancel()
        let rescued = (try? await rescue.value) ?? false
        let short =
            sample.map { ReclaimPolicy.isShort(current: $0, previous: previous, heldBytes: heldBytes) } ?? true
        peakBytes = max(peakBytes, sample?.workingSetBytes ?? 0)
        if short || rescued { await resize(to: configuredBytes) }
    }

    private func resize(to size: UInt64) async {
        guard size != heldBytes else { return }
        do {
            try await machine.setMemoryTarget(size)
            logger.info("mémoire de \(id) : \(heldBytes >> 20) → \(size >> 20) MiB sur \(configuredBytes >> 20)")
            heldBytes = size
        } catch {
            logger.warning("mémoire de \(id) non ajustée : \(error)")
        }
    }
}

/// Laisse à macOS la mémoire que les VM Linux n'utilisent pas. Chaque VM a son propre ballon : celle
/// qui ne répond plus ne retarde pas les autres.
public actor MemoryReclaimer {
    private let registry: VmRegistry
    private let processes: ProcessTable
    private let logger: Logger

    public init(registry: VmRegistry, processes: ProcessTable, logger: Logger) {
        self.registry = registry
        self.processes = processes
        self.logger = logger
    }

    /// Suit les VM Linux en marche, jusqu'à l'annulation de la tâche.
    public func run(every interval: Duration) async {
        var followed: [String: (pid: Int32, task: Task<Void, Never>)] = [:]
        defer { followed.values.forEach { $0.task.cancel() } }
        while !Task.isCancelled {
            let machines = await registry.runningLinuxMachines()
            // Un autre processus : la VM a été recréée sous le même nom.
            for (id, vm) in followed where machines[id]?.machine.hostPid != vm.pid {
                vm.task.cancel()
                followed[id] = nil
            }
            for (id, vm) in machines where followed[id] == nil {
                guard let pid = vm.machine.hostPid else { continue }
                let balloon = MemoryBalloon(
                    id: id, machine: vm.machine, configuredBytes: vm.memoryBytes, logger: logger,
                    probe: { [processes] in
                        try await Self.sample(
                            id: id, machine: vm.machine, configuredBytes: vm.memoryBytes, processes: processes)
                    },
                    cpuTime: { VirtualizationProcesses.usage(pid: pid)?.cpuTime })
                followed[id] = (pid, Task { await balloon.run(every: interval) })
            }
            do { try await Task.sleep(for: interval) } catch { return }
        }
    }

    private static func sample(
        id: String, machine: any Machine, configuredBytes: UInt64, processes: ProcessTable
    ) async throws -> MemorySample? {
        let containers = await processes.runningContainers(vmID: id)
        guard !containers.isEmpty, let pid = machine.hostPid,
            let footprint = VirtualizationProcesses.usage(pid: pid)?.footprintBytes
        else { return nil }
        let statistics = try await machine.withAgent {
            try await $0.containerStatistics(containerIDs: containers, categories: [.cpu, .memory])
        }
        var sample = MemorySample(
            configuredBytes: configuredBytes, footprintBytes: footprint, usageBytes: 0, inactiveFileBytes: 0,
            cpuUsec: 0, takenAt: .now)
        for container in statistics {
            // Sans mesure complète, la mémoire utile serait sous-estimée.
            guard let memory = container.memory, let cpu = container.cpu else { return nil }
            sample.usageBytes += memory.usageBytes
            sample.inactiveFileBytes += memory.inactiveFile
            sample.cpuUsec += cpu.usageUsec
        }
        return statistics.count == containers.count ? sample : nil
    }
}
