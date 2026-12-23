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

    /// Taille à laquelle comprimer brièvement la VM, `nil` s'il ne faut pas y toucher.
    public static func target(current: MemorySample, previous: MemorySample) -> UInt64? {
        let elapsed = previous.takenAt.duration(to: current.takenAt) / .seconds(1)
        // Un compteur CPU qui recule signale un conteneur redémarré.
        guard elapsed > 0, current.cpuUsec >= previous.cpuUsec else { return nil }
        let cores = Double(current.cpuUsec - previous.cpuUsec) / 1_000_000 / elapsed
        guard cores < maximumCores,
            current.workingSetBytes <= previous.workingSetBytes + maximumGrowthBytes
        else { return nil }

        let headroom = current.configuredBytes / 8
        let wanted = current.workingSetBytes + systemReserveBytes + headroom
        let target = (wanted + mib - 1) / mib * mib
        guard target < current.configuredBytes,
            current.footprintBytes >= target + minimumGainBytes
        else { return nil }
        return target
    }
}

/// Rend à macOS la mémoire que les VM Linux n'utilisent plus. Le ballon n'est gonflé que le temps
/// de libérer les pages : la VM retrouve aussitôt toute sa mémoire, que l'hôte n'engage de nouveau
/// qu'à l'usage.
public actor MemoryReclaimer {
    static let pulseTimeout: Duration = .seconds(20)
    static let pulsePoll: Duration = .milliseconds(500)
    /// Relevés consécutifs sans baisse de l'empreinte avant de conclure que l'invité a fini.
    static let stalledPolls = 6
    static let progressBytes: UInt64 = 8 << 20
    /// Repos après une récupération, plus long si la VM n'a presque rien rendu.
    static let cooldown: Duration = .seconds(600)
    static let fruitlessCooldown: Duration = .seconds(3600)

    private let registry: VmRegistry
    private let processes: ProcessTable
    private let logger: Logger
    private var samples: [String: MemorySample] = [:]
    private var nextAttempt: [String: ContinuousClock.Instant] = [:]

    public init(registry: VmRegistry, processes: ProcessTable, logger: Logger) {
        self.registry = registry
        self.processes = processes
        self.logger = logger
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
        samples = samples.filter { machines[$0.key] != nil }
        nextAttempt = nextAttempt.filter { machines[$0.key] != nil }
        for (id, vm) in machines.sorted(by: { $0.key < $1.key }) where !Task.isCancelled {
            do {
                try await examine(id: id, machine: vm.machine, configuredBytes: vm.memoryBytes)
            } catch {
                samples[id] = nil
                logger.debug("mémoire de \(id) non examinée : \(error)")
            }
        }
    }

    private func examine(id: String, machine: any Machine, configuredBytes: UInt64) async throws {
        guard let sample = try await sample(id: id, machine: machine, configuredBytes: configuredBytes) else {
            samples[id] = nil
            return
        }
        let previous = samples.updateValue(sample, forKey: id)
        guard let previous, let pid = machine.hostPid,
            nextAttempt[id].map({ $0 <= sample.takenAt }) ?? true,
            let target = ReclaimPolicy.target(current: sample, previous: previous)
        else { return }

        let after = try await Self.pulse(machine: machine, target: target, full: configuredBytes) {
            VirtualizationProcesses.usage(pid: pid)?.footprintBytes
        }
        let gained = sample.footprintBytes > after ? sample.footprintBytes - after : 0
        let fruitful = gained >= ReclaimPolicy.minimumGainBytes / 2
        nextAttempt[id] = .now + (fruitful ? Self.cooldown : Self.fruitlessCooldown)
        logger.info(
            "mémoire de \(id) : \(sample.footprintBytes >> 20) → \(after >> 20) MiB (\(gained >> 20) MiB rendus à macOS)")
    }

    private func sample(id: String, machine: any Machine, configuredBytes: UInt64) async throws -> MemorySample? {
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

    /// Gonfle le ballon jusqu'à `target`, attend que l'empreinte cesse de baisser, puis rend toute
    /// sa mémoire à la VM, y compris en cas d'erreur ou d'annulation. Renvoie l'empreinte finale.
    static func pulse(
        machine: any Machine, target: UInt64, full: UInt64, footprint: @Sendable () -> UInt64?
    ) async throws -> UInt64 {
        var lowest = footprint() ?? 0
        do {
            try await machine.setMemoryTarget(target)
            let deadline = ContinuousClock.now + pulseTimeout
            var stalled = 0
            while ContinuousClock.now < deadline, stalled < stalledPolls, lowest > target {
                try await Task.sleep(for: pulsePoll)
                guard let current = footprint() else { break }
                stalled = current + progressBytes <= lowest ? 0 : stalled + 1
                lowest = min(lowest, current)
            }
        } catch {
            try await machine.setMemoryTarget(full)
            throw error
        }
        try await machine.setMemoryTarget(full)
        return footprint() ?? lowest
    }
}
