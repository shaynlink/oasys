import Containerization
import Darwin
import Foundation
import Synchronization

/// Processus XPC `com.apple.Virtualization.VirtualMachine` (un par VM démarrée).
public enum VirtualizationProcesses {
    public static let processName = "com.apple.Virtualization.VirtualMachine"

    public static func list() -> Set<Int32> {
        let capacity = proc_listallpids(nil, 0)
        guard capacity > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(capacity) * 2)
        let count = pids.withUnsafeMutableBytes { buffer in
            proc_listallpids(buffer.baseAddress, Int32(buffer.count))
        }
        guard count > 0 else { return [] }
        var result = Set<Int32>()
        // `proc_name` tronque à 31 caractères : seul le chemin identifie le processus.
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        for pid in pids.prefix(Int(count)) where pid > 0 {
            let length = proc_pidpath(pid, &path, UInt32(path.count))
            guard length > 0 else { continue }
            let decoded = String(decoding: path.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if isVirtualMachine(executable: decoded) {
                result.insert(pid)
            }
        }
        return result
    }

    static func isVirtualMachine(executable: String) -> Bool {
        executable.hasSuffix("/\(processName)")
    }

    /// Processus de la VM qui utilise ce disque. Il le garde ouvert, et aucune autre VM n'a le même
    /// en écriture : l'attribution reste exacte quand plusieurs démons démarrent des VM ensemble.
    public static func owner(ofDisk path: String) -> Int32? {
        list().first { holds(pid: $0, file: path) }
    }

    static func holds(pid: Int32, file path: String) -> Bool {
        var wanted = stat()
        guard stat(path, &wanted) == 0 else { return false }
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return false }
        var descriptors = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride)
        let filled = descriptors.withUnsafeMutableBytes { buffer in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buffer.baseAddress, Int32(buffer.count))
        }
        guard filled > 0 else { return false }
        return descriptors.prefix(Int(filled) / MemoryLayout<proc_fdinfo>.stride).contains { descriptor in
            guard descriptor.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) else { return false }
            var info = vnode_fdinfo()
            let length = Int32(MemoryLayout<vnode_fdinfo>.size)
            guard proc_pidfdinfo(pid, descriptor.proc_fd, PROC_PIDFDVNODEINFO, &info, length) == length else {
                return false
            }
            let file = info.pvi.vi_stat
            return file.vst_ino == wanted.st_ino && file.vst_dev == UInt32(bitPattern: wanted.st_dev)
        }
    }

    /// Empreinte mémoire physique, énergie cumulée (nJ) et temps processeur du processus XPC d'une VM.
    public static func usage(pid: Int32) -> (footprintBytes: UInt64, energyNanojoules: UInt64, cpuTime: Duration)? {
        var info = rusage_info_v6()
        let status = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(pid, RUSAGE_INFO_V6, $0)
            }
        }
        guard status == 0 else { return nil }
        // Les temps sont en unités de l'horloge Mach, pas en nanosecondes.
        var timebase = mach_timebase_info_data_t()
        mach_timebase_info(&timebase)
        let ticks = Double(info.ri_user_time + info.ri_system_time)
        let cpuTime = Duration.nanoseconds(Int64(ticks * Double(timebase.numer) / Double(timebase.denom)))
        return (info.ri_phys_footprint, info.ri_energy_nj, cpuTime)
    }
}

/// Statistiques d'une VM : CPU/mémoire/réseau agrégés depuis les cgroups des conteneurs
/// (via `vminitd`), mémoire hôte réelle et énergie depuis le processus XPC.
public enum VmStatsCollector {
    public static func collect(
        id: String, machine: any Machine, containerIDs: [String]
    ) async throws -> Oasys_Vmd_V1_VmStats {
        if machine.guestOS != .linux {
            var stats = try await GuestAgentOperations.stats(id: id, machine: machine, containerIDs: containerIDs)
            if let pid = machine.hostPid, let usage = VirtualizationProcesses.usage(pid: pid) {
                stats.hostFootprintBytes = usage.footprintBytes
                stats.energyMj = usage.energyNanojoules / 1_000_000
            }
            return stats
        }
        var stats = Oasys_Vmd_V1_VmStats.with {
            $0.id = id
            $0.timestampNs = Date().unixNanos
        }
        if !containerIDs.isEmpty {
            let perContainer = try await machine.withAgent { agent in
                try await agent.containerStatistics(containerIDs: containerIDs, categories: [.cpu, .memory, .network])
            }
            for container in perContainer {
                let cpuNs = (container.cpu?.usageUsec ?? 0) * 1_000
                let used = container.memory?.usageBytes ?? 0
                let inactive = container.memory?.inactiveFile ?? 0
                stats.containers.append(
                    .with {
                        $0.containerID = container.id
                        $0.cpuNs = cpuNs
                        $0.memUsedBytes = used
                        $0.memWorkingSetBytes = used > inactive ? used - inactive : 0
                    })
                stats.cpuNs += cpuNs
                stats.memUsedBytes += used
                for network in container.networks ?? [] {
                    stats.netRxBytes += network.receivedBytes
                    stats.netTxBytes += network.transmittedBytes
                }
            }
        }
        if let pid = machine.hostPid, let usage = VirtualizationProcesses.usage(pid: pid) {
            stats.hostFootprintBytes = usage.footprintBytes
            stats.energyMj = usage.energyNanojoules / 1_000_000
        }
        return stats
    }
}
