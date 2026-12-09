import Foundation

/// État d'une VM connue du démon.
public struct ManagedVm: Sendable {
    public var spec: Oasys_Vmd_V1_VmSpec
    public var state: Oasys_Vmd_V1_VmState
    public var machine: any Machine
    public var createdAt: Date
    public var startedAt: Date?
    public var stoppedAt: Date?

    public var info: Oasys_Vmd_V1_VmInfo {
        Oasys_Vmd_V1_VmInfo.with {
            $0.spec = spec
            $0.state = state
            $0.nics = spec.nics.map { nic in
                Oasys_Vmd_V1_NicStatus.with {
                    $0.name = nic.name
                    $0.addressCidr = nic.addressCidr
                    $0.macAddress = nic.macAddress
                }
            }
            $0.createdAtNs = createdAt.unixNanos
            $0.startedAtNs = startedAt?.unixNanos ?? 0
            $0.stoppedAtNs = stoppedAt?.unixNanos ?? 0
        }
    }
}

extension Date {
    public var unixNanos: Int64 { Int64((timeIntervalSince1970 * 1_000_000_000).rounded()) }
}

/// Registre des VM : seul point d'entrée des transitions d'état, toutes idempotentes.
public actor VmRegistry {
    private var vms: [String: ManagedVm] = [:]
    private let factory: any MachineFactory

    public init(factory: any MachineFactory) {
        self.factory = factory
    }

    public func create(_ spec: Oasys_Vmd_V1_VmSpec) async throws -> Oasys_Vmd_V1_VmInfo {
        try validateIdentifier(spec.id, kind: "vm")
        guard spec.cpus > 0, spec.memoryMib >= 64 else {
            throw VmdError.invalidArgument("vm \(spec.id) : au moins 1 CPU et 64 MiB")
        }
        guard !spec.kernel.isEmpty, !spec.initfs.isEmpty else {
            throw VmdError.invalidArgument("vm \(spec.id) : kernel et initfs requis")
        }
        var diskIDs = Set<String>()
        for disk in spec.disks {
            try validateIdentifier(disk.id, kind: "disque")
            guard diskIDs.insert(disk.id).inserted else {
                throw VmdError.invalidArgument("vm \(spec.id) : disque \(disk.id) déclaré deux fois")
            }
        }
        if let existing = vms[spec.id] {
            guard existing.spec == spec else {
                throw VmdError.alreadyExists(kind: "vm", id: spec.id)
            }
            return existing.info
        }
        let machine = try await factory.make(spec: spec)
        let vm = ManagedVm(spec: spec, state: .created, machine: machine, createdAt: Date())
        vms[spec.id] = vm
        return vm.info
    }

    public func start(_ id: String) async throws -> Oasys_Vmd_V1_VmInfo {
        var vm = try lookup(id)
        switch vm.state {
        case .running:
            return vm.info
        case .stopped:
            throw VmdError.failedPrecondition("vm \(id) arrêtée : elle doit être supprimée puis recréée")
        default:
            try await vm.machine.start()
            vm = try lookup(id)
            vm.state = .running
            vm.startedAt = Date()
            vms[id] = vm
            return vm.info
        }
    }

    public func stop(_ id: String, timeoutSeconds: UInt32) async throws -> Oasys_Vmd_V1_VmInfo {
        var vm = try lookup(id)
        if vm.state == .running {
            try await vm.machine.stop(timeoutSeconds: timeoutSeconds)
            vm = try lookup(id)
        }
        if vm.state != .stopped {
            vm.state = .stopped
            vm.stoppedAt = Date()
            vms[id] = vm
        }
        return vm.info
    }

    /// Supprime la VM (arrêt préalable si nécessaire). Supprimer une VM inconnue réussit.
    public func delete(_ id: String) async throws -> Oasys_Vmd_V1_VmInfo {
        guard vms[id] != nil else {
            return Oasys_Vmd_V1_VmInfo.with {
                $0.spec.id = id
                $0.state = .unspecified
            }
        }
        let info = try await stop(id, timeoutSeconds: 10)
        vms.removeValue(forKey: id)
        return info
    }

    public func list(selector: [String: String]) -> [Oasys_Vmd_V1_VmInfo] {
        vms.values
            .filter { labelsMatch($0.spec.labels, selector: selector) }
            .sorted { $0.spec.id < $1.spec.id }
            .map(\.info)
    }

    /// VM démarrée, requise par toutes les opérations sur les processus.
    public func runningMachine(_ id: String) throws -> (machine: any Machine, spec: Oasys_Vmd_V1_VmSpec) {
        let vm = try lookup(id)
        guard vm.state == .running else {
            throw VmdError.failedPrecondition("vm \(id) n'est pas démarrée")
        }
        return (vm.machine, vm.spec)
    }

    private func lookup(_ id: String) throws -> ManagedVm {
        guard let vm = vms[id] else {
            throw VmdError.notFound(kind: "vm", id: id)
        }
        return vm
    }
}
