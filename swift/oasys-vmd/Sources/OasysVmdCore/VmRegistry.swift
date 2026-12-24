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
        try validateGuest(spec)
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
        await refresh(id)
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

    /// Arrête en parallèle toutes les VM démarrées (arrêt du démon : elles tombent avec lui).
    public func stopAll(timeoutSeconds: UInt32) async {
        let running = vms.filter { $0.value.state == .running }.map(\.key)
        await withTaskGroup(of: Void.self) { group in
            for id in running {
                group.addTask { _ = try? await self.stop(id, timeoutSeconds: timeoutSeconds) }
            }
        }
    }

    public func list(selector: [String: String]) async -> [Oasys_Vmd_V1_VmInfo] {
        for (id, vm) in vms where labelsMatch(vm.spec.labels, selector: selector) {
            await refresh(id)
        }
        return vms.values
            .filter { labelsMatch($0.spec.labels, selector: selector) }
            .sorted { $0.spec.id < $1.spec.id }
            .map(\.info)
    }

    /// VM démarrée, requise par toutes les opérations sur les processus.
    public func runningMachine(_ id: String) async throws -> (machine: any Machine, spec: Oasys_Vmd_V1_VmSpec) {
        await refresh(id)
        let vm = try lookup(id)
        guard vm.state == .running else {
            throw VmdError.failedPrecondition("vm \(id) n'est pas démarrée")
        }
        return (vm.machine, vm.spec)
    }

    /// VM Linux démarrées, avec la mémoire qui leur est attribuée.
    func runningLinuxMachines() async -> [String: (machine: any Machine, memoryBytes: UInt64)] {
        for id in vms.keys {
            await refresh(id)
        }
        return vms
            .filter { $0.value.state == .running && $0.value.machine.guestOS == .linux }
            .mapValues { ($0.machine, $0.spec.memoryMib << 20) }
    }

    /// Une VM « running » que l'hyperviseur a arrêtée passe à `stopped` : elle n'est plus
    /// utilisable et doit être supprimée puis recréée.
    private func refresh(_ id: String) async {
        guard let vm = vms[id], vm.state == .running, !(await vm.machine.isAlive()) else { return }
        // L'acteur est réentrant : l'état a pu changer pendant l'attente.
        guard var current = vms[id], current.state == .running else { return }
        current.state = .stopped
        current.stoppedAt = Date()
        vms[id] = current
    }

    /// Contraintes par OS invité (ADR-010 à 012) et affichage réservé (ADR-011).
    private func validateGuest(_ spec: Oasys_Vmd_V1_VmSpec) throws {
        if spec.hasDisplay, spec.display.kind != .displayNone {
            throw VmdError.unsupported("affichage graphique \(String(describing: spec.display.kind)) (ADR-011 : seul DISPLAY_NONE)")
        }
        switch spec.guestOs {
        case .linux:
            guard spec.boot == nil else {
                throw VmdError.invalidArgument("vm \(spec.id) : boot macos/uefi incompatible avec un invité Linux")
            }
            guard !spec.kernel.isEmpty, !spec.initfs.isEmpty else {
                throw VmdError.invalidArgument("vm \(spec.id) : kernel et initfs requis")
            }
        case .darwin:
            guard case .darwin = spec.boot else {
                throw VmdError.invalidArgument("vm \(spec.id) : boot.darwin requis")
            }
            guard spec.disks.isEmpty, spec.mounts.isEmpty, spec.nics.isEmpty, !spec.rosetta else {
                throw VmdError.unsupported("disques, partages, NIC et Rosetta sur le runtime Darwin (réseau de l'hôte)")
            }
        case .macos, .windows:
            let expected: Bool
            switch spec.boot {
            case .macos: expected = spec.guestOs == .macos
            case .uefi: expected = spec.guestOs == .windows
            default: expected = false
            }
            guard expected else {
                throw VmdError.invalidArgument("vm \(spec.id) : boot.\(spec.guestOs == .macos ? "macos" : "uefi") requis")
            }
            guard spec.disks.isEmpty, spec.mounts.isEmpty, !spec.rosetta else {
                throw VmdError.unsupported("disques, partages virtiofs et Rosetta hors invité Linux")
            }
            guard spec.nics.count <= 1 else {
                throw VmdError.unsupported("plusieurs NIC hors invité Linux")
            }
            if spec.guestOs == .macos, vms[spec.id] == nil {
                let active = vms.values.filter { $0.spec.guestOs == .macos && $0.state != .stopped }.count
                guard active < Self.maxConcurrentMacOSVMs else {
                    throw VmdError.failedPrecondition(
                        "licence macOS : au plus \(Self.maxConcurrentMacOSVMs) VM macOS simultanées par hôte")
                }
            }
        case .UNRECOGNIZED(let value):
            throw VmdError.invalidArgument("vm \(spec.id) : guest_os \(value) inconnu")
        }
    }

    /// Licence macOS : deux instances virtualisées au plus par machine (ADR-010).
    public static let maxConcurrentMacOSVMs = 2

    private func lookup(_ id: String) throws -> ManagedVm {
        guard let vm = vms[id] else {
            throw VmdError.notFound(kind: "vm", id: id)
        }
        return vm
    }
}
