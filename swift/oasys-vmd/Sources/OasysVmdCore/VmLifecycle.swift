import Containerization
import ContainerizationExtras
import ContainerizationOCI
import Foundation
import Logging
import Synchronization
import Virtualization

/// Points de montage fixes dans les VM.
public enum GuestPaths {
    public static let disks = "/run/oasys/disks"
    public static let tools = "/run/oasys/tools"
    public static let virtiofs = "/run/virtiofs"
    /// Dossier d'état de la VM écrit par le démon côté hôte (ruleset nftables, …).
    public static let vmState = "/run/oasys/vm"
    /// Identifiant réservé du disque d'outils invités (nft, agents eBPF), monté en lecture seule.
    public static let toolsDiskID = "oasys-tools"
    /// Disque ext4 local des emptyDir (ADR-009), monté par `MountRootfs` comme un pseudo-conteneur.
    public static let scratchID = "oasys-scratch"
    /// Clé `mountsByID` regroupant les partages virtiofs du `VmSpec`.
    public static let sharesID = "oasys-shares"

    public static func disk(_ id: String) -> String { "\(disks)/\(id)" }
    /// Préfixe des disques de données d'infrastructure montés par `MountRootfs` (base kine…).
    public static let dataPrefix = "oasys-data-"

    /// Disque sans système d'exploitation (scratch, données) : pas de resolv.conf à y écrire.
    public static func isDataDisk(containerID: String) -> Bool {
        containerID == scratchID || isPersistent(containerID: containerID)
    }

    /// Disque de données d'infrastructure : il survit à la VM et doit rester cohérent (ADR-019).
    public static func isPersistent(containerID: String) -> Bool {
        containerID.hasPrefix(dataPrefix)
    }
}

/// Fabrique des VM réelles (Containerization + Virtualization.framework).
public struct ContainerizationMachineFactory: MachineFactory {
    public let network: PodNetwork
    public let stateDirectory: URL
    public let logger: Logger

    /// `stateDirectory` contient `boot/<id>.boot.log` et `vms/<id>/` (partagé en lecture seule).
    public init(network: PodNetwork, stateDirectory: URL, logger: Logger) {
        self.network = network
        self.stateDirectory = stateDirectory
        self.logger = logger
    }

    public func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        let kernel = Kernel(path: URL(fileURLWithPath: spec.kernel), platform: .linuxArm)
        let initfs = Containerization.Mount.block(format: "ext4", source: spec.initfs, destination: "/", options: ["ro"])
        let manager = VZVirtualMachineManager(
            kernel: kernel,
            initialFilesystem: initfs,
            rosetta: spec.rosetta,
            logger: logger
        )

        var mountsByID: [String: [Containerization.Mount]] = [:]
        for disk in spec.disks {
            guard FileManager.default.fileExists(atPath: disk.hostPath) else {
                throw VmdError.notFound(kind: "disque", id: disk.hostPath)
            }
            mountsByID[disk.id] = [
                Containerization.Mount.block(
                    format: "ext4",
                    source: disk.hostPath,
                    destination: GuestPaths.disk(disk.id),
                    options: disk.readOnly || disk.id == GuestPaths.toolsDiskID ? ["ro"] : []
                )
            ]
        }
        let vmState = stateDirectory.appendingPathComponent("vms/\(spec.id)")
        try FileManager.default.createDirectory(at: vmState, withIntermediateDirectories: true)
        var shares = [Containerization.Mount.share(source: vmState.path, destination: GuestPaths.vmState, options: ["ro"])]
        shares += try spec.mounts.map { share in
            guard share.guestPath.hasPrefix("/") else {
                throw VmdError.invalidArgument("partage \(share.hostPath) : guest_path doit être absolu")
            }
            try FileManager.default.createDirectory(atPath: share.hostPath, withIntermediateDirectories: true)
            return Containerization.Mount.share(
                source: share.hostPath,
                destination: share.guestPath,
                options: share.readOnly ? ["ro"] : []
            )
        }
        mountsByID[GuestPaths.sharesID] = shares

        let bootLogDirectory = stateDirectory.appendingPathComponent("boot")
        try FileManager.default.createDirectory(at: bootLogDirectory, withIntermediateDirectories: true)
        var configuration = VMConfiguration(
            cpus: Int(spec.cpus),
            memoryInBytes: spec.memoryMib * 1024 * 1024,
            interfaces: try spec.nics.map { try network.interface(for: $0) },
            mountsByID: mountsByID,
            bootLog: .file(path: bootLogDirectory.appendingPathComponent("\(spec.id).boot.log"), append: false)
        )
        configuration.extensions = [MemoryBalloonExtension()]
        let instance = try manager.create(config: StandardVMConfig(configuration: configuration))
        return ContainerizationMachine(spec: spec, instance: instance, hostStateDirectory: vmState, logger: logger)
    }
}

/// VM Containerization : démarrage + configuration post-boot via `vminitd`.
public final class ContainerizationMachine: Machine {
    public let spec: Oasys_Vmd_V1_VmSpec
    public let hostStateDirectory: URL
    private let instance: any VirtualMachineInstance
    private let logger: Logger
    private let pid = PidBox()
    public let dataDisks: DataDisks? = DataDisks()

    init(spec: Oasys_Vmd_V1_VmSpec, instance: any VirtualMachineInstance, hostStateDirectory: URL, logger: Logger) {
        self.spec = spec
        self.instance = instance
        self.hostStateDirectory = hostStateDirectory
        self.logger = logger
    }

    public var hostPid: Int32? { pid.value }

    public func start() async throws {
        let before = VirtualizationProcesses.list()
        try await VirtualizationProcesses.startLock.withLock {
            try await instance.start()
        }
        pid.value = VirtualizationProcesses.list().subtracting(before).min()
        try await withAgent { agent in
            try await agent.standardSetup()
            // La racine de la VM est l'initfs, en lecture seule ; les partages gardent pourtant
            // les chemins du nœud (/var/lib/kubelet, /var/log/pods… : I3), d'où un /var en tmpfs.
            try await agent.mount(
                ContainerizationOCI.Mount(type: "tmpfs", source: "tmpfs", destination: "/var", options: ["mode=755"]))
            try await mountShares(agent)
            if let tools = instance.mounts[GuestPaths.toolsDiskID]?.first {
                try await agent.mkdir(path: GuestPaths.tools, all: true, perms: 0o755)
                try await agent.mount(
                    ContainerizationOCI.Mount(
                        type: tools.type, source: tools.source, destination: GuestPaths.tools, options: ["ro"]))
            }
            try await configureInterfaces(agent)
            if !spec.dnsServers.isEmpty {
                try await agent.configureDNS(
                    config: DNS(nameservers: spec.dnsServers, searchDomains: spec.dnsSearch), location: "/run")
            }
        }
    }

    public func setMemoryTarget(_ bytes: UInt64) async throws {
        guard let vz = instance as? VZVirtualMachineInstance else {
            throw VmdError.unsupported("ballon mémoire hors Virtualization.framework")
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            vz.vmQueue.async {
                guard
                    let balloon = vz.vzVirtualMachine.memoryBalloonDevices.first
                        as? VZVirtioTraditionalMemoryBalloonDevice
                else {
                    return continuation.resume(throwing: VmdError.failedPrecondition("VM sans ballon mémoire"))
                }
                balloon.targetVirtualMachineMemorySize = bytes
                continuation.resume()
            }
        }
    }

    public func isAlive() async -> Bool {
        switch instance.state {
        case .starting, .running, .stopping: true
        case .stopped, .unknown: false
        }
    }

    /// `VZVirtualMachine.stop` coupe l'alimentation. Les disques de données sont d'abord démontés :
    /// un `sync` seul laisse l'ext4 monté, et les écritures qui le suivent l'abîment (ADR-019). Le
    /// `sync` reste pour les autres caches (partages virtiofs).
    public func stop(timeoutSeconds: UInt32) async throws {
        let seconds = max(timeoutSeconds, 1)
        do {
            try await Self.bounded(seconds: seconds) { [self] in
                try await withAgent { agent in
                    let stuck = await dataDisks?.release(agent: agent, timeout: .seconds(Int(seconds)) * 4 / 5) ?? []
                    for image in stuck {
                        logger.error("\(image.path) encore monté à l'arrêt de \(spec.id) : vérifié au prochain démarrage")
                    }
                    try await agent.sync()
                }
            }
        } catch {
            logger.warning("arrêt de \(spec.id) sans vider les disques : \(error)")
        }
        try await instance.stop()
    }

    /// Exécute `body` en au plus `seconds` secondes (`VmdError.deadlineExceeded` au-delà).
    static func bounded(seconds: UInt32, _ body: @escaping @Sendable () async throws -> Void) async throws {
        try await withThrowingTaskGroup(of: Bool.self) { group in
            group.addTask {
                try await body()
                return true
            }
            group.addTask {
                try await Task.sleep(for: .seconds(Int(seconds)))
                return false
            }
            defer { group.cancelAll() }
            guard try await group.next() == true else {
                throw VmdError.deadlineExceeded("\(seconds) s")
            }
        }
    }

    public func dialAgent() async throws -> any VirtualMachineAgent {
        try await instance.dialAgent()
    }

    public func listen(_ port: UInt32) throws -> VsockListener {
        try instance.listen(port)
    }

    public func attachedDisk(_ id: String) -> AttachedFilesystem? {
        instance.mounts[id]?.first
    }

    /// VZ expose tous les partages sous un seul tag `virtiofs` (un sous-dossier par partage) ;
    /// chaque partage est ensuite bind-monté à son chemin invité (I3 : même chemin partout).
    private func mountShares(_ agent: any VirtualMachineAgent) async throws {
        guard let shares = instance.mounts[GuestPaths.sharesID], !shares.isEmpty else { return }
        try await agent.mkdir(path: GuestPaths.virtiofs, all: true, perms: 0o755)
        switch instance.virtiofsLayout {
        case .unified:
            try await agent.mount(
                ContainerizationOCI.Mount(
                    type: "virtiofs", source: "virtiofs", destination: GuestPaths.virtiofs, options: []))
        case .perTag:
            for share in shares {
                let path = "\(GuestPaths.virtiofs)/\(share.source)"
                try await agent.mkdir(path: path, all: true, perms: 0o755)
                try await agent.mount(
                    ContainerizationOCI.Mount(type: "virtiofs", source: share.source, destination: path, options: []))
            }
        }
        for share in shares {
            try await agent.mkdir(path: share.destination, all: true, perms: 0o755)
            try await agent.mount(
                ContainerizationOCI.Mount(
                    type: "none",
                    source: "\(GuestPaths.virtiofs)/\(share.source)",
                    destination: share.destination,
                    options: ["bind"] + share.options.filter { $0 == "ro" }
                ))
        }
    }

    private func configureInterfaces(_ agent: any VirtualMachineAgent) async throws {
        for (index, nic) in spec.nics.enumerated() {
            let name = "eth\(index)"
            let address = try CIDRv4(nic.addressCidr)
            try await agent.addressAdd(name: name, address: InterfaceAddress(ipv4Address: address))
            try await agent.up(name: name, mtu: 1500)
            if index == 0 {
                let gateway = nic.gateway.isEmpty ? address.gateway : try IPv4Address(nic.gateway)
                try await agent.routeAddDefault(name: name, route: DefaultRoute(ipv4Gateway: gateway))
            }
        }
    }
}

/// Valeur mutable partagée (PID XPC de la VM), protégée par verrou.
final class PidBox: Sendable {
    private let storage = Mutex<Int32?>(nil)
    var value: Int32? {
        get { storage.withLock { $0 } }
        set { storage.withLock { $0 = newValue } }
    }
}
