import Containerization
import Darwin
import Foundation
import Logging
import Synchronization
import Virtualization

/// Fabrique des VM macOS natives (Virtualization.framework, ADR-010). Sans affichage : aucun
/// périphérique graphique ni d'entrée ; l'agent `oasys-guest-agent` est joint en vsock.
public struct MacOSMachineFactory: MachineFactory {
    public let network: PodNetwork
    public let stateDirectory: URL
    public let logger: Logger

    public init(network: PodNetwork, stateDirectory: URL, logger: Logger) {
        self.network = network
        self.stateDirectory = stateDirectory
        self.logger = logger
    }

    public func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        guard case .macos(let boot) = spec.boot else {
            throw VmdError.invalidArgument("vm \(spec.id) : boot.macos requis pour un invité macOS")
        }
        guard VZVirtualMachine.isSupported else {
            throw VmdError.failedPrecondition("Virtualization.framework indisponible sur cet hôte")
        }
        guard let modelData = Data(base64Encoded: boot.hardwareModel),
            let model = VZMacHardwareModel(dataRepresentation: modelData)
        else {
            throw VmdError.invalidArgument("vm \(spec.id) : hardware_model illisible (base64 attendu)")
        }
        guard model.isSupported else {
            throw VmdError.failedPrecondition("vm \(spec.id) : modèle matériel macOS non pris en charge par cet hôte")
        }
        let identifier: VZMacMachineIdentifier
        if boot.machineIdentifier.isEmpty {
            identifier = VZMacMachineIdentifier()
        } else {
            guard let data = Data(base64Encoded: boot.machineIdentifier),
                let decoded = VZMacMachineIdentifier(dataRepresentation: data)
            else {
                throw VmdError.invalidArgument("vm \(spec.id) : machine_identifier illisible (base64 attendu)")
            }
            identifier = decoded
        }
        for path in [boot.disk, boot.nvram] where !FileManager.default.fileExists(atPath: path) {
            throw VmdError.notFound(kind: "fichier de VM macOS", id: path)
        }

        let platform = VZMacPlatformConfiguration()
        platform.hardwareModel = model
        platform.machineIdentifier = identifier
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(url: URL(fileURLWithPath: boot.nvram))

        let configuration = VZVirtualMachineConfiguration()
        configuration.platform = platform
        configuration.bootLoader = VZMacOSBootLoader()
        configuration.cpuCount = max(Int(spec.cpus), VZVirtualMachineConfiguration.minimumAllowedCPUCount)
        configuration.memorySize = max(spec.memoryMib * 1024 * 1024, VZVirtualMachineConfiguration.minimumAllowedMemorySize)
        configuration.storageDevices = [
            VZVirtioBlockDeviceConfiguration(
                attachment: try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: boot.disk), readOnly: false))
        ]
        configuration.networkDevices = try spec.nics.map { try network.virtioDevice(for: $0) }
        configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        configuration.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
        try configuration.validate()

        let vmState = stateDirectory.appendingPathComponent("vms/\(spec.id)")
        try FileManager.default.createDirectory(at: vmState, withIntermediateDirectories: true)
        return MacOSMachine(spec: spec, configuration: configuration, hostStateDirectory: vmState, logger: logger)
    }
}

/// Accès sérialisé à une `VZVirtualMachine` : l'objet n'est utilisable que depuis sa file.
/// `@unchecked Sendable` est sûr car toute lecture/écriture passe par `queue`.
final class VirtualMachineBox: @unchecked Sendable {
    let queue: DispatchQueue
    let machine: VZVirtualMachine

    init(configuration: VZVirtualMachineConfiguration, label: String) {
        queue = DispatchQueue(label: label)
        machine = VZVirtualMachine(configuration: configuration, queue: queue)
    }

    func start() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async {
                self.machine.start { result in continuation.resume(with: result) }
            }
        }
    }

    /// Demande d'arrêt propre à l'invité, puis arrêt forcé passé `timeout`.
    func stop(timeout: Duration) async throws {
        let requested: Bool = await withCheckedContinuation { continuation in
            queue.async {
                guard self.machine.canRequestStop else { return continuation.resume(returning: false) }
                continuation.resume(returning: (try? self.machine.requestStop()) != nil)
            }
        }
        if requested {
            let clock = ContinuousClock()
            let deadline = clock.now.advanced(by: timeout)
            while clock.now < deadline {
                if await state() == .stopped { return }
                try await Task.sleep(for: .milliseconds(200))
            }
        }
        guard await state() != .stopped else { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async {
                guard self.machine.canStop else { return continuation.resume() }
                self.machine.stop { error in
                    if let error { continuation.resume(throwing: error) } else { continuation.resume() }
                }
            }
        }
    }

    func state() async -> VZVirtualMachine.State {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.machine.state) }
        }
    }

    /// Connexion vsock vers `port` dans l'invité ; renvoie un descripteur dupliqué (possédé).
    func connect(port: UInt32) async throws -> FileHandle {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                guard let device = self.machine.socketDevices.first as? VZVirtioSocketDevice else {
                    return continuation.resume(throwing: VmdError.failedPrecondition("VM sans périphérique vsock"))
                }
                device.connect(toPort: port) { result in
                    switch result {
                    case .success(let connection):
                        let fd = dup(connection.fileDescriptor)
                        connection.close()
                        if fd < 0 {
                            continuation.resume(throwing: VmdError.backend("dup: \(String(cString: strerror(errno)))"))
                        } else {
                            continuation.resume(returning: FileHandle(fileDescriptor: fd, closeOnDealloc: true))
                        }
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }
}

/// VM macOS : l'agent invité est exposé côté hôte par un socket Unix relayé vers le vsock.
public final class MacOSMachine: Machine {
    public let spec: Oasys_Vmd_V1_VmSpec
    public let hostStateDirectory: URL
    private let box: VirtualMachineBox
    private let logger: Logger
    private let pid = PidBox()
    private let agentSocket: String
    private let relay = Mutex<UnixListener?>(nil)

    init(spec: Oasys_Vmd_V1_VmSpec, configuration: VZVirtualMachineConfiguration, hostStateDirectory: URL, logger: Logger) {
        self.spec = spec
        self.hostStateDirectory = hostStateDirectory
        self.logger = logger
        self.box = VirtualMachineBox(configuration: configuration, label: "oasys.vmd.macos.\(spec.id)")
        // sun_path est limité à 104 octets : socket court dans le dossier temporaire de l'utilisateur.
        self.agentSocket = NSTemporaryDirectory() + "oasys-agent-\(UUID().uuidString.prefix(8).lowercased()).sock"
    }

    public var guestOS: Oasys_Vmd_V1_GuestOs { .macos }
    public var hostPid: Int32? { pid.value }

    public func isAlive() async -> Bool {
        switch await box.state() {
        case .starting, .running, .stopping, .pausing, .paused, .resuming, .saving, .restoring: true
        case .stopped, .error: false
        @unknown default: false
        }
    }

    public func start() async throws {
        let before = VirtualizationProcesses.list()
        try await VirtualizationProcesses.startLock.withLock { [box = self.box] in
            try await box.start()
        }
        pid.value = VirtualizationProcesses.list().subtracting(before).min()
        let box = self.box
        let listener = try UnixListener(path: agentSocket) { client in
            Task {
                do {
                    VsockRelays.splice(client, try await box.connect(port: guestAgentVsockPort))
                } catch {
                    try? client.close()
                }
            }
        }
        relay.withLock { $0 = listener }
        let endpoint = try guestAgentEndpoint()
        let info = try await GuestAgentClient.waitReady(endpoint, timeout: .seconds(300))
        logger.info("agent invité prêt", metadata: ["vm": "\(spec.id)", "os": "\(info.os) \(info.osVersion)"])
        if let nic = spec.nics.first {
            try await GuestAgentClient.with(endpoint) { agent in
                _ = try await agent.configureNetwork(
                    .with {
                        $0.addressCidr = nic.addressCidr
                        $0.gateway = nic.gateway
                        $0.dnsServers = spec.dnsServers
                        $0.dnsSearch = spec.dnsSearch
                        $0.hostname = spec.hostname
                    })
            }
        }
    }

    public func stop(timeoutSeconds: UInt32) async throws {
        relay.withLock { listener in
            listener?.close()
            listener = nil
        }
        try await box.stop(timeout: .seconds(Int(max(timeoutSeconds, 1))))
    }

    public func guestAgentEndpoint() throws -> GuestAgentEndpoint {
        .unixSocket(path: agentSocket)
    }

    public func dialAgent() async throws -> any VirtualMachineAgent {
        throw VmdError.unsupported("vminitd sur un invité macOS")
    }

    public func listen(_ port: UInt32) throws -> VsockListener {
        throw VmdError.unsupported("écoute vsock côté hôte pour un invité macOS")
    }

    public func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
}
