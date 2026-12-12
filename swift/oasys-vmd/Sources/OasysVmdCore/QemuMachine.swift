import Containerization
import Darwin
import Foundation
import Logging
import Synchronization

/// Installation QEMU de l'hôte (Homebrew) : binaire aarch64, firmware EDK2 et swtpm facultatif.
public struct QemuInstall: Sendable, Equatable {
    public let binary: String
    public let firmwareCode: String
    public let swtpm: String?

    public init(binary: String, firmwareCode: String, swtpm: String?) {
        self.binary = binary
        self.firmwareCode = firmwareCode
        self.swtpm = swtpm
    }

    /// Cherche `qemu-system-aarch64` dans `searchPath` ; le firmware est dans `<préfixe>/share/qemu`.
    public static func locate(searchPath: [String] = defaultSearchPath) -> QemuInstall? {
        let manager = FileManager.default
        func find(_ name: String) -> String? {
            searchPath.map { "\($0)/\(name)" }.first { manager.isExecutableFile(atPath: $0) }
        }
        guard let binary = find("qemu-system-aarch64") else { return nil }
        let resolved = URL(fileURLWithPath: binary).resolvingSymlinksInPath()
        let prefix = resolved.deletingLastPathComponent().deletingLastPathComponent()
        let firmware = prefix.appendingPathComponent("share/qemu/edk2-aarch64-code.fd").path
        guard manager.fileExists(atPath: firmware) else { return nil }
        return QemuInstall(binary: binary, firmwareCode: firmware, swtpm: find("swtpm"))
    }

    public static var defaultSearchPath: [String] {
        let path = ProcessInfo.processInfo.environment["PATH"]?.split(separator: ":").map(String.init) ?? []
        return path + ["/opt/homebrew/bin", "/usr/local/bin"]
    }
}

/// Fichiers d'une VM QEMU, tous dans le dossier d'état de la VM (sockets dans le dossier
/// temporaire : `sun_path` est limité à 104 octets).
public struct QemuLayout: Sendable {
    public let state: URL
    public let socketPrefix: String

    public init(state: URL, socketPrefix: String) {
        self.state = state
        self.socketPrefix = socketPrefix
    }

    public var configDirectory: URL { state.appendingPathComponent("config") }
    public var configISO: String { state.appendingPathComponent("config.iso").path }
    public var firmwareVars: String { state.appendingPathComponent("efivars.fd").path }
    public var tpmState: String { state.appendingPathComponent("tpm").path }
    public var bootLog: String { state.appendingPathComponent("serial.log").path }
    public var networkSocket: String { "\(socketPrefix)-net.sock" }
    public var qmpSocket: String { "\(socketPrefix)-qmp.sock" }
    public var tpmSocket: String { "\(socketPrefix)-tpm.sock" }
}

/// Démarrage de l'invité Windows : réseau appliqué par l'agent avant son écoute TCP.
public enum GuestBootstrap {
    /// `oasys/network.conf` du média de configuration (clé=valeur, une par ligne).
    public static func networkConf(_ spec: Oasys_Vmd_V1_VmSpec) -> String {
        guard let nic = spec.nics.first else { return "" }
        var lines = ["address=\(nic.addressCidr)", "gateway=\(nic.gateway)"]
        lines += spec.dnsServers.map { "dns=\($0)" }
        lines += spec.dnsSearch.map { "search=\($0)" }
        if !spec.hostname.isEmpty { lines.append("hostname=\(spec.hostname)") }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Adresse IPv4 de la première NIC (sans préfixe).
    public static func podAddress(_ spec: Oasys_Vmd_V1_VmSpec) throws -> String {
        guard let cidr = spec.nics.first?.addressCidr, let address = cidr.split(separator: "/").first else {
            throw VmdError.invalidArgument("vm \(spec.id) : une NIC avec adresse est requise")
        }
        return String(address)
    }
}

public enum QemuArguments {
    /// Ligne de commande QEMU (HVF, machine `virt`, firmware UEFI, sans affichage).
    public static func build(
        spec: Oasys_Vmd_V1_VmSpec, boot: Oasys_Vmd_V1_UefiBoot, install: QemuInstall, layout: QemuLayout,
        firmwareVars: String, macAddress: String, tpm: Bool
    ) -> [String] {
        var args = [
            "-name", spec.id,
            "-accel", "hvf",
            "-machine", "virt,highmem=on",
            "-cpu", "host",
            "-smp", "\(max(spec.cpus, 1))",
            "-m", "\(spec.memoryMib)M",
            "-nodefaults",
            "-display", "none",
            "-monitor", "none",
            "-serial", "file:\(layout.bootLog)",
            "-qmp", "unix:\(layout.qmpSocket),server=on,wait=off",
            "-drive", "if=pflash,format=raw,readonly=on,file=\(install.firmwareCode)",
            "-drive", "if=pflash,format=raw,file=\(firmwareVars)",
            "-device", "qemu-xhci,id=xhci",
            "-drive", "if=none,id=root,format=raw,file=\(boot.disk),cache=writeback,discard=unmap",
            "-device", "nvme,drive=root,serial=oasys-root,bootindex=0",
            "-drive", "if=none,id=oasyscfg,format=raw,media=cdrom,readonly=on,file=\(layout.configISO)",
            "-device", "usb-storage,bus=xhci.0,drive=oasyscfg",
            "-netdev", "stream,id=net0,server=off,addr.type=unix,addr.path=\(layout.networkSocket)",
            "-device", "virtio-net-pci,netdev=net0,mac=\(macAddress)",
            "-device", "virtio-rng-pci",
        ]
        if !boot.configDisk.isEmpty {
            args += [
                "-drive", "if=none,id=extra,format=raw,media=cdrom,readonly=on,file=\(boot.configDisk)",
                "-device", "usb-storage,bus=xhci.0,drive=extra",
            ]
        }
        if tpm {
            args += [
                "-chardev", "socket,id=chrtpm,path=\(layout.tpmSocket)",
                "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                "-device", "tpm-tis-device,tpmdev=tpm0",
            ]
        }
        return args
    }
}

/// Fabrique des VM Windows ARM : QEMU accéléré par Hypervisor.framework (ADR-012).
public struct QemuMachineFactory: MachineFactory {
    public let network: PodNetwork
    public let stateDirectory: URL
    public let pki: AgentPki
    public let install: QemuInstall?
    public let logger: Logger

    public init(network: PodNetwork, stateDirectory: URL, pki: AgentPki, install: QemuInstall?, logger: Logger) {
        self.network = network
        self.stateDirectory = stateDirectory
        self.pki = pki
        self.install = install
        self.logger = logger
    }

    public func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        guard case .uefi(let boot) = spec.boot else {
            throw VmdError.invalidArgument("vm \(spec.id) : boot.uefi requis pour un invité Windows")
        }
        guard let install else {
            throw VmdError.failedPrecondition(
                "qemu-system-aarch64 et son firmware EDK2 sont introuvables (brew install qemu)")
        }
        guard FileManager.default.fileExists(atPath: boot.disk) else {
            throw VmdError.notFound(kind: "disque", id: boot.disk)
        }
        let address = try GuestBootstrap.podAddress(spec)
        let layout = QemuLayout(
            state: stateDirectory.appendingPathComponent("vms/\(spec.id)"),
            socketPrefix: NSTemporaryDirectory() + "oasys-\(UUID().uuidString.prefix(8).lowercased())")
        let manager = FileManager.default
        try? manager.removeItem(at: layout.configDirectory)
        try manager.createDirectory(at: layout.configDirectory, withIntermediateDirectories: true)

        let material = layout.configDirectory.appendingPathComponent("oasys")
        try pki.issueAgent(address: address, into: material)
        try Data(GuestBootstrap.networkConf(spec).utf8).write(to: material.appendingPathComponent("network.conf"))
        try? manager.removeItem(atPath: layout.configISO)
        try run(
            "/usr/bin/hdiutil",
            ["makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "OASYSCFG",
             "-o", layout.configISO, layout.configDirectory.path])

        var firmwareVars = boot.firmwareVars
        if firmwareVars.isEmpty {
            firmwareVars = layout.firmwareVars
            if !manager.fileExists(atPath: firmwareVars) {
                // pflash de la machine `virt` : 64 MiB exactement (fichier creux).
                manager.createFile(atPath: firmwareVars, contents: nil)
                let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: firmwareVars))
                try handle.truncate(atOffset: 64 * 1024 * 1024)
                try handle.close()
            }
        }
        return QemuMachine(
            spec: spec, boot: boot, install: install, layout: layout, firmwareVars: firmwareVars,
            network: network, endpoint: .mutualTLS(
                host: address, port: guestAgentTcpPort, caCertificate: pki.caCertificatePath,
                clientCertificate: pki.clientCertificatePath, clientKey: pki.clientKeyPath),
            logger: logger)
    }
}

func run(_ executable: String, _ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    let errors = Pipe()
    process.standardError = errors
    process.standardOutput = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
        let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        throw VmdError.backend("\(executable) \(arguments.first ?? "") : \(message)")
    }
}

/// VM QEMU : processus `qemu-system-aarch64` (et `swtpm`), réseau relayé par vmd.
public final class QemuMachine: Machine {
    public let spec: Oasys_Vmd_V1_VmSpec
    public let hostStateDirectory: URL
    private let boot: Oasys_Vmd_V1_UefiBoot
    private let install: QemuInstall
    private let layout: QemuLayout
    private let firmwareVars: String
    private let network: PodNetwork
    private let endpoint: GuestAgentEndpoint
    private let logger: Logger
    private let running = Mutex<(qemu: Process?, tpm: Process?, relay: VmnetFrameRelay?)>((nil, nil, nil))

    init(
        spec: Oasys_Vmd_V1_VmSpec, boot: Oasys_Vmd_V1_UefiBoot, install: QemuInstall, layout: QemuLayout,
        firmwareVars: String, network: PodNetwork, endpoint: GuestAgentEndpoint, logger: Logger
    ) {
        self.spec = spec
        self.boot = boot
        self.install = install
        self.layout = layout
        self.firmwareVars = firmwareVars
        self.network = network
        self.endpoint = endpoint
        self.logger = logger
        self.hostStateDirectory = layout.state
    }

    public var guestOS: Oasys_Vmd_V1_GuestOs { .windows }
    public var hostPid: Int32? { running.withLock { $0.qemu?.processIdentifier } }

    public func isAlive() async -> Bool { running.withLock { $0.qemu?.isRunning ?? false } }

    public func start() async throws {
        let interface = try await network.startInterface()
        let relay = try VmnetFrameRelay(socketPath: layout.networkSocket, interface: interface)
        var tpm: Process?
        if let swtpm = install.swtpm {
            try FileManager.default.createDirectory(atPath: layout.tpmState, withIntermediateDirectories: true)
            let process = Process()
            process.executableURL = URL(fileURLWithPath: swtpm)
            process.arguments = [
                "socket", "--tpm2", "--tpmstate", "dir=\(layout.tpmState)",
                "--ctrl", "type=unixio,path=\(layout.tpmSocket)", "--terminate",
            ]
            try process.run()
            tpm = process
            try await waitForSocket(layout.tpmSocket)
        }
        let qemu = Process()
        qemu.executableURL = URL(fileURLWithPath: install.binary)
        qemu.arguments = QemuArguments.build(
            spec: spec, boot: boot, install: install, layout: layout, firmwareVars: firmwareVars,
            macAddress: interface.macAddress, tpm: tpm != nil)
        qemu.standardOutput = FileHandle.nullDevice
        qemu.standardError = try FileHandle(forWritingTo: logFile("qemu.log"))
        do {
            try qemu.run()
        } catch {
            relay.stop()
            tpm?.terminate()
            throw error
        }
        running.withLock { $0 = (qemu, tpm, relay) }
        let info = try await GuestAgentClient.waitReady(endpoint, timeout: .seconds(600))
        logger.info("agent invité prêt", metadata: ["vm": "\(spec.id)", "os": "\(info.os) \(info.osVersion)"])
    }

    public func stop(timeoutSeconds: UInt32) async throws {
        let (qemu, tpm, relay) = running.withLock { state in
            defer { state = (nil, nil, nil) }
            return state
        }
        if let qemu, qemu.isRunning {
            // Arrêt ACPI demandé par QMP, puis arrêt forcé passé le délai.
            if let qmp = try? VsockRelays.connectUnix(layout.qmpSocket) {
                try? qmp.write(contentsOf: Data(
                    "{\"execute\":\"qmp_capabilities\"}\n{\"execute\":\"system_powerdown\"}\n".utf8))
                let clock = ContinuousClock()
                let deadline = clock.now.advanced(by: .seconds(Int(max(timeoutSeconds, 1))))
                while qemu.isRunning, clock.now < deadline {
                    try await Task.sleep(for: .milliseconds(250))
                }
                try? qmp.close()
            }
            if qemu.isRunning { qemu.terminate() }
            qemu.waitUntilExit()
        }
        relay?.stop()
        if let tpm, tpm.isRunning { tpm.terminate() }
    }

    public func guestAgentEndpoint() throws -> GuestAgentEndpoint { endpoint }

    public func dialAgent() async throws -> any VirtualMachineAgent {
        throw VmdError.unsupported("vminitd sur un invité Windows")
    }

    public func listen(_ port: UInt32) throws -> VsockListener {
        throw VmdError.unsupported("vsock sur un invité QEMU")
    }

    public func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }

    private func logFile(_ name: String) throws -> URL {
        let url = layout.state.appendingPathComponent(name)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        return url
    }

    private func waitForSocket(_ path: String) async throws {
        for _ in 0..<50 {
            if FileManager.default.fileExists(atPath: path) { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw VmdError.failedPrecondition("swtpm n'a pas créé \(path)")
    }
}
