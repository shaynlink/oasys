import ArgumentParser
import ContainerizationExtras
import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2
import Logging
import OasysVmdCore

@main
struct OasysVmdCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "oasys-vmd",
        abstract: "Démon de micro-VM (Containerization) piloté par oasys-cri via gRPC.",
        subcommands: [Serve.self, PluginRegistration.self],
        defaultSubcommand: Serve.self
    )
}

/// Démon de VM d'oasys-cri : seul propriétaire des micro-VM Apple de l'hôte.
struct Serve: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Sert l'API gRPC des VM (commande par défaut)."
    )

    @Option(help: "Socket Unix d'écoute gRPC.")
    var socket = "/var/run/oasys/vmd.sock"

    @Option(help: "Sous-réseau du réseau vmnet partagé des pods (l'hôte en est la passerelle).")
    var podSubnet = "10.244.0.0/16"

    @Option(help: "Nom du réseau vmnet partagé.")
    var networkName = "oasys-pods"

    @Flag(name: .customLong("no-network"), help: "Ne crée aucun réseau vmnet : VM sans NIC uniquement (tests).")
    var withoutNetwork = false

    @Option(help: "Dossier d'état du démon (journaux de boot, dossiers par VM).")
    var stateDir = "\(NSHomeDirectory())/.oasys/cri/vmd"

    @Option(help: "Binaire oasys-guest-agent du runtime Darwin (par défaut : à côté de vmd, puis PATH).")
    var guestAgent: String?

    @Option(help: "Niveau de journalisation (trace, debug, info, notice, warning, error).")
    var logLevel = "info"

    @Option(help: "Secondes entre deux examens de la mémoire inutilisée des VM Linux (0 : jamais récupérée).")
    var memoryReclaimInterval: UInt32 = 5

    @Flag(help: "Réserve la récupération aux VM Linux utilisant moins d’un cœur.")
    var memoryReclaimIdleOnly = false

    func run() async throws {
        var logger = Logger(label: "oasys-vmd")
        logger.logLevel = Logger.Level(rawValue: logLevel) ?? .info

        let socketURL = URL(fileURLWithPath: socket)
        try FileManager.default.createDirectory(
            at: socketURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: socket) {
            try FileManager.default.removeItem(at: socketURL)
        }

        let subnet = try CIDRv4(podSubnet)
        let network = withoutNetwork
            ? PodNetwork(disabled: networkName, subnet: subnet)
            : try PodNetwork(name: networkName, subnet: subnet)
        let state = URL(fileURLWithPath: stateDir)
        let qemu = QemuInstall.locate()
        let factory = GuestMachineFactory(
            linux: ContainerizationMachineFactory(network: network, stateDirectory: state, logger: logger),
            macos: MacOSMachineFactory(network: network, stateDirectory: state, logger: logger),
            windows: QemuMachineFactory(
                network: network,
                stateDirectory: state,
                pki: try AgentPki.loadOrCreate(directory: state.appendingPathComponent("pki")),
                install: qemu,
                logger: logger),
            darwin: DarwinHostMachineFactory(
                stateDirectory: state,
                agentBinary: guestAgent ?? DarwinHostMachineFactory.locateAgent(),
                logger: logger)
        )
        let registry = VmRegistry(factory: factory)
        let service = VmdService(registry: registry)
        let server = GRPCServer(
            transport: .http2NIOPosix(
                address: .unixDomainSocket(path: socket),
                transportSecurity: .plaintext
            ),
            services: [service]
        )
        logger.info("oasys-vmd \(VmdVersion.daemon) écoute sur \(socket), réseau \(networkName) \(podSubnet)")
        logger.info("invités : linux, macos, windows (qemu \(qemu?.binary ?? "absent")), darwin")
        let reclaimer = MemoryReclaimer(
            registry: service.registry, processes: service.processes, logger: logger, includeBusy: !memoryReclaimIdleOnly)
        let interval = Duration.seconds(Int(memoryReclaimInterval))
        let reclaim = interval > .zero ? Task { await reclaimer.run(every: interval) } : nil
        defer { reclaim?.cancel() }
        let signals = stopOnSignal(registry: registry, logger: logger)
        defer { signals.forEach { $0.cancel() } }
        try await server.serve()
    }

    /// Les VM tombent avec le démon : sur SIGTERM ou SIGINT, elles sont d'abord arrêtées, donc leurs
    /// disques de données démontés. `oasys cri down` envoie SIGKILL au bout de 10 s.
    private func stopOnSignal(registry: VmRegistry, logger: Logger) -> [any DispatchSourceSignal] {
        [SIGTERM, SIGINT].map { number in
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number)
            source.setEventHandler {
                Task {
                    logger.info("signal \(number) : arrêt des VM")
                    await registry.stopAll(timeoutSeconds: 5)
                    Foundation.exit(0)
                }
            }
            source.resume()
            return source
        }
    }
}

/// Annonce un plugin au kubelet sur le socket que la node-vm relaie dans `plugins_registry`.
struct PluginRegistration: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "plugin-registration",
        abstract: "Sert pluginregistration.Registration pour un plugin du kubelet (CSI, device plugin)."
    )

    @Option(help: "Socket Unix d'écoute.")
    var socket: String

    @Option(help: "Type de plugin annoncé (CSIPlugin, DevicePlugin, DRAPlugin).")
    var type = "CSIPlugin"

    @Option(help: "Nom du plugin (nom du pilote CSI).")
    var name: String

    @Option(help: "Socket du plugin, chemin vu par le kubelet.")
    var endpoint: String

    @Option(name: .customLong("supported-version"), help: "Version d'API prise en charge (répétable).")
    var supportedVersions: [String] = ["1.0.0"]

    @Option(help: "Niveau de journalisation (trace, debug, info, notice, warning, error).")
    var logLevel = "info"

    func run() async throws {
        var logger = Logger(label: "oasys-vmd.plugin-registration")
        logger.logLevel = Logger.Level(rawValue: logLevel) ?? .info

        let socketURL = URL(fileURLWithPath: socket)
        try FileManager.default.createDirectory(
            at: socketURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: socket) {
            try FileManager.default.removeItem(at: socketURL)
        }
        let service = PluginRegistrationService(
            type: type, name: name, endpoint: endpoint, supportedVersions: supportedVersions, logger: logger)
        let server = GRPCServer(
            transport: .http2NIOPosix(
                address: .unixDomainSocket(path: socket),
                transportSecurity: .plaintext
            ),
            services: [service]
        )
        logger.info("enregistrement de \(type) \(name) (\(endpoint)) servi sur \(socket)")
        try await server.serve()
    }
}
