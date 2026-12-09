import ArgumentParser
import ContainerizationExtras
import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2
import Logging
import OasysVmdCore

/// Démon de VM d'oasys-cri : seul propriétaire des micro-VM Apple de l'hôte.
@main
struct OasysVmdCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "oasys-vmd",
        abstract: "Démon de micro-VM (Containerization) piloté par oasys-cri via gRPC."
    )

    @Option(help: "Socket Unix d'écoute gRPC.")
    var socket = "/var/run/oasys/vmd.sock"

    @Option(help: "Sous-réseau du réseau vmnet partagé des pods (l'hôte en est la passerelle).")
    var podSubnet = "10.244.0.0/16"

    @Option(help: "Nom du réseau vmnet partagé.")
    var networkName = "oasys-pods"

    @Option(help: "Dossier d'état du démon (journaux de boot, dossiers par VM).")
    var stateDir = "\(NSHomeDirectory())/.oasys/cri/vmd"

    @Option(help: "Binaire oasys-guest-agent du runtime Darwin (par défaut : à côté de vmd, puis PATH).")
    var guestAgent: String?

    @Option(help: "Niveau de journalisation (trace, debug, info, notice, warning, error).")
    var logLevel = "info"

    func run() async throws {
        var logger = Logger(label: "oasys-vmd")
        logger.logLevel = Logger.Level(rawValue: logLevel) ?? .info

        let socketURL = URL(fileURLWithPath: socket)
        try FileManager.default.createDirectory(
            at: socketURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: socket) {
            try FileManager.default.removeItem(at: socketURL)
        }

        let network = try PodNetwork(name: networkName, subnet: try CIDRv4(podSubnet))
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
        let service = VmdService(registry: VmRegistry(factory: factory))
        let server = GRPCServer(
            transport: .http2NIOPosix(
                address: .unixDomainSocket(path: socket),
                transportSecurity: .plaintext
            ),
            services: [service]
        )
        logger.info("oasys-vmd \(VmdVersion.daemon) écoute sur \(socket), réseau \(networkName) \(podSubnet)")
        logger.info("invités : linux, macos, windows (qemu \(qemu?.binary ?? "absent")), darwin")
        try await server.serve()
    }
}
