import Containerization
import ContainerizationExtras
import Foundation

/// Reconfiguration réseau d'une VM démarrée : routes, DNS et ruleset nftables.
/// Le ruleset est écrit côté hôte dans le dossier d'état de la VM (partagé en lecture
/// seule) puis appliqué atomiquement par `nft -f` depuis le disque d'outils.
public enum NetworkConfigurator {
    public static let rulesetFile = "nftables.conf"
    public static let rulesetPath = "\(GuestPaths.vmState)/\(rulesetFile)"
    public static let nftBinary = "\(GuestPaths.tools)/nft"
    /// Sortie du dernier `nft -f`, au format de log CRI, dans le dossier d'état de la VM.
    public static let nftLogFile = "nft.log"

    /// Messages d'un log CRI (`<horodatage> <flux> <F|P> <message>`), une ligne par message.
    static func criLogMessages(at url: URL) -> String {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return "sortie indisponible" }
        let messages = text.split(separator: "\n").map { line in
            line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: false).dropFirst(3).joined()
        }
        return messages.isEmpty ? "sortie vide" : messages.joined(separator: " | ")
    }

    public static func apply(
        _ request: Oasys_Vmd_V1_ConfigureNetworkRequest,
        machine: any Machine,
        processes: ProcessTable
    ) async throws {
        let nicIndex = Int(request.nic.dropFirst(3)) ?? 0
        let name = request.nic.isEmpty ? "eth0" : request.nic
        guard request.nic.isEmpty || request.nic.hasPrefix("eth") else {
            throw VmdError.invalidArgument("interface \(request.nic) inconnue (eth0, eth1, …)")
        }
        try await machine.withAgent { agent in
            if !request.addressCidr.isEmpty {
                try await agent.addressAdd(
                    name: name, address: InterfaceAddress(ipv4Address: try CIDRv4(request.addressCidr)))
                try await agent.up(name: name, mtu: 1500)
            }
            for route in request.routes {
                let destination = try CIDRv4(route.destinationCidr)
                try await agent.routeAddLink(
                    name: name,
                    route: LinkRoute(ipv4Destination: destination.address, ipv4Source: nil))
            }
            if nicIndex == 0, !request.gateway.isEmpty {
                try await agent.routeAddDefault(name: name, route: DefaultRoute(ipv4Gateway: try IPv4Address(request.gateway)))
            }
            if !request.dnsServers.isEmpty {
                try await agent.configureDNS(
                    config: DNS(nameservers: request.dnsServers, searchDomains: request.dnsSearch), location: "/run")
            }
        }
        guard !request.nftRuleset.isEmpty else { return }
        try Data(request.nftRuleset.utf8).write(
            to: machine.hostStateDirectory.appendingPathComponent(rulesetFile), options: .atomic)
        let applyID = "nft-\(UUID().uuidString.prefix(8).lowercased())"
        let log = machine.hostStateDirectory.appendingPathComponent(nftLogFile)
        try? FileManager.default.removeItem(at: log)
        let spec = Oasys_Vmd_V1_ProcessSpec.with {
            $0.vmID = request.vmID
            $0.processID = applyID
            $0.args = [nftBinary, "-f", rulesetPath]
            // Processus à la racine de la VM : sans CAP_NET_ADMIN, netlink refuse le ruleset.
            $0.addCapabilities = ["NET_ADMIN"]
            $0.logPath = log.path
        }
        _ = try await processes.spawn(spec, machine: machine)
        let exit = try await processes.wait(ProcessKey(vmID: request.vmID, containerID: "", processID: applyID))
        guard exit.exitCode == 0 else {
            throw VmdError.failedPrecondition(
                "nft -f a échoué dans la vm \(request.vmID) (code \(exit.exitCode)) : \(Self.criLogMessages(at: log))")
        }
    }
}
