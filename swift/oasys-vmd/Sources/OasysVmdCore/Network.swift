import Containerization
import ContainerizationExtras
import Foundation

/// Reconfiguration réseau d'une VM démarrée : routes, DNS et ruleset nftables.
/// Le ruleset est écrit côté hôte dans le dossier d'état de la VM (partagé en lecture
/// seule) puis appliqué atomiquement par `nft -f` depuis le disque d'outils.
public enum NetworkConfigurator {
    public static let nftBinary = "\(GuestPaths.tools)/nft"
    /// Table du ruleset qui protège la boucle locale (crate `oasys-net`).
    static let loopbackTable = "table ip oasys-loopback"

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
        // Un nom par application : l'invité garde un instant en cache l'entrée d'un fichier déjà lu, et
        // ne trouverait plus celui qui l'a remplacé.
        let file = "nftables-\(UUID().uuidString.prefix(8).lowercased()).conf"
        let ruleset = machine.hostStateDirectory.appendingPathComponent(file)
        try Data(request.nftRuleset.utf8).write(to: ruleset)
        defer { try? FileManager.default.removeItem(at: ruleset) }
        // Processus à la racine de la VM : sans CAP_NET_ADMIN, netlink refuse le ruleset.
        let nft = try await GuestTool.run(
            [nftBinary, "-f", "\(GuestPaths.vmState)/\(file)"], capabilities: ["NET_ADMIN"],
            vmID: request.vmID, machine: machine, processes: processes)
        guard nft.exitCode == 0 else {
            throw VmdError.failedPrecondition(
                "nft -f a échoué dans la vm \(request.vmID) (code \(nft.exitCode)) : \(nft.output)")
        }
        // Après le ruleset, et seulement avec lui : c'est lui qui refuse aux autres machines la boucle
        // locale que ce réglage rend routable.
        guard request.nftRuleset.contains(loopbackTable) else { return }
        try await machine.withAgent { agent in
            guard let agent = agent as? Vminitd else {
                throw VmdError.failedPrecondition("l'agent de la vm \(request.vmID) ne règle pas de sysctl")
            }
            // Une VM ne sert qu'à son application : elle ouvre 443 sans être root, comme sous Docker.
            try await agent.sysctl(settings: [
                "net.ipv4.conf.all.route_localnet": "1",
                "net.ipv4.ip_unprivileged_port_start": "0",
            ])
        }
    }
}
