import Containerization
import ContainerizationError
import ContainerizationExtras
import Foundation
import Virtualization
import vmnet

/// Réseau vmnet partagé `oasys-pods` : un seul réseau pour toutes les VM, DHCP désactivé.
/// L'hôte est la passerelle (première adresse du sous-réseau) ; les adresses des VM
/// sont attribuées par l'appelant (IPAM oasys-net), jamais par le démon.
public final class PodNetwork: Sendable {
    public let name: String
    public let subnet: CIDRv4
    /// `nil` : démon lancé sans réseau, seules les VM sans NIC démarrent.
    nonisolated(unsafe) private let reference: vmnet_network_ref?

    public init(name: String, subnet: CIDRv4) throws {
        var status: vmnet_return_t = .VMNET_FAILURE
        guard let config = vmnet_network_configuration_create(.VMNET_SHARED_MODE, &status) else {
            throw VmdError.backend("vmnet_network_configuration_create: \(status)")
        }
        vmnet_network_configuration_disable_dhcp(config)
        var gateway = in_addr()
        inet_pton(AF_INET, subnet.gateway.description, &gateway)
        var mask = in_addr()
        inet_pton(AF_INET, IPv4Address(subnet.prefix.prefixMask32).description, &mask)
        guard vmnet_network_configuration_set_ipv4_subnet(config, &gateway, &mask) == .VMNET_SUCCESS else {
            throw VmdError.backend("vmnet : sous-réseau \(subnet) refusé")
        }
        guard let ref = vmnet_network_create(config, &status), status == .VMNET_SUCCESS else {
            throw VmdError.backend("vmnet_network_create: \(status)")
        }
        self.name = name
        self.subnet = subnet
        self.reference = ref
    }

    /// Réseau absent : aucun réseau vmnet n'est créé sur l'hôte et toute NIC est refusée. Les tests
    /// de bout en bout tournent ainsi à côté d'un cluster sans toucher à InternetSharing.
    public init(disabled name: String, subnet: CIDRv4) {
        self.name = name
        self.subnet = subnet
        self.reference = nil
    }

    private func requireReference() throws -> vmnet_network_ref {
        guard let reference else {
            throw VmdError.failedPrecondition("réseau \(name) désactivé (--no-network) : VM sans NIC uniquement")
        }
        return reference
    }

    public var gateway: IPv4Address { subnet.gateway }

    /// Interface Virtualization pour une NIC du `VmSpec`.
    public func interface(for nic: Oasys_Vmd_V1_Nic) throws -> any Interface {
        guard nic.network.isEmpty || nic.network == name else {
            throw VmdError.invalidArgument("réseau \(nic.network) inconnu (seul \(name) existe)")
        }
        let address = try CIDRv4(nic.addressCidr)
        guard subnet.contains(address.address) else {
            throw VmdError.invalidArgument("adresse \(nic.addressCidr) hors du sous-réseau \(subnet)")
        }
        let gateway = nic.gateway.isEmpty ? self.gateway : try IPv4Address(nic.gateway)
        let mac = nic.macAddress.isEmpty ? nil : try MACAddress(nic.macAddress)
        return VmnetNetwork.Interface(
            reference: try requireReference(),
            ipv4Address: address,
            ipv4Gateway: gateway,
            macAddress: mac
        )
    }

    /// Carte virtio-net branchée sur le réseau (VM Virtualization.framework hors Containerization).
    public func virtioDevice(for nic: Oasys_Vmd_V1_Nic) throws -> VZVirtioNetworkDeviceConfiguration {
        guard let interface = try interface(for: nic) as? any VZInterface else {
            throw VmdError.backend("interface vmnet sans périphérique Virtualization")
        }
        return try interface.device()
    }

    /// Démarre une interface vmnet sur le réseau (adresse MAC attribuée par vmnet), pour un
    /// hyperviseur hors Virtualization.framework (QEMU, relayé par `VmnetFrameRelay`).
    public func startInterface() async throws -> VmnetInterface {
        try await VmnetInterface.start(on: try requireReference())
    }
}
