import Containerization
import ContainerizationOCI

/// `/etc/resolv.conf` d'un conteneur Linux, lisible par tous les utilisateurs du pod.
///
/// `configureDNS` de vminitd garde le mode du fichier que l'image fournit : avec un
/// `/etc/resolv.conf` en 0700 dans une couche (`curlimages/curl:8.11.1`), un processus non-root
/// ne résout plus aucun nom. L'agent n'a ni chmod ni suppression ; comme containerd, la
/// configuration est donc écrite dans un fichier neuf (0644), bind-monté sur celui de l'image.
enum ContainerDns {
    /// Racine, dans le tmpfs `/run` de la VM, du `/etc/resolv.conf` propre au conteneur.
    static func stagingRoot(containerID: String) -> String { "/run/oasys/dns/\(containerID)" }

    static func configure(
        _ config: DNS, containerID: String, rootfs: String, agent: any VirtualMachineAgent
    ) async throws {
        // Cible du montage : l'écriture atomique crée le fichier ou remplace un lien symbolique
        // de l'image, que le montage suivrait hors du rootfs.
        try await agent.configureDNS(config: config, location: rootfs)
        let staging = stagingRoot(containerID: containerID)
        try await agent.configureDNS(config: config, location: staging)
        try await agent.mount(
            ContainerizationOCI.Mount(
                type: "none",
                source: "\(staging)/etc/resolv.conf",
                destination: "\(rootfs)/etc/resolv.conf",
                options: ["bind"]))
    }
}
