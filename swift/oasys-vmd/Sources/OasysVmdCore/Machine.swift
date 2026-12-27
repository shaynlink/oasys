import Containerization
import Foundation

/// Une VM gérée par le démon. Abstraction minimale au-dessus de Containerization
/// pour que le registre (états, idempotence, labels) soit testable sans VM.
public protocol Machine: Sendable {
    /// Démarre la VM puis applique la configuration post-boot (réseau, disques outils, DNS).
    func start() async throws
    func stop(timeoutSeconds: UInt32) async throws
    /// La VM tourne encore côté hyperviseur. Elle peut s'arrêter sans `stop` (arrêt de l'invité,
    /// erreur VZ, hibernation de l'hôte) : le registre s'y fie plutôt qu'à son dernier état connu.
    func isAlive() async -> Bool
    /// Client de l'agent `vminitd` de la VM (une connexion par appel, à fermer).
    func dialAgent() async throws -> any VirtualMachineAgent
    /// Écoute un port vsock côté hôte (la VM s'y connecte).
    func listen(_ port: UInt32) throws -> VsockListener
    /// Périphérique invité du disque `id` déclaré dans le `VmSpec`.
    func attachedDisk(_ id: String) -> AttachedFilesystem?
    /// Disques de données montés, à démonter avant l'arrêt (`nil` hors invité Linux).
    var dataDisks: DataDisks? { get }
    /// PID hôte du processus XPC Virtualization qui exécute la VM, s'il est connu.
    var hostPid: Int32? { get }
    /// Mémoire laissée à l'invité (ballon virtio) ; au plus celle du `VmSpec`.
    func setMemoryTarget(_ bytes: UInt64) async throws
    /// Dossier hôte propre à la VM, visible en lecture seule dans la VM sous `GuestPaths.vmState`.
    var hostStateDirectory: URL { get }
    /// Système de l'invité : Linux (vminitd) ou macOS/Windows (`oasys-guest-agent`).
    var guestOS: Oasys_Vmd_V1_GuestOs { get }
    /// Point d'accès de l'agent `oasys-guest-agent` (invités macOS et Windows uniquement).
    func guestAgentEndpoint() throws -> GuestAgentEndpoint
}

/// Fabrique de VM ; `GuestMachineFactory` aiguille selon `VmSpec.guest_os`.
public protocol MachineFactory: Sendable {
    func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine
}

extension Machine {
    public var guestOS: Oasys_Vmd_V1_GuestOs { .linux }
    public var dataDisks: DataDisks? { nil }

    public func setMemoryTarget(_ bytes: UInt64) async throws {
        throw VmdError.unsupported("ballon mémoire hors invité Linux")
    }

    public func guestAgentEndpoint() throws -> GuestAgentEndpoint {
        throw VmdError.unsupported("agent oasys-guest-agent sur un invité Linux (vminitd)")
    }

    /// Ouvre l'agent, exécute `body`, puis ferme la connexion quoi qu'il arrive.
    public func withAgent<T: Sendable>(_ body: (any VirtualMachineAgent) async throws -> T) async throws -> T {
        let agent = try await dialAgent()
        do {
            let result = try await body(agent)
            try await agent.close()
            return result
        } catch {
            try? await agent.close()
            throw error
        }
    }
}
