import Containerization
import Foundation

/// Une VM gérée par le démon. Abstraction minimale au-dessus de Containerization
/// pour que le registre (états, idempotence, labels) soit testable sans VM.
public protocol Machine: Sendable {
    /// Démarre la VM puis applique la configuration post-boot (réseau, disques outils, DNS).
    func start() async throws
    func stop(timeoutSeconds: UInt32) async throws
    /// Client de l'agent `vminitd` de la VM (une connexion par appel, à fermer).
    func dialAgent() async throws -> any VirtualMachineAgent
    /// Écoute un port vsock côté hôte (la VM s'y connecte).
    func listen(_ port: UInt32) throws -> VsockListener
    /// Périphérique invité du disque `id` déclaré dans le `VmSpec`.
    func attachedDisk(_ id: String) -> AttachedFilesystem?
    /// PID hôte du processus XPC Virtualization qui exécute la VM, s'il est connu.
    var hostPid: Int32? { get }
    /// Dossier hôte propre à la VM, visible en lecture seule dans la VM sous `GuestPaths.vmState`.
    var hostStateDirectory: URL { get }
}

/// Fabrique de VM ; l'implémentation réelle est `ContainerizationMachineFactory`.
public protocol MachineFactory: Sendable {
    func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine
}

extension Machine {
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
