import Containerization
import ContainerizationOCI
import Foundation
import Logging
import Synchronization

/// État d'un système de fichiers ext4, lu dans le superbloc de son image sur l'hôte.
public struct Ext4State: Equatable, Sendable {
    /// Démonté proprement, sans erreur relevée par le noyau ni journal à rejouer.
    public let isClean: Bool
    public let hasJournal: Bool

    /// Champs du superbloc ext4 (à 1024 octets du début, petit-boutiste).
    private enum Field {
        static let superblock: UInt64 = 1024
        static let magic = 0x38
        static let state = 0x3A
        static let compatibleFeatures = 0x5C
        static let incompatibleFeatures = 0x60
        static let length = 0x64
    }

    public init(image: URL) throws {
        let handle = try FileHandle(forReadingFrom: image)
        defer { try? handle.close() }
        try handle.seek(toOffset: Field.superblock)
        let bytes = [UInt8](try handle.read(upToCount: Field.length) ?? Data())
        let word = { (offset: Int) in UInt16(bytes[offset]) | UInt16(bytes[offset + 1]) << 8 }
        guard bytes.count == Field.length, word(Field.magic) == 0xEF53 else {
            throw VmdError.failedPrecondition("\(image.path) n'est pas un système de fichiers ext4")
        }
        // EXT4_VALID_FS sans EXT4_ERROR_FS ; COMPAT_HAS_JOURNAL ; INCOMPAT_RECOVER.
        let state = word(Field.state)
        let needsRecovery = word(Field.incompatibleFeatures) & 0x4 != 0
        self.isClean = state & 0x1 != 0 && state & 0x2 == 0 && !needsRecovery
        self.hasJournal = word(Field.compatibleFeatures) & 0x4 != 0
    }
}

/// Disques de données persistants d'une VM d'infrastructure (ADR-019) : vérifiés et réparés avant
/// leur montage, démontés avant l'arrêt de la VM.
public final class DataDisks: Sendable {
    struct Mounted: Equatable {
        let image: URL
        let target: String
    }

    static let e2fsck = "\(GuestPaths.tools)/e2fsck"
    static let tune2fs = "\(GuestPaths.tools)/tune2fs"
    /// Journal ajouté aux disques qui n'en ont pas : largement assez pour kine et le kubelet.
    static let journalMebibytes = 64

    private static let logger = Logger(label: "oasys-vmd.data-disks")
    private let mounted = Mutex<[Mounted]>([])

    public init() {}

    /// Vérifie le disque, encore démonté : `e2fsck -p` rejoue le journal et corrige ce qui peut
    /// l'être sans perte, puis un journal est ajouté s'il manque. Un disque qu'il faudrait réparer
    /// à la main n'est pas monté : y écrire aggraverait les dégâts.
    static func prepare(
        device: String, image: URL, vmID: String, machine: any Machine, processes: ProcessTable
    ) async throws {
        guard machine.attachedDisk(GuestPaths.toolsDiskID) != nil else {
            throw VmdError.failedPrecondition("disque \(image.path) non vérifié : la vm \(vmID) n'a pas de disque d'outils")
        }
        let check: (exitCode: Int32, output: String)
        do {
            check = try await GuestTool.run(
                [e2fsck, "-p", device], vmID: vmID, machine: machine, processes: processes)
        } catch {
            // Image d'outils antérieure à e2fsck : la version du registre est relue à chaque démarrage.
            throw VmdError.failedPrecondition(
                """
                disque \(image.path) non monté : e2fsck n'a pas pu être lancé, reconstruire l'image \
                oasys/tools avec guest/build-images.sh (\(error))
                """)
        }
        switch check.exitCode {
        case 0:
            break
        case 1, 2:
            logger.warning("disque \(image.path) réparé par e2fsck : \(check.output)")
        default:
            throw VmdError.failedPrecondition(
                """
                disque \(image.path) non monté : e2fsck -p n'a pas pu le vérifier ou le réparer \
                (code \(check.exitCode)) : \(check.output) — réparation manuelle : docs/oasys-cri/RUNBOOK.md, \
                « Disque de données abîmé »
                """)
        }
        guard try !Ext4State(image: image).hasJournal else { return }
        let journal = try await GuestTool.run(
            [tune2fs, "-J", "size=\(journalMebibytes)", device], vmID: vmID, machine: machine, processes: processes)
        if journal.exitCode == 0 {
            logger.info("journal ext4 ajouté au disque \(image.path)")
        } else {
            logger.warning("disque \(image.path) sans journal, tune2fs a échoué (code \(journal.exitCode)) : \(journal.output)")
        }
    }

    func didMount(image: URL, target: String) {
        mounted.withLock { $0.append(Mounted(image: image, target: target)) }
    }

    /// Arrête les processus de la VM puis démonte ses disques de données, en au plus `timeout`.
    /// Renvoie les images restées montées.
    ///
    /// L'umount de vminitd répond « réussi » même s'il a abandonné sur EBUSY, et le noyau peut finir
    /// le démontage après coup (espace de noms d'un conteneur encore en train de se fermer) : seul
    /// le superbloc, écrit en dernier, prouve que le disque est démonté.
    func release(agent: any VirtualMachineAgent, timeout: Duration) async -> [URL] {
        var remaining = mounted.withLock { $0 }
        guard !remaining.isEmpty else { return [] }
        let clock = ContinuousClock()
        let start = clock.now
        // Vers tous les processus sauf vminitd (PID 1) : SIGTERM, puis SIGKILL à mi-délai.
        _ = try? await agent.kill(pid: -1, signal: SIGTERM)
        var killed = false
        while true {
            for disk in remaining {
                // EINVAL une fois démonté : le superbloc tranche.
                try? await agent.umount(path: disk.target, flags: 0)
            }
            remaining.removeAll { (try? Ext4State(image: $0.image).isClean) == true }
            mounted.withLock { $0 = remaining }
            let elapsed = clock.now - start
            if remaining.isEmpty || elapsed >= timeout || Task.isCancelled { break }
            if !killed, elapsed >= timeout / 2 {
                _ = try? await agent.kill(pid: -1, signal: SIGKILL)
                killed = true
            }
            try? await Task.sleep(for: .milliseconds(50))
        }
        return remaining.map(\.image)
    }
}

/// Commande du disque d'outils exécutée à la racine de la VM.
enum GuestTool {
    static func run(
        _ args: [String], capabilities: [String] = [], vmID: String, machine: any Machine, processes: ProcessTable
    ) async throws -> (exitCode: Int32, output: String) {
        let name = URL(fileURLWithPath: args[0]).lastPathComponent
        let processID = "\(name)-\(UUID().uuidString.prefix(8).lowercased())"
        // Sortie du dernier lancement de l'outil, au format de log CRI, dans le dossier d'état de la VM.
        let log = machine.hostStateDirectory.appendingPathComponent("\(name).log")
        try? FileManager.default.removeItem(at: log)
        _ = try await processes.spawn(
            .with {
                $0.vmID = vmID
                $0.processID = processID
                $0.args = args
                $0.addCapabilities = capabilities
                $0.logPath = log.path
            }, machine: machine)
        let exit = try await processes.wait(ProcessKey(vmID: vmID, containerID: "", processID: processID))
        return (exit.exitCode, NetworkConfigurator.criLogMessages(at: log))
    }
}
