import ContainerizationArchive
import ContainerizationEXT4
import ContainerizationOCI
import Foundation
import SystemPackage

/// Construit une image ext4 à partir de couches OCI (whiteouts appliqués par le formatter).
/// Sans couche, l'image est un système de fichiers vide (disque scratch des emptyDir, ADR-009).
/// L'image est écrite dans un fichier temporaire puis renommée : un lecteur ne voit
/// jamais une image partielle, et un rootfs déjà construit est réutilisé tel quel.
public enum RootfsBuilder {
    public static let defaultCapacityBytes: UInt64 = 8 * 1024 * 1024 * 1024

    public static func compression(for mediaType: String) throws -> ContainerizationArchive.Filter {
        switch mediaType {
        case MediaTypes.imageLayer, MediaTypes.dockerImageLayer:
            return .none
        case MediaTypes.imageLayerGzip, MediaTypes.dockerImageLayerGzip:
            return .gzip
        case MediaTypes.imageLayerZstd, MediaTypes.dockerImageLayerZstd:
            return .zstd
        default:
            throw VmdError.invalidArgument("type de couche non supporté: \(mediaType)")
        }
    }

    public static func build(_ request: Oasys_Vmd_V1_BuildRootfsRequest) async throws -> Oasys_Vmd_V1_BuildRootfsResponse {
        guard request.outputPath.hasPrefix("/") else {
            throw VmdError.invalidArgument("BuildRootfs : output_path doit être absolu")
        }
        for directory in request.directories {
            let components = directory.split(separator: "/")
            guard directory.hasPrefix("/"), !components.isEmpty, !components.contains(".."), !components.contains(".") else {
                throw VmdError.invalidArgument("BuildRootfs : dossier invalide \(directory)")
            }
        }
        let output = URL(fileURLWithPath: request.outputPath)
        if let size = try? FileManager.default.attributesOfItem(atPath: output.path)[.size] as? UInt64 {
            return .with {
                $0.outputPath = output.path
                $0.sizeBytes = size
            }
        }
        let layers = try request.layers.map { layer -> (URL, ContainerizationArchive.Filter) in
            guard FileManager.default.fileExists(atPath: layer.path) else {
                throw VmdError.notFound(kind: "couche", id: layer.path)
            }
            return (URL(fileURLWithPath: layer.path), try compression(for: layer.mediaType))
        }
        try FileManager.default.createDirectory(
            at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
        let temporary = output.deletingLastPathComponent()
            .appendingPathComponent(".\(output.lastPathComponent).\(UUID().uuidString).tmp")
        do {
            let capacity = request.capacityBytes == 0 ? defaultCapacityBytes : request.capacityBytes
            let formatter = try EXT4.Formatter(FilePath(temporary.path), minDiskSize: capacity)
            for (url, filter) in layers {
                try await formatter.unpack(source: url, format: .paxRestricted, compression: filter)
            }
            for directory in request.directories {
                // 0777 comme un emptyDir Kubernetes : tout utilisateur du pod peut y écrire.
                try formatter.create(path: FilePath(directory), mode: EXT4.Inode.Mode(.S_IFDIR, 0o777))
            }
            try formatter.close()
            _ = try FileManager.default.replaceItemAt(output, withItemAt: temporary)
        } catch {
            try? FileManager.default.removeItem(at: temporary)
            throw error
        }
        let size = (try FileManager.default.attributesOfItem(atPath: output.path)[.size] as? UInt64) ?? 0
        return .with {
            $0.outputPath = output.path
            $0.sizeBytes = size
        }
    }
}
