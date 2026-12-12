import ContainerizationOCI

/// tmpfs d'un emptyDir `medium: Memory` (ADR-009) : glibc ne sert `shm_open` depuis `/dev/shm`
/// que si c'est un tmpfs, et la mémoire du volume compte dans celle de la pod-VM.
public enum TmpfsPlan {
    public static func mount(_ request: Oasys_Vmd_V1_TmpfsMount, under target: String) throws -> ContainerizationOCI.Mount {
        let segments = request.path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
        guard request.path.hasPrefix("/"), !segments.isEmpty,
            segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
        else {
            throw VmdError.invalidArgument("tmpfs \(request.path) : chemin absolu dans le disque requis, sans . ni ..")
        }
        var options = ["nosuid", "nodev", "mode=0777"]
        if request.sizeBytes > 0 {
            options.append("size=\(request.sizeBytes)")
        }
        let base = target.hasSuffix("/") ? String(target.dropLast()) : target
        return ContainerizationOCI.Mount(type: "tmpfs", source: "tmpfs", destination: base + request.path, options: options)
    }
}
