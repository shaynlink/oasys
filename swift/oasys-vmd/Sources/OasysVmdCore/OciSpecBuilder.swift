import Containerization
import ContainerizationOCI
import Foundation

/// Rôle d'un processus dans une VM.
public enum ProcessRole: Equatable, Sendable {
    /// Processus principal d'un conteneur (`process_id == container_id`).
    case containerInit(containerID: String)
    /// Processus supplémentaire dans un conteneur existant (exec).
    case exec(containerID: String)
    /// Processus lancé à la racine de la VM (outils réseau, agents).
    case vmRoot

    public init(_ spec: Oasys_Vmd_V1_ProcessSpec) {
        if spec.containerID.isEmpty {
            self = .vmRoot
        } else if spec.containerID == spec.processID {
            self = .containerInit(containerID: spec.containerID)
        } else {
            self = .exec(containerID: spec.containerID)
        }
    }

    public var containerID: String? {
        switch self {
        case .containerInit(let id), .exec(let id): id
        case .vmRoot: nil
        }
    }
}

/// Traduit un `ProcessSpec` en spec OCI pour `vminitd`.
/// Les conteneurs d'un pod partagent le réseau et l'IPC de la VM (I2) : seuls les
/// namespaces mount, uts, pid et cgroup leur sont propres.
public enum OciSpecBuilder {
    public static func capabilities(add: [String], drop: [String]) -> ContainerizationOCI.LinuxCapabilities {
        let defaults = Containerization.LinuxCapabilities.defaultOCICapabilities.toOCI()
        let normalize: (String) -> String = { name in
            let upper = name.uppercased()
            return upper.hasPrefix("CAP_") ? upper : "CAP_\(upper)"
        }
        let added = add.map(normalize)
        let dropped = Set(drop.map(normalize))
        let dropAll = dropped.contains("CAP_ALL")
        let apply: ([String]?) -> [String] = { base in
            var set = dropAll ? [] : (base ?? []).filter { !dropped.contains($0) }
            for name in added where name != "CAP_ALL" && !set.contains(name) {
                set.append(name)
            }
            return set
        }
        var result = defaults
        result.bounding = apply(defaults.bounding)
        result.effective = apply(defaults.effective)
        result.permitted = apply(defaults.permitted)
        result.inheritable = []
        result.ambient = []
        return result
    }

    public static func process(_ spec: Oasys_Vmd_V1_ProcessSpec) throws -> ContainerizationOCI.Process {
        guard !spec.args.isEmpty else {
            throw VmdError.invalidArgument("processus \(spec.processID) : args vide")
        }
        var env = spec.env
        if !env.contains(where: { $0.hasPrefix("PATH=") }) {
            env.append("PATH=\(LinuxProcessConfiguration.defaultPath)")
        }
        return ContainerizationOCI.Process(
            args: spec.args,
            cwd: spec.cwd.isEmpty ? "/" : spec.cwd,
            env: env,
            noNewPrivileges: spec.privileged ? false : spec.noNewPrivileges,
            capabilities: spec.privileged
                ? Containerization.LinuxCapabilities.allCapabilities.toOCI()
                : capabilities(add: spec.addCapabilities, drop: spec.dropCapabilities),
            user: ContainerizationOCI.User(
                uid: spec.user.uid,
                gid: spec.user.gid,
                additionalGids: spec.user.additionalGids,
                username: spec.user.username
            ),
            terminal: spec.terminal
        )
    }

    public static func build(_ spec: Oasys_Vmd_V1_ProcessSpec, role: ProcessRole) throws -> ContainerizationOCI.Spec {
        let process = try process(spec)
        switch role {
        case .vmRoot:
            return ContainerizationOCI.Spec(process: process)
        case .exec(let containerID):
            // vminitd n'utilise que `process` pour un exec (il rejoint le conteneur existant), mais
            // exige `linux` et résout l'utilisateur dans `<root>/etc/passwd` : la racine est celle du
            // conteneur visé.
            guard spec.rootfsTarget.hasPrefix("/") else {
                throw VmdError.invalidArgument("exec dans \(containerID) : rootfs_target du conteneur requis")
            }
            return ContainerizationOCI.Spec(
                process: process,
                root: ContainerizationOCI.Root(path: spec.rootfsTarget, readonly: false),
                linux: ContainerizationOCI.Linux()
            )
        case .containerInit(let containerID):
            guard spec.rootfsTarget.hasPrefix("/") else {
                throw VmdError.invalidArgument("conteneur \(containerID) : rootfs_target absolu requis (MountRootfs)")
            }
            var mounts = LinuxContainer.defaultMounts().map {
                ContainerizationOCI.Mount(type: $0.type, source: $0.source, destination: $0.destination, options: $0.options)
            }
            for mount in spec.mounts {
                guard mount.source.hasPrefix("/"), mount.destination.hasPrefix("/") else {
                    throw VmdError.invalidArgument("montage \(mount.source) -> \(mount.destination) : chemins absolus requis")
                }
                mounts.append(
                    ContainerizationOCI.Mount(
                        type: "none",
                        source: mount.source,
                        destination: mount.destination,
                        options: ["rbind", mount.readOnly ? "ro" : "rw"]
                    ))
            }
            var resources = ContainerizationOCI.LinuxResources()
            if spec.memoryLimitBytes > 0 {
                resources.memory = ContainerizationOCI.LinuxMemory(limit: Int64(spec.memoryLimitBytes))
            }
            if spec.cpuQuotaUs > 0 {
                resources.cpu = ContainerizationOCI.LinuxCPU(
                    quota: Int64(spec.cpuQuotaUs),
                    period: spec.cpuPeriodUs == 0 ? 100_000 : spec.cpuPeriodUs
                )
            }
            return ContainerizationOCI.Spec(
                process: process,
                hostname: spec.hostname,
                mounts: mounts,
                root: ContainerizationOCI.Root(path: spec.rootfsTarget, readonly: spec.readOnlyRootfs),
                linux: ContainerizationOCI.Linux(
                    resources: resources,
                    cgroupsPath: "/oasys/\(spec.vmID)/\(containerID)",
                    namespaces: [
                        LinuxNamespace(type: .cgroup),
                        LinuxNamespace(type: .mount),
                        LinuxNamespace(type: .pid),
                        LinuxNamespace(type: .uts),
                    ],
                    // Privilégié (ADR-008) : /proc et /sys entiers, la frontière est la pod-VM.
                    maskedPaths: spec.privileged ? [] : LinuxContainer.defaultMaskedPaths(),
                    readonlyPaths: spec.privileged ? [] : LinuxContainer.defaultReadonlyPaths()
                )
            )
        }
    }
}
