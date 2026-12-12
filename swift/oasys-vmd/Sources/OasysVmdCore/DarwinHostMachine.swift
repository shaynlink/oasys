import Containerization
import Darwin
import Foundation
import Logging
import Synchronization

/// Runtime Darwin sans VM (ADR-012) : `oasys-guest-agent` lancé sur l'hôte, à l'écoute d'un
/// socket Unix, confine les processus du conteneur dans sa racine. Réseau de l'hôte.
public struct DarwinHostMachineFactory: MachineFactory {
    public let stateDirectory: URL
    /// Binaire `oasys-guest-agent` de l'hôte ; `nil` = runtime Darwin indisponible.
    public let agentBinary: String?
    public let logger: Logger

    public init(stateDirectory: URL, agentBinary: String?, logger: Logger) {
        self.stateDirectory = stateDirectory
        self.agentBinary = agentBinary
        self.logger = logger
    }

    /// Cherche `oasys-guest-agent` à côté de vmd, puis dans le PATH.
    public static func locateAgent(executable: String = CommandLine.arguments[0]) -> String? {
        let sibling = URL(fileURLWithPath: executable).deletingLastPathComponent()
            .appendingPathComponent("oasys-guest-agent").path
        let candidates = [sibling] + QemuInstall.defaultSearchPath.map { "\($0)/oasys-guest-agent" }
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// ACL héritée donnant à l'utilisateur dédié l'écriture dans la racine du conteneur (clone
    /// APFS appartenant à l'utilisateur de vmd), sans élargir les droits POSIX.
    public static func rootACL(user: String) -> String {
        "user:\(user) allow list,add_file,search,add_subdirectory,delete_child,readattr,writeattr,"
            + "readextattr,writeextattr,readsecurity,read,write,append,execute,delete,"
            + "file_inherit,directory_inherit"
    }

    static func grantRoot(_ root: String, to user: String) throws {
        let chmod = Process()
        chmod.executableURL = URL(fileURLWithPath: "/bin/chmod")
        chmod.arguments = ["-R", "+a", rootACL(user: user), root]
        try chmod.run()
        chmod.waitUntilExit()
        guard chmod.terminationStatus == 0 else {
            throw VmdError.failedPrecondition(
                "runtime Darwin : ACL de \(user) sur \(root) refusée (utilisateur inexistant ?)")
        }
    }

    public func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        guard case .darwin(let host) = spec.boot else {
            throw VmdError.invalidArgument("vm \(spec.id) : boot.darwin requis pour le runtime Darwin")
        }
        guard let agentBinary else {
            throw VmdError.failedPrecondition("runtime Darwin : oasys-guest-agent introuvable (--guest-agent)")
        }
        var isDirectory: ObjCBool = false
        guard host.root.hasPrefix("/"), FileManager.default.fileExists(atPath: host.root, isDirectory: &isDirectory),
            isDirectory.boolValue
        else {
            throw VmdError.notFound(kind: "racine Darwin", id: host.root)
        }
        if !host.runAs.isEmpty {
            try Self.grantRoot(host.root, to: host.runAs)
        }
        let state = stateDirectory.appendingPathComponent("vms/\(spec.id)")
        try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
        return DarwinHostMachine(
            spec: spec,
            arguments: DarwinHostMachine.arguments(host: host, socket: DarwinHostMachine.socketPath()),
            agentBinary: agentBinary,
            hostStateDirectory: state,
            logger: logger)
    }
}

public final class DarwinHostMachine: Machine {
    public let spec: Oasys_Vmd_V1_VmSpec
    public let hostStateDirectory: URL
    let arguments: [String]
    private let agentBinary: String
    private let logger: Logger
    private let agent = Mutex<Process?>(nil)

    init(spec: Oasys_Vmd_V1_VmSpec, arguments: [String], agentBinary: String, hostStateDirectory: URL, logger: Logger) {
        self.spec = spec
        self.arguments = arguments
        self.agentBinary = agentBinary
        self.hostStateDirectory = hostStateDirectory
        self.logger = logger
    }

    static func socketPath() -> String {
        NSTemporaryDirectory() + "oasys-darwin-\(UUID().uuidString.prefix(8).lowercased()).sock"
    }

    /// Ligne de commande de l'agent hôte.
    public static func arguments(host: Oasys_Vmd_V1_DarwinHost, socket: String) -> [String] {
        var arguments = ["--unix", socket, "--root", host.root]
        if host.sandbox { arguments.append("--sandbox") }
        if !host.runAs.isEmpty { arguments += ["--run-as", host.runAs] }
        return arguments
    }

    public var guestOS: Oasys_Vmd_V1_GuestOs { .darwin }
    public var hostPid: Int32? { agent.withLock { $0?.processIdentifier } }

    public func isAlive() async -> Bool { agent.withLock { $0?.isRunning ?? false } }

    public func start() async throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: agentBinary)
        process.arguments = arguments
        let log = hostStateDirectory.appendingPathComponent("agent.log")
        FileManager.default.createFile(atPath: log.path, contents: nil)
        let output = try FileHandle(forWritingTo: log)
        process.standardOutput = output
        process.standardError = output
        try process.run()
        agent.withLock { $0 = process }
        let info = try await GuestAgentClient.waitReady(try guestAgentEndpoint(), timeout: .seconds(30))
        logger.info("runtime Darwin prêt", metadata: ["vm": "\(spec.id)", "os": "\(info.osVersion)"])
    }

    /// SIGTERM à l'agent, qui arrête ses processus (SIGKILL au-delà de 10 s), puis SIGKILL.
    public func stop(timeoutSeconds: UInt32) async throws {
        guard let process = agent.withLock({ state -> Process? in
            defer { state = nil }
            return state
        }), process.isRunning else { return }
        process.terminate()
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(Int(max(timeoutSeconds, 12))))
        while process.isRunning, clock.now < deadline {
            try await Task.sleep(for: .milliseconds(100))
        }
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }

    public func guestAgentEndpoint() throws -> GuestAgentEndpoint {
        guard let index = arguments.firstIndex(of: "--unix"), index + 1 < arguments.count else {
            throw VmdError.backend("runtime Darwin sans socket")
        }
        return .unixSocket(path: arguments[index + 1])
    }

    public func dialAgent() async throws -> any VirtualMachineAgent {
        throw VmdError.unsupported("vminitd sur le runtime Darwin")
    }

    public func listen(_ port: UInt32) throws -> VsockListener {
        throw VmdError.unsupported("vsock sur le runtime Darwin")
    }

    public func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
}
