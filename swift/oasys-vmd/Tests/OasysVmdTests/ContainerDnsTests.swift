import Containerization
import ContainerizationExtras
import ContainerizationOCI
import Foundation
import GRPCCore
import Synchronization
import Testing

@testable import OasysVmdCore

/// Agent dont le système de fichiers est un dossier temporaire : `configureDNS` y écrit comme
/// vminitd (écriture atomique de Foundation) et les montages bind sont suivis à la lecture.
final class DirectoryAgent: VirtualMachineAgent {
    let root: URL
    private let binds = Mutex<[String: String]>([:])

    /// Réactions de la VM à un umount et à un signal, pour les tests d'arrêt.
    let onUmount: (@Sendable (String) -> Void)?
    let onKill: (@Sendable (Int32, Int32) -> Void)?

    init(
        root: URL, onUmount: (@Sendable (String) -> Void)? = nil, onKill: (@Sendable (Int32, Int32) -> Void)? = nil
    ) {
        self.root = root
        self.onUmount = onUmount
        self.onKill = onKill
    }

    /// Fichier que voit un processus à `path`, montages bind compris.
    func visible(_ path: String) -> URL {
        root.appendingPathComponent(binds.withLock { $0[path] } ?? path)
    }

    func mount(_ mount: ContainerizationOCI.Mount) async throws {
        guard mount.options.contains("bind") else { return }
        guard FileManager.default.fileExists(atPath: root.appendingPathComponent(mount.source).path) else {
            throw VmdError.notFound(kind: "source de montage", id: mount.source)
        }
        binds.withLock { $0[mount.destination] = mount.source }
    }

    func mkdir(path: String, all: Bool, perms: UInt32) async throws {
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent(path), withIntermediateDirectories: all)
    }

    func configureDNS(config: DNS, location: String) async throws {
        let etc = root.appendingPathComponent(location).appendingPathComponent("etc")
        try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)
        try config.resolvConf.write(
            toFile: etc.appendingPathComponent("resolv.conf").path, atomically: true, encoding: .utf8)
    }

    func close() async throws {}

    private func unused() -> VmdError { .unsupported("hors du périmètre de la doublure") }
    func standardSetup() async throws { throw unused() }
    func filesystemOperation(operation: FilesystemOperation, path: String, containerID: String?) async throws {
        throw unused()
    }
    func getenv(key: String) async throws -> String { throw unused() }
    func setenv(key: String, value: String) async throws { throw unused() }
    func umount(path: String, flags: Int32) async throws {
        guard let onUmount else { throw unused() }
        onUmount(path)
    }
    func kill(pid: Int32, signal: Int32) async throws -> Int32 {
        guard let onKill else { throw unused() }
        onKill(pid, signal)
        return 0
    }
    func createProcess(
        id: String, containerID: String?, stdinPort: UInt32?, stdoutPort: UInt32?, stderrPort: UInt32?,
        ociRuntimePath: String?, configuration: ContainerizationOCI.Spec, options: Data?
    ) async throws { throw unused() }
    func startProcess(id: String, containerID: String?) async throws -> Int32 { throw unused() }
    func signalProcess(id: String, containerID: String?, signal: Int32) async throws { throw unused() }
    func resizeProcess(id: String, containerID: String?, columns: UInt32, rows: UInt32) async throws { throw unused() }
    func waitProcess(id: String, containerID: String?, timeoutInSeconds: Int64?) async throws -> Containerization.ExitStatus {
        throw unused()
    }
    func deleteProcess(id: String, containerID: String?) async throws { throw unused() }
    func up(name: String, mtu: UInt32?) async throws { throw unused() }
    func down(name: String) async throws { throw unused() }
    func addressAdd(name: String, address: InterfaceAddress) async throws { throw unused() }
    func routeAddLink(name: String, route: LinkRoute) async throws { throw unused() }
    func routeAddDefault(name: String, route: DefaultRoute) async throws { throw unused() }
}

/// VM Linux dont l'agent est un `DirectoryAgent` et dont tout disque est attaché.
private struct DirectoryMachine: Machine {
    let agent: DirectoryAgent
    var hostPid: Int32? { nil }
    var hostStateDirectory: URL { agent.root }

    func start() async throws {}
    func stop(timeoutSeconds: UInt32) async throws {}
    func isAlive() async -> Bool { true }
    func dialAgent() async throws -> any VirtualMachineAgent { agent }
    func listen(_ port: UInt32) throws -> VsockListener { throw VmdError.unsupported("factice") }
    func attachedDisk(_ id: String) -> AttachedFilesystem? {
        try? AttachedFilesystem(
            mount: .any(type: "ext4", source: "/dev/vdb", destination: GuestPaths.disk(id)),
            allocator: Character.blockDeviceTagAllocator())
    }
}

private struct DirectoryMachineFactory: MachineFactory {
    let agent: DirectoryAgent
    func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine { DirectoryMachine(agent: agent) }
}

@Suite struct ContainerDnsTests {
    static let rootfs = "/run/oasys/containers/app"

    /// Monte le rootfs d'un conteneur dont l'image a été préparée par `image` (reçoit son `/etc`).
    private func mountRootfs(image: (URL) throws -> Void) async throws -> DirectoryAgent {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("dns-\(UUID().uuidString)")
        let etc = root.appendingPathComponent(Self.rootfs).appendingPathComponent("etc")
        try FileManager.default.createDirectory(at: etc, withIntermediateDirectories: true)
        try image(etc)
        let agent = DirectoryAgent(root: root)
        let registry = VmRegistry(factory: DirectoryMachineFactory(agent: agent))
        var spec = vmSpec("pod")
        spec.dnsServers = ["10.96.0.10"]
        spec.dnsSearch = ["default.svc.cluster.local"]
        _ = try await registry.create(spec)
        _ = try await registry.start("pod")
        let request = Oasys_Vmd_V1_MountRootfsRequest.with {
            $0.vmID = "pod"
            $0.containerID = "app"
            $0.diskID = "app"
            $0.target = Self.rootfs
        }
        _ = try await withServerContextRPCCancellationHandle { cancellation in
            try await VmdService(registry: registry).mountRootfs(
                request: request,
                context: ServerContext(
                    descriptor: Oasys_Vmd_V1_Vmd.Method.MountRootfs.descriptor,
                    remotePeer: "test", localPeer: "test", cancellation: cancellation))
        }
        return agent
    }

    private func expectReadableByEveryone(_ agent: DirectoryAgent) throws {
        let file = agent.visible("\(Self.rootfs)/etc/resolv.conf")
        let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
        #expect(attributes[.type] as? FileAttributeType == .typeRegular)
        #expect(attributes[.posixPermissions] as? Int == 0o644)
        let text = try String(contentsOf: file, encoding: .utf8)
        #expect(text.contains("nameserver 10.96.0.10"))
        #expect(text.contains("search default.svc.cluster.local"))
        let etc = try FileManager.default.attributesOfItem(atPath: file.deletingLastPathComponent().path)
        #expect(etc[.posixPermissions] as? Int == 0o755)
    }

    /// `curlimages/curl:8.11.1` : une couche contient un `/etc/resolv.conf` vide en 0700.
    @Test func privateResolvConfFromTheImageIsReadableByNonRoot() async throws {
        let agent = try await mountRootfs { etc in
            #expect(
                FileManager.default.createFile(
                    atPath: etc.appendingPathComponent("resolv.conf").path, contents: Data(),
                    attributes: [.posixPermissions: 0o700]))
        }
        defer { try? FileManager.default.removeItem(at: agent.root) }
        try expectReadableByEveryone(agent)
    }

    @Test func imageWithoutResolvConfGetsAReadableOne() async throws {
        let agent = try await mountRootfs { _ in }
        defer { try? FileManager.default.removeItem(at: agent.root) }
        try expectReadableByEveryone(agent)
    }

    /// Lien systemd-resolved : la cible du montage doit être un fichier ordinaire du rootfs.
    @Test func symbolicLinkFromTheImageIsReplaced() async throws {
        let agent = try await mountRootfs { etc in
            try FileManager.default.createSymbolicLink(
                atPath: etc.appendingPathComponent("resolv.conf").path,
                withDestinationPath: "/run/systemd/resolve/stub-resolv.conf")
        }
        defer { try? FileManager.default.removeItem(at: agent.root) }
        try expectReadableByEveryone(agent)
        let target = agent.root.appendingPathComponent("\(Self.rootfs)/etc/resolv.conf")
        let attributes = try FileManager.default.attributesOfItem(atPath: target.path)
        #expect(attributes[.type] as? FileAttributeType == .typeRegular)
    }
}
