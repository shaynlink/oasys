import Containerization
import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2
import Synchronization
import Testing

@testable import OasysVmdCore

/// VM factice : le registre et le service sont testés sans Virtualization.framework.
final class FakeMachine: Machine {
    let started = Mutex(0)
    let stopped = Mutex(0)
    let alive = Mutex(true)
    let hostStateDirectory = FileManager.default.temporaryDirectory

    func start() async throws { started.withLock { $0 += 1 } }
    func stop(timeoutSeconds: UInt32) async throws { stopped.withLock { $0 += 1 } }
    func isAlive() async -> Bool { alive.withLock { $0 } }
    func dialAgent() async throws -> any VirtualMachineAgent {
        throw VmdError.failedPrecondition("pas d'agent dans les tests")
    }
    func listen(_ port: UInt32) throws -> VsockListener {
        throw VmdError.failedPrecondition("pas de vsock dans les tests")
    }
    func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
    var hostPid: Int32? { nil }
}

struct FakeFactory: MachineFactory {
    func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine { FakeMachine() }
}


func vmSpec(_ id: String, labels: [String: String] = [:]) -> Oasys_Vmd_V1_VmSpec {
    .with {
        $0.id = id
        $0.cpus = 1
        $0.memoryMib = 176
        $0.kernel = "/k/vmlinux"
        $0.initfs = "/k/initfs.ext4"
        $0.labels = labels
    }
}

@Suite struct VmRegistryTests {
    @Test func lifecycleIsIdempotent() async throws {
        let registry = VmRegistry(factory: FakeFactory())
        let spec = vmSpec("pod-a", labels: ["oasys.dev/cri": "true"])
        #expect(try await registry.create(spec).state == .created)
        #expect(try await registry.create(spec).state == .created)
        #expect(try await registry.start("pod-a").state == .running)
        #expect(try await registry.start("pod-a").state == .running)
        #expect(try await registry.stop("pod-a", timeoutSeconds: 1).state == .stopped)
        #expect(try await registry.stop("pod-a", timeoutSeconds: 1).state == .stopped)
        await #expect(throws: VmdError.self) { try await registry.start("pod-a") }
        _ = try await registry.delete("pod-a")
        #expect(try await registry.delete("pod-a").state == .unspecified)
        #expect(await registry.list(selector: [:]).isEmpty)
    }

    @Test func conflictingSpecIsRejected() async throws {
        let registry = VmRegistry(factory: FakeFactory())
        _ = try await registry.create(vmSpec("pod-b"))
        var other = vmSpec("pod-b")
        other.cpus = 2
        await #expect(throws: VmdError.alreadyExists(kind: "vm", id: "pod-b")) { try await registry.create(other) }
    }

    @Test func listFiltersByLabels() async throws {
        let registry = VmRegistry(factory: FakeFactory())
        _ = try await registry.create(vmSpec("a", labels: ["oasys.dev/cri": "true"]))
        _ = try await registry.create(vmSpec("b", labels: ["oasys.dev/cri": "false"]))
        _ = try await registry.create(vmSpec("c"))
        #expect(await registry.list(selector: ["oasys.dev/cri": "true"]).map(\.spec.id) == ["a"])
        #expect(await registry.list(selector: [:]).map(\.spec.id) == ["a", "b", "c"])
    }

    @Test func invalidSpecsAreRejected() async {
        let registry = VmRegistry(factory: FakeFactory())
        await #expect(throws: VmdError.self) { try await registry.create(vmSpec("bad id")) }
        var tiny = vmSpec("tiny")
        tiny.memoryMib = 16
        await #expect(throws: VmdError.self) { try await registry.create(tiny) }
        var dup = vmSpec("dup")
        dup.disks = [.with { $0.id = "app"; $0.hostPath = "/a" }, .with { $0.id = "app"; $0.hostPath = "/b" }]
        await #expect(throws: VmdError.self) { try await registry.create(dup) }
    }

    @Test func processOperationsNeedARunningVm() async throws {
        let registry = VmRegistry(factory: FakeFactory())
        _ = try await registry.create(vmSpec("idle"))
        await #expect(throws: VmdError.self) { try await registry.runningMachine("idle") }
        await #expect(throws: VmdError.notFound(kind: "vm", id: "ghost")) { try await registry.runningMachine("ghost") }
    }
}

extension VmRegistryTests {
    /// Une VM arrêtée par l'hyperviseur (hibernation de l'hôte…) n'est plus annoncée « running ».
    @Test func vmStoppedByTheHypervisorIsReportedStopped() async throws {
        let machine = FakeMachine()
        struct Single: MachineFactory {
            let machine: FakeMachine
            func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine { machine }
        }
        let registry = VmRegistry(factory: Single(machine: machine))
        _ = try await registry.create(vmSpec("cp"))
        _ = try await registry.start("cp")
        machine.alive.withLock { $0 = false }

        #expect(await registry.list(selector: [:]).map(\.state) == [.stopped])
        await #expect(throws: VmdError.self) { try await registry.runningMachine("cp") }
        _ = try await registry.delete("cp")
        #expect(machine.stopped.withLock { $0 } == 0)
        #expect(await registry.list(selector: [:]).isEmpty)
    }
}

@Suite struct VersionTests {
    /// Serveur gRPC réel sur un socket Unix temporaire, interrogé par le client généré.
    @Test func versionAndListOverUnixSocket() async throws {
        let socket = "/tmp/oasys-vmd-test-\(UUID().uuidString.prefix(8)).sock"
        let service = VmdService(registry: VmRegistry(factory: FakeFactory()))
        let server = GRPCServer(
            transport: .http2NIOPosix(address: .unixDomainSocket(path: socket), transportSecurity: .plaintext),
            services: [service]
        )
        try await withThrowingDiscardingTaskGroup { group in
            group.addTask { try await server.serve() }
            _ = try await server.listeningAddress
            try await withGRPCClient(
                transport: .http2NIOPosix(target: .unixDomainSocket(path: socket), transportSecurity: .plaintext)
            ) { client in
                let vmd = Oasys_Vmd_V1_Vmd.Client(wrapping: client)
                let version = try await vmd.version(Oasys_Vmd_V1_VersionRequest())
                #expect(version.vmdVersion == VmdVersion.daemon)
                #expect(version.containerizationVersion == "0.59.0")
                #expect(!version.macosVersion.isEmpty)
                _ = try await vmd.createVm(vmSpec("pod-x", labels: ["oasys.dev/cri": "true"]))
                let listed = try await vmd.listVms(.with { $0.labelSelector = ["oasys.dev/cri": "true"] })
                #expect(listed.vms.map(\.spec.id) == ["pod-x"])
                await #expect(throws: RPCError.self) {
                    try await vmd.spawn(.with { $0.vmID = "pod-x"; $0.processID = "p"; $0.args = ["/bin/true"] })
                }
            }
            server.beginGracefulShutdown()
        }
        try? FileManager.default.removeItem(atPath: socket)
    }
}

@Suite struct LabelTests {
    @Test func emptySelectorMatchesEverything() {
        #expect(labelsMatch(["a": "1"], selector: [:]))
        #expect(labelsMatch(["a": "1", "b": "2"], selector: ["a": "1"]))
        #expect(!labelsMatch(["a": "1"], selector: ["a": "2"]))
        #expect(!labelsMatch([:], selector: ["a": "1"]))
    }

    @Test func identifiersAreValidated() throws {
        try validateIdentifier("abc-123_x.y", kind: "vm")
        #expect(throws: VmdError.self) { try validateIdentifier("", kind: "vm") }
        #expect(throws: VmdError.self) { try validateIdentifier("a/b", kind: "vm") }
    }
}
