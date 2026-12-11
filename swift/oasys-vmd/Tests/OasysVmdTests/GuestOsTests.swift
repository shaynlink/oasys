import Containerization
import Foundation
import GRPCCore
import SwiftASN1
import Testing
import X509

@testable import OasysVmdCore

/// VM factice : le registre est testé sans Virtualization.framework.
final class GuestFakeMachine: Machine {
    let spec: Oasys_Vmd_V1_VmSpec
    let hostStateDirectory = FileManager.default.temporaryDirectory

    init(spec: Oasys_Vmd_V1_VmSpec) { self.spec = spec }

    var guestOS: Oasys_Vmd_V1_GuestOs { spec.guestOs }
    var hostPid: Int32? { nil }
    func start() async throws {}
    func stop(timeoutSeconds: UInt32) async throws {}
    func isAlive() async -> Bool { true }
    func dialAgent() async throws -> any VirtualMachineAgent { throw VmdError.unsupported("factice") }
    func listen(_ port: UInt32) throws -> VsockListener { throw VmdError.unsupported("factice") }
    func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
    func guestAgentEndpoint() throws -> GuestAgentEndpoint { .unixSocket(path: "/nonexistent") }
}

struct GuestFakeFactory: MachineFactory {
    let os: Oasys_Vmd_V1_GuestOs
    func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        guard spec.guestOs == os else { throw VmdError.backend("mauvaise fabrique pour \(spec.guestOs)") }
        return GuestFakeMachine(spec: spec)
    }
}

@Suite struct GuestOsTests {
    let registry = VmRegistry(
        factory: GuestMachineFactory(
            linux: GuestFakeFactory(os: .linux), macos: GuestFakeFactory(os: .macos),
            windows: GuestFakeFactory(os: .windows), darwin: GuestFakeFactory(os: .darwin)))

    func macos(_ id: String) -> Oasys_Vmd_V1_VmSpec {
        .with {
            $0.id = id
            $0.cpus = 4
            $0.memoryMib = 8192
            $0.guestOs = .macos
            $0.macos = .with {
                $0.disk = "/d/disk.img"
                $0.nvram = "/d/nvram.bin"
                $0.hardwareModel = "AAAA"
            }
        }
    }

    @Test func factoriesFollowGuestOs() async throws {
        let windows = Oasys_Vmd_V1_VmSpec.with {
            $0.id = "win-0"
            $0.cpus = 4
            $0.memoryMib = 4096
            $0.guestOs = .windows
            $0.uefi = .with { $0.disk = "/d/win.img" }
        }
        #expect(try await registry.create(windows).spec.guestOs == .windows)
        #expect(try await registry.create(macos("mac-0")).spec.guestOs == .macos)
        let linux = Oasys_Vmd_V1_VmSpec.with {
            $0.id = "lin-0"
            $0.cpus = 1
            $0.memoryMib = 128
            $0.kernel = "/k"
            $0.initfs = "/i"
        }
        #expect(try await registry.create(linux).spec.guestOs == .linux)
    }

    @Test func macOSLicenceAllowsTwoConcurrentVms() async throws {
        _ = try await registry.create(macos("mac-0"))
        _ = try await registry.create(macos("mac-1"))
        _ = try await registry.create(macos("mac-1"))  // idempotent
        await #expect(throws: VmdError.self) { try await registry.create(macos("mac-2")) }
        _ = try await registry.delete("mac-0")
        _ = try await registry.create(macos("mac-2"))
    }

    @Test func bootMustMatchGuestOsAndDisplayIsReserved() async {
        var wrongBoot = macos("mac-x")
        wrongBoot.uefi = .with { $0.disk = "/d" }
        await #expect(throws: VmdError.self) { try await registry.create(wrongBoot) }
        var display = macos("mac-y")
        display.display = .with { $0.kind = .displayVnc }
        await #expect(throws: VmdError.unsupported("affichage graphique displayVnc (ADR-011 : seul DISPLAY_NONE)")) {
            try await registry.create(display)
        }
        var disks = macos("mac-z")
        disks.disks = [.with { $0.id = "data"; $0.hostPath = "/x" }]
        await #expect(throws: VmdError.self) { try await registry.create(disks) }
    }

    @Test func darwinRuntimeHasNoVmAndUsesTheHostNetwork() async throws {
        var darwin = Oasys_Vmd_V1_VmSpec.with {
            $0.id = "darwin-0"
            $0.cpus = 2
            $0.memoryMib = 2048
            $0.guestOs = .darwin
            $0.darwin = .with {
                $0.root = "/s/rootfs"
                $0.sandbox = true
                $0.runAs = "_oasysdarwin"
            }
        }
        #expect(try await registry.create(darwin).spec.guestOs == .darwin)
        darwin.id = "darwin-1"
        darwin.nics = [.with { $0.addressCidr = "10.244.0.5/16" }]
        await #expect(throws: VmdError.self) { try await registry.create(darwin) }
        let arguments = DarwinHostMachine.arguments(host: darwin.darwin, socket: "/tmp/a.sock")
        #expect(arguments == ["--unix", "/tmp/a.sock", "--root", "/s/rootfs", "--sandbox", "--run-as", "_oasysdarwin"])
    }

    @Test func darwinRootIsGrantedToTheDedicatedUser() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("oasys-acl-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("bin"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try DarwinHostMachineFactory.grantRoot(root.path, to: NSUserName())
        let ls = Process()
        let pipe = Pipe()
        ls.executableURL = URL(fileURLWithPath: "/bin/ls")
        ls.arguments = ["-led", root.appendingPathComponent("bin").path]
        ls.standardOutput = pipe
        try ls.run()
        ls.waitUntilExit()
        let listing = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(listing.contains("user:\(NSUserName()) allow"))
        #expect(listing.contains("directory_inherit"))
        #expect(throws: VmdError.self) {
            try DarwinHostMachineFactory.grantRoot(root.path, to: "oasys-utilisateur-inexistant")
        }
    }

    @Test func foreignProcessesAreTheWholeVm() throws {
        let spec = Oasys_Vmd_V1_ProcessSpec.with {
            $0.processID = "runner"
            $0.args = ["/bin/zsh", "-lc", "sw_vers"]
            $0.env = ["CI=1"]
            $0.user = .with { $0.username = "admin" }
        }
        let guest = try GuestAgentClient.processSpec(spec)
        #expect(guest.args == spec.args && guest.user.username == "admin" && guest.env == ["CI=1"])
        var mounted = spec
        mounted.mounts = [.with { $0.source = "/a"; $0.destination = "/b" }]
        #expect(throws: VmdError.self) { try GuestAgentClient.processSpec(mounted) }
    }

    @Test func qemuFramesAreLengthPrefixed() throws {
        var framer = StreamFramer(maxFrame: 1514)
        let first = StreamFramer.encode([1, 2, 3])
        let second = StreamFramer.encode([UInt8](repeating: 9, count: 300))
        let stream = first + second
        #expect(try framer.push(stream.prefix(5)).isEmpty)
        let frames = try framer.push(stream.dropFirst(5))
        #expect(frames == [[1, 2, 3], [UInt8](repeating: 9, count: 300)])
        #expect(first == [0, 0, 0, 3, 1, 2, 3])
        #expect(throws: VmdError.self) { try framer.push([0, 1, 0, 0]) }
    }

    @Test func qemuCommandLineIsHeadlessHvf() throws {
        let spec = Oasys_Vmd_V1_VmSpec.with {
            $0.id = "win-0"
            $0.cpus = 4
            $0.memoryMib = 6144
            $0.hostname = "runner-0"
            $0.dnsServers = ["10.96.0.10"]
            $0.nics = [.with { $0.addressCidr = "10.244.0.9/16"; $0.gateway = "10.244.0.1" }]
        }
        let boot = Oasys_Vmd_V1_UefiBoot.with { $0.disk = "/d/win.img" }
        let install = QemuInstall(binary: "/q", firmwareCode: "/fw/code.fd", swtpm: "/s")
        let layout = QemuLayout(state: URL(fileURLWithPath: "/st"), socketPrefix: "/tmp/oasys-x")
        let args = QemuArguments.build(
            spec: spec, boot: boot, install: install, layout: layout, firmwareVars: "/st/vars.fd",
            macAddress: "02:00:00:00:00:09", tpm: true)
        let joined = args.joined(separator: " ")
        #expect(joined.contains("-accel hvf"))
        #expect(joined.contains("-display none"))
        #expect(joined.contains("-netdev stream,id=net0,server=off,addr.type=unix,addr.path=/tmp/oasys-x-net.sock"))
        #expect(joined.contains("virtio-net-pci,netdev=net0,mac=02:00:00:00:00:09"))
        #expect(joined.contains("tpm-tis-device"))
        #expect(!joined.contains("id=extra"))
        #expect(GuestBootstrap.networkConf(spec)
            == "address=10.244.0.9/16\ngateway=10.244.0.1\ndns=10.96.0.10\nhostname=runner-0\n")
        #expect(try GuestBootstrap.podAddress(spec) == "10.244.0.9")
    }

    @Test func agentCertificatesCarryThePodAddress() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let pki = try AgentPki.loadOrCreate(directory: root.appendingPathComponent("pki"))
        let again = try AgentPki.loadOrCreate(directory: pki.directory)
        let first = try String(contentsOfFile: pki.caCertificatePath, encoding: .utf8)
        let second = try String(contentsOfFile: again.caCertificatePath, encoding: .utf8)
        #expect(first == second)
        let output = root.appendingPathComponent("vm/oasys")
        try pki.issueAgent(address: "10.244.0.9", into: output)
        let agent = try Certificate(
            pemEncoded: String(contentsOf: output.appendingPathComponent("agent.crt"), encoding: .utf8))
        let ca = try Certificate(pemEncoded: String(contentsOfFile: pki.caCertificatePath, encoding: .utf8))
        #expect(agent.issuer == ca.subject)
        let names = try agent.extensions.subjectAlternativeNames
        #expect(names?.contains(.ipAddress(ASN1OctetString(contentBytes: [10, 244, 0, 9]))) == true)
        #expect(FileManager.default.fileExists(atPath: output.appendingPathComponent("ca.crt").path))
        #expect(throws: VmdError.self) { try pki.issueAgent(address: "runner.local", into: root) }
    }

    @Test func dataDisksSkipResolvConf() {
        #expect(GuestPaths.isDataDisk(containerID: GuestPaths.scratchID))
        #expect(GuestPaths.isDataDisk(containerID: "oasys-data-kine"))
        #expect(!GuestPaths.isDataDisk(containerID: "main"))
    }

    @Test func boundedOperationsTimeOut() async throws {
        try await ContainerizationMachine.bounded(seconds: 1) {}
        await #expect(throws: VmdError.deadlineExceeded("1 s")) {
            try await ContainerizationMachine.bounded(seconds: 1) {
                try await Task.sleep(for: .seconds(30))
            }
        }
    }

    @Test func forwardedRpcErrorsDropForeignMetadata() {
        let foreign = RPCError(
            code: .notFound,
            message: "process exec-1 introuvable",
            metadata: [":status": "200", "content-type": "application/grpc"])
        let forwarded = VmdError.rpc(foreign)
        #expect(forwarded.code == .notFound)
        #expect(forwarded.message == "process exec-1 introuvable")
        #expect(forwarded.metadata.isEmpty)
    }
}
