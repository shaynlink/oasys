import ContainerizationOCI
import Testing

@testable import OasysVmdCore

@Suite struct OciSpecTests {
    func spec(container: String, process: String) -> Oasys_Vmd_V1_ProcessSpec {
        .with {
            $0.vmID = "pod-1"
            $0.containerID = container
            $0.processID = process
            $0.args = ["/bin/sh", "-c", "sleep 1"]
            $0.rootfsTarget = "/run/oasys/containers/app/rootfs"
            $0.hostname = "web-0"
            $0.mounts = [
                .with {
                    $0.source = "/var/lib/kubelet/pods/uid/volumes/kubernetes.io~configmap/cfg"
                    $0.destination = "/etc/app"
                    $0.readOnly = true
                }
            ]
            $0.memoryLimitBytes = 256 * 1024 * 1024
            $0.cpuQuotaUs = 50_000
        }
    }

    @Test func rolesFollowIdentifiers() {
        #expect(ProcessRole(spec(container: "app", process: "app")) == .containerInit(containerID: "app"))
        #expect(ProcessRole(spec(container: "app", process: "exec-1")) == .exec(containerID: "app"))
        #expect(ProcessRole(spec(container: "", process: "nft")) == .vmRoot)
    }

    @Test func containerSharesNetworkAndIpcWithThePod() throws {
        let oci = try OciSpecBuilder.build(spec(container: "app", process: "app"), role: .containerInit(containerID: "app"))
        let namespaces = Set(oci.linux?.namespaces.map(\.type) ?? [])
        #expect(namespaces == [.cgroup, .mount, .pid, .uts])
        #expect(oci.root?.path == "/run/oasys/containers/app/rootfs")
        #expect(oci.hostname == "web-0")
        #expect(oci.linux?.cgroupsPath == "/oasys/pod-1/app")
        let memoryLimit = oci.linux?.resources?.memory?.limit
        #expect(memoryLimit == Int64(256 * 1024 * 1024), "limite: \(String(describing: memoryLimit)) resources: \(String(describing: oci.linux?.resources))")
        #expect(oci.linux?.resources?.cpu?.period == 100_000)
        let volume = oci.mounts.first { $0.destination == "/etc/app" }
        #expect(volume?.options == ["rbind", "ro"])
        #expect(oci.process?.env.contains { $0.hasPrefix("PATH=") } == true)
    }

    @Test func capabilitiesHonourAddAndDrop() {
        let caps = OciSpecBuilder.capabilities(add: ["NET_ADMIN"], drop: ["chown"])
        #expect(caps.bounding?.contains("CAP_NET_ADMIN") == true)
        #expect(caps.bounding?.contains("CAP_CHOWN") == false)
        let none = OciSpecBuilder.capabilities(add: [], drop: ["ALL"])
        #expect(none.effective?.isEmpty == true)
    }

    @Test func privilegedContainersOwnTheirVm() throws {
        var privileged = spec(container: "dind", process: "dind")
        privileged.privileged = true
        privileged.noNewPrivileges = true
        let oci = try OciSpecBuilder.build(privileged, role: .containerInit(containerID: "dind"))
        #expect(oci.process?.capabilities?.bounding?.contains("CAP_SYS_ADMIN") == true)
        #expect(oci.process?.noNewPrivileges == false)
        #expect(oci.linux?.maskedPaths.isEmpty == true)
        #expect(oci.linux?.readonlyPaths.isEmpty == true)
        let regular = try OciSpecBuilder.build(spec(container: "app", process: "app"), role: .containerInit(containerID: "app"))
        #expect(regular.process?.capabilities?.bounding?.contains("CAP_SYS_ADMIN") == false)
        #expect(regular.linux?.maskedPaths.isEmpty == false)
    }

    @Test func initProcessNeedsAMountedRootfs() {
        var missing = spec(container: "app", process: "app")
        missing.rootfsTarget = ""
        #expect(throws: VmdError.self) {
            try OciSpecBuilder.build(missing, role: .containerInit(containerID: "app"))
        }
    }

    @Test func execSpecsCarryTheContainerRootAndALinuxSection() throws {
        let exec = try OciSpecBuilder.build(
            spec(container: "app", process: "exec-1"), role: .exec(containerID: "app"))
        #expect(exec.linux != nil)
        #expect(exec.root?.path == spec(container: "app", process: "exec-1").rootfsTarget)
        var rootless = spec(container: "app", process: "exec-1")
        rootless.rootfsTarget = ""
        #expect(throws: VmdError.self) {
            try OciSpecBuilder.build(rootless, role: .exec(containerID: "app"))
        }
    }

    @Test func emptyArgsAreRejected() {
        var empty = spec(container: "app", process: "exec-1")
        empty.args = []
        #expect(throws: VmdError.self) { try OciSpecBuilder.process(empty) }
    }
}
