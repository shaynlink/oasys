import Testing

@testable import OasysVmdCore

@Suite struct TmpfsPlanTests {
    @Test func memoryEmptyDirBecomesATmpfsOnTheScratchDisk() throws {
        let mount = try TmpfsPlan.mount(.with { $0.path = "/empty-dir/shm"; $0.sizeBytes = 64 << 20 }, under: "/run/oasys/scratch")
        #expect(mount.type == "tmpfs")
        #expect(mount.destination == "/run/oasys/scratch/empty-dir/shm")
        #expect(mount.options == ["nosuid", "nodev", "mode=0777", "size=67108864"])
        let unbounded = try TmpfsPlan.mount(.with { $0.path = "/empty-dir/cache" }, under: "/run/oasys/scratch/")
        #expect(unbounded.destination == "/run/oasys/scratch/empty-dir/cache")
        #expect(!unbounded.options.contains { $0.hasPrefix("size=") })
    }

    @Test func pathsLeavingTheDiskAreRejected() {
        for path in ["empty-dir/shm", "/", "/empty-dir/../etc", "/empty-dir/./x", "/a//b"] {
            #expect(throws: VmdError.self) { try TmpfsPlan.mount(.with { $0.path = path }, under: "/run/oasys/scratch") }
        }
    }
}
