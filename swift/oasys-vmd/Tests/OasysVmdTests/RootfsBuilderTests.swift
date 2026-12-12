import ContainerizationEXT4
import ContainerizationOCI
import Foundation
import SystemPackage
import Testing

@testable import OasysVmdCore

@Suite struct RootfsBuilderTests {
    @Test func mediaTypesMapToCompression() throws {
        #expect(try RootfsBuilder.compression(for: MediaTypes.imageLayerGzip) == .gzip)
        #expect(try RootfsBuilder.compression(for: MediaTypes.dockerImageLayerGzip) == .gzip)
        #expect(try RootfsBuilder.compression(for: MediaTypes.imageLayerZstd) == .zstd)
        #expect(try RootfsBuilder.compression(for: MediaTypes.imageLayer) == .none)
        #expect(throws: VmdError.self) { try RootfsBuilder.compression(for: "application/x-unknown") }
    }

    /// Construit un ext4 depuis une vraie couche tar.gz (deux couches avec whiteout), sans VM.
    @Test func buildsExt4FromLayersAndReusesIt() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let base = dir.appendingPathComponent("base")
        let top = dir.appendingPathComponent("top")
        try FileManager.default.createDirectory(at: base.appendingPathComponent("etc"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: top.appendingPathComponent("etc"), withIntermediateDirectories: true)
        try Data("base\n".utf8).write(to: base.appendingPathComponent("etc/os-release"))
        try Data("gone\n".utf8).write(to: base.appendingPathComponent("etc/removed"))
        try Data("top\n".utf8).write(to: top.appendingPathComponent("etc/app.conf"))
        try Data().write(to: top.appendingPathComponent("etc/.wh.removed"))
        for (name, source) in [("base", base), ("top", top)] {
            let tar = Process()
            tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            tar.arguments = ["-czf", dir.appendingPathComponent("\(name).tar.gz").path, "-C", source.path, "etc"]
            try tar.run()
            tar.waitUntilExit()
            #expect(tar.terminationStatus == 0)
        }
        let request = Oasys_Vmd_V1_BuildRootfsRequest.with {
            $0.layers = ["base", "top"].map { name in
                .with {
                    $0.path = dir.appendingPathComponent("\(name).tar.gz").path
                    $0.mediaType = MediaTypes.imageLayerGzip
                }
            }
            $0.outputPath = dir.appendingPathComponent("rootfs.ext4").path
            $0.capacityBytes = 64 * 1024 * 1024
        }
        let built = try await RootfsBuilder.build(request)
        #expect(built.sizeBytes >= 64 * 1024 * 1024)
        let again = try await RootfsBuilder.build(request)
        #expect(again.outputPath == built.outputPath)
        try FileManager.default.removeItem(at: dir)
    }

    /// Sans couche : système de fichiers vide, creux (disque scratch des emptyDir).
    @Test func buildsAnEmptyScratchDisk() async throws {
        let output = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString)-scratch.ext4")
        defer { try? FileManager.default.removeItem(at: output) }
        let response = try await RootfsBuilder.build(
            .with {
                $0.outputPath = output.path
                $0.capacityBytes = 1 << 30
            })
        #expect(response.sizeBytes >= 1 << 30)
        let values = try output.resourceValues(forKeys: [.totalFileAllocatedSizeKey])
        #expect((values.totalFileAllocatedSize ?? 0) < 64 << 20, "le disque scratch doit rester creux")
    }

    /// Dossiers des emptyDir : 0777 comme dans Kubernetes (vminitd ne crée qu'en 0755).
    @Test func scratchDirectoriesAreWorldWritable() async throws {
        let output = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString)-scratch.ext4")
        defer { try? FileManager.default.removeItem(at: output) }
        _ = try await RootfsBuilder.build(
            .with {
                $0.outputPath = output.path
                $0.capacityBytes = 64 << 20
                $0.directories = ["/empty-dir/scratch", "/empty-dir/app-tmp"]
            })
        let reader = try EXT4.EXT4Reader(blockDevice: FilePath(output.path))
        for directory in ["/empty-dir/scratch", "/empty-dir/app-tmp"] {
            let (_, inode) = try reader.stat(FilePath(directory))
            #expect(inode.mode == EXT4.Inode.Mode(.S_IFDIR, 0o777))
        }
        await #expect(throws: VmdError.self) {
            try await RootfsBuilder.build(.with { $0.outputPath = output.path + ".bad"; $0.directories = ["/a/../b"] })
        }
    }

    @Test func rejectsRelativeOutputAndMissingLayers() async {
        await #expect(throws: VmdError.self) {
            try await RootfsBuilder.build(.with { $0.outputPath = "relative.ext4" })
        }
        await #expect(throws: VmdError.self) {
            try await RootfsBuilder.build(
                .with {
                    $0.layers = [.with { $0.path = "/nonexistent.tar.gz"; $0.mediaType = MediaTypes.imageLayerGzip }]
                    $0.outputPath = "relative.ext4"
                })
        }
    }
}
