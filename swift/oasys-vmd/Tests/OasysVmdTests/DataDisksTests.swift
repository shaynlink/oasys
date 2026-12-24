import Foundation
import Synchronization
import Testing

@testable import OasysVmdCore

/// Disque ext4 vide dont les champs du superbloc sont modifiés comme le ferait le noyau invité.
private struct TestDisk {
    let image: URL

    init() async throws {
        image = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString)-data.ext4")
        _ = try await RootfsBuilder.build(
            .with { [image] in
                $0.outputPath = image.path
                $0.capacityBytes = 64 << 20
            })
    }

    func write(_ value: UInt8, at offset: UInt64) throws {
        let handle = try FileHandle(forWritingTo: image)
        defer { try? handle.close() }
        try handle.seek(toOffset: 1024 + offset)
        try handle.write(contentsOf: Data([value]))
    }

    /// `s_state` : 1 démonté proprement, 0 monté (sans journal), 2 en erreur.
    func setState(_ state: UInt8) throws { try write(state, at: 0x3A) }
    func remove() { try? FileManager.default.removeItem(at: image) }
}

@Suite struct DataDisksTests {
    static let target = "/run/oasys/data/kine"

    @Test func superblockTellsWhetherTheDiskWasUnmounted() async throws {
        let disk = try await TestDisk()
        defer { disk.remove() }
        #expect(try Ext4State(image: disk.image).isClean)
        #expect(try !Ext4State(image: disk.image).hasJournal)
        for state: UInt8 in [0, 2, 3] {
            try disk.setState(state)
            #expect(try !Ext4State(image: disk.image).isClean, "s_state \(state)")
        }
        // Avec un journal, un disque monté garde l'état « propre » mais demande un rejeu.
        try disk.setState(1)
        let handle = try FileHandle(forReadingFrom: disk.image)
        try handle.seek(toOffset: 1024 + 0x60)
        let incompatible = try #require(try handle.read(upToCount: 1)?.first)
        try handle.close()
        try disk.write(incompatible | 0x4, at: 0x60)
        #expect(try !Ext4State(image: disk.image).isClean)
    }

    @Test func anythingButExt4IsRejected() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        for content in [Data(), Data(count: 8192)] {
            try content.write(to: file)
            #expect(throws: VmdError.self) { try Ext4State(image: file) }
        }
    }

    /// L'umount « réussit » tant que les processus tiennent le disque : seul le superbloc compte.
    @Test func releaseKillsWhatKeepsTheDiskMounted() async throws {
        let disk = try await TestDisk()
        defer { disk.remove() }
        try disk.setState(0)
        let signals = Mutex<[Int32]>([])
        let killed = Atomic(false)
        let agent = DirectoryAgent(
            root: disk.image.deletingLastPathComponent(),
            onUmount: { path in
                #expect(path == Self.target)
                if killed.load(ordering: .relaxed) { try? disk.setState(1) }
            },
            onKill: { pid, signal in
                #expect(pid == -1)
                signals.withLock { $0.append(signal) }
                if signal == SIGKILL { killed.store(true, ordering: .relaxed) }
            })
        let disks = DataDisks()
        disks.didMount(image: disk.image, target: Self.target)
        #expect(await disks.release(agent: agent, timeout: .seconds(1)) == [])
        #expect(signals.withLock { $0 } == [SIGTERM, SIGKILL])
        // Plus rien de monté : un second arrêt ne touche à aucun processus.
        #expect(await disks.release(agent: agent, timeout: .seconds(1)) == [])
        #expect(signals.withLock { $0.count } == 2)
    }

    @Test func releaseReportsADiskLeftMounted() async throws {
        let disk = try await TestDisk()
        defer { disk.remove() }
        try disk.setState(0)
        let agent = DirectoryAgent(
            root: disk.image.deletingLastPathComponent(), onUmount: { _ in }, onKill: { _, _ in })
        let disks = DataDisks()
        disks.didMount(image: disk.image, target: Self.target)
        #expect(await disks.release(agent: agent, timeout: .milliseconds(300)) == [disk.image])
    }

    /// VM sans disque persistant (pod) : ses processus ne sont pas signalés.
    @Test func releaseIgnoresVmsWithoutDataDisks() async throws {
        let agent = DirectoryAgent(
            root: FileManager.default.temporaryDirectory, onKill: { _, _ in Issue.record("signal inattendu") })
        #expect(await DataDisks().release(agent: agent, timeout: .seconds(1)) == [])
    }

    @Test func aDiskThatCannotBeCheckedIsNotMounted() async throws {
        let disk = try await TestDisk()
        defer { disk.remove() }
        await #expect(throws: VmdError.self) {
            try await DataDisks.prepare(
                device: "/dev/vdb", image: disk.image, vmID: "cp", machine: FakeMachine(), processes: ProcessTable())
        }
    }

    @Test func onlyInfrastructureDisksArePersistent() {
        #expect(GuestPaths.isPersistent(containerID: "oasys-data-kine"))
        #expect(!GuestPaths.isPersistent(containerID: GuestPaths.scratchID))
        #expect(!GuestPaths.isPersistent(containerID: "main"))
    }

    @Test func aDisabledNetworkRefusesInterfaces() throws {
        let network = PodNetwork(disabled: "oasys-pods", subnet: try .init("10.244.0.0/16"))
        #expect(throws: VmdError.self) {
            try network.interface(for: .with { $0.addressCidr = "10.244.0.5/16" })
        }
    }
}
