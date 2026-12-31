import Containerization
import Foundation
import Synchronization
import Testing

@testable import OasysVmdCore

private let mib: UInt64 = 1 << 20
private let start = ContinuousClock.now

/// VM de 6 GiB dont l'hôte porte toute la mémoire, comme après une compilation terminée.
private func idleSample(at seconds: Int = 0, _ change: (inout MemorySample) -> Void = { _ in }) -> MemorySample {
    var sample = MemorySample(
        configuredBytes: 6144 * mib, footprintBytes: 6000 * mib, usageBytes: 3200 * mib,
        inactiveFileBytes: 1700 * mib, cpuUsec: 5_000_000, takenAt: start + .seconds(seconds))
    change(&sample)
    return sample
}

@Suite struct ReclaimPolicyTests {
    @Test func idleVmKeepsItsWorkingSetAndAReserve() {
        let target = ReclaimPolicy.target(current: idleSample(at: 30), previous: idleSample())
        #expect(target == (1500 + 192 + 768) * mib)
    }

    @Test func busyVmIsLeftAlone() {
        let current = idleSample(at: 30) { $0.cpuUsec += 30_000_000 }
        #expect(ReclaimPolicy.target(current: current, previous: idleSample()) == nil)
    }

    @Test func growingVmIsLeftAlone() {
        let current = idleSample(at: 30) { $0.usageBytes += 65 * mib }
        #expect(ReclaimPolicy.target(current: current, previous: idleSample()) == nil)
    }

    @Test func restartedContainerIsLeftAlone() {
        let current = idleSample(at: 30) { $0.cpuUsec = 0 }
        #expect(ReclaimPolicy.target(current: current, previous: idleSample()) == nil)
    }

    @Test func smallGainIsIgnored() {
        let current = idleSample(at: 30) { $0.footprintBytes = (2460 + 255) * mib }
        #expect(ReclaimPolicy.target(current: current, previous: idleSample()) == nil)
    }

    @Test func fullVmIsLeftAlone() {
        let current = idleSample(at: 30) { $0.usageBytes = 6100 * mib; $0.inactiveFileBytes = 0 }
        #expect(ReclaimPolicy.target(current: current, previous: current) == nil)
        let previous = idleSample { $0.usageBytes = 6100 * mib; $0.inactiveFileBytes = 0 }
        #expect(ReclaimPolicy.target(current: current, previous: previous) == nil)
    }
}

/// VM dont l'empreinte suit aussitôt la cible du ballon, sans jamais remonter d'elle-même.
private final class BalloonMachine: Machine {
    let targets = Mutex<[UInt64]>([])
    let footprint = Mutex<UInt64>(1000 * mib)
    let hostStateDirectory = FileManager.default.temporaryDirectory
    let refuses: Bool

    init(refuses: Bool = false) { self.refuses = refuses }

    func start() async throws {}
    func stop(timeoutSeconds: UInt32) async throws {}
    func isAlive() async -> Bool { true }
    func dialAgent() async throws -> any VirtualMachineAgent { throw VmdError.failedPrecondition("pas d'agent") }
    func listen(_ port: UInt32) throws -> VsockListener { throw VmdError.failedPrecondition("pas de vsock") }
    func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
    var hostPid: Int32? { nil }

    func setMemoryTarget(_ bytes: UInt64) async throws {
        targets.withLock { $0.append(bytes) }
        if !refuses { footprint.withLock { $0 = min($0, bytes) } }
    }
}

@Suite struct MemoryPulseTests {
    @Test func memoryIsGivenBackToTheGuest() async throws {
        let machine = BalloonMachine()
        let after = try await MemoryReclaimer.pulse(machine: machine, target: 400 * mib, full: 1024 * mib) {
            machine.footprint.withLock { $0 }
        }
        #expect(after == 400 * mib)
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test func uncooperativeGuestIsNotHeldUntilTheTimeout() async throws {
        let machine = BalloonMachine(refuses: true)
        let began = ContinuousClock.now
        let after = try await MemoryReclaimer.pulse(machine: machine, target: 400 * mib, full: 1024 * mib) {
            machine.footprint.withLock { $0 }
        }
        #expect(after == 1000 * mib)
        #expect(ContinuousClock.now - began < MemoryReclaimer.pulseTimeout)
        #expect(machine.targets.withLock { $0.last } == 1024 * mib)
    }

    @Test func cancellationStillRestoresTheMemory() async throws {
        let machine = BalloonMachine(refuses: true)
        let task = Task {
            try await MemoryReclaimer.pulse(machine: machine, target: 400 * mib, full: 1024 * mib) {
                machine.footprint.withLock { $0 }
            }
        }
        while machine.targets.withLock({ $0.isEmpty }) { try await Task.sleep(for: .milliseconds(5)) }
        task.cancel()
        await #expect(throws: CancellationError.self) { try await task.value }
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }
}

@Suite struct VirtualizationProcessTests {
    @Test func virtualMachinesAreRecognizedByTheirFullPath() {
        let xpc =
            "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/"
            + "com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine"
        #expect(VirtualizationProcesses.isVirtualMachine(executable: xpc))
        #expect(!VirtualizationProcesses.isVirtualMachine(executable: "/usr/bin/true"))
    }

    @Test func aProcessIsFoundByTheFileItKeepsOpen() throws {
        let directory = FileManager.default.temporaryDirectory
        let files = ["a", "b"].map { directory.appendingPathComponent("oasys-\(UUID().uuidString)-\($0)") }
        defer { for file in files { try? FileManager.default.removeItem(at: file) } }
        for file in files { try Data().write(to: file) }
        let handle = try FileHandle(forUpdating: files[0])
        defer { try? handle.close() }
        #expect(VirtualizationProcesses.holds(pid: getpid(), file: files[0].path))
        #expect(!VirtualizationProcesses.holds(pid: getpid(), file: files[1].path))
        #expect(!VirtualizationProcesses.holds(pid: getpid(), file: files[0].path + "-absent"))
    }
}
