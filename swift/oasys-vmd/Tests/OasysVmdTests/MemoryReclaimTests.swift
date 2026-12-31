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

    @Test func busyVmKeepsTheLargerWorkingSetAndExtraCache() throws {
        let current = idleSample(at: 5) {
            $0.cpuUsec += 5_000_000
            $0.usageBytes -= 300 * mib
        }
        let plan = try #require(ReclaimPolicy.plan(current: current, previous: idleSample()))
        #expect(plan.busy)
        #expect(plan.targetBytes == (1500 + 192 + 1536 + 768) * mib)
        #expect(plan.ceilingBytes == (1500 + 768) * mib)
    }

    @Test func busyVmLeavesAtLeastTheMinimumGainAndRoundsDownExtraCache() throws {
        let current = idleSample(at: 5) {
            $0.cpuUsec += 7_000_000
            $0.footprintBytes = 4200 * mib + 1
        }
        let plan = try #require(ReclaimPolicy.plan(current: current, previous: idleSample()))
        #expect(plan.targetBytes == (4200 - 512) * mib)
        #expect(ReclaimPolicy.plan(current: current, previous: idleSample(), includeBusy: false) == nil)
        #expect(ReclaimPolicy.plan(current: idleSample(at: 5), previous: idleSample(), includeBusy: false) != nil)
    }

    @Test func busyVmNeedsColdCacheAndASubstantialGain() {
        let previous = idleSample()
        let current = idleSample(at: 5) { $0.cpuUsec += 10_000_000 }
        var hot = current
        hot.inactiveFileBytes = 511 * mib
        hot.usageBytes = 1500 * mib + hot.inactiveFileBytes
        #expect(ReclaimPolicy.plan(current: hot, previous: previous) == nil)
        var small = current
        small.footprintBytes = (1500 + 192 + 1536 + 511) * mib
        #expect(ReclaimPolicy.plan(current: small, previous: previous) == nil)
        var growing = current
        growing.usageBytes += 769 * mib
        #expect(ReclaimPolicy.plan(current: growing, previous: previous) == nil)
    }

    @Test func fileRefaultsAndCounterResetsBlockReclaim() {
        let previous = idleSample { $0.fileRefaults = 12 }
        var current = idleSample(at: 5) { $0.cpuUsec += 10_000_000 }
        #expect(ReclaimPolicy.plan(current: current, previous: previous) == nil)
        current.fileRefaults = 12 + ReclaimPolicy.maximumFileRefaults
        #expect(ReclaimPolicy.plan(current: current, previous: previous) == nil)
        current.fileRefaults -= 1
        #expect(ReclaimPolicy.plan(current: current, previous: previous) != nil)
    }

    @Test func aNewVmOrContainerOrAnExpiredCooldownNeedsTwoFreshSamples() {
        var entry = MemoryReclaimer.History(pid: 42, containers: ["app"], sample: idleSample())
        #expect(entry.matches(pid: 42, containers: ["app"]))
        #expect(!entry.matches(pid: 43, containers: ["app"]))
        #expect(!entry.matches(pid: 42, containers: ["db"]))
        entry.nextAttempt = .now - .seconds(1)
        #expect(!entry.matches(pid: 42, containers: ["app"]))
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
    private let idle = ReclaimPolicy.Plan(targetBytes: 400 * mib, ceilingBytes: 128 * mib, busy: false)
    private let busy = ReclaimPolicy.Plan(targetBytes: 400 * mib, ceilingBytes: 128 * mib, busy: true)

    private static func reading(_ machine: BalloonMachine) -> MemorySample {
        MemorySample(
            configuredBytes: 1024 * mib, footprintBytes: machine.footprint.withLock { $0 }, usageBytes: 64 * mib,
            inactiveFileBytes: 0, cpuUsec: 0, takenAt: .now)
    }

    @Test func memoryIsGivenBackToTheGuest() async throws {
        let machine = BalloonMachine()
        let stop = try await MemoryReclaimer.pulse(machine: machine, plan: idle, initial: Self.reading(machine)) {
            Self.reading(machine)
        }
        #expect(stop == .target)
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test func uncooperativeGuestIsNotHeldUntilTheTimeout() async throws {
        let machine = BalloonMachine(refuses: true)
        let began = ContinuousClock.now
        let stop = try await MemoryReclaimer.pulse(machine: machine, plan: idle, initial: Self.reading(machine)) {
            Self.reading(machine)
        }
        #expect(stop == .plateau)
        #expect(ContinuousClock.now - began < MemoryReclaimer.pulseTimeout)
        #expect(machine.targets.withLock { $0.last } == 1024 * mib)
    }

    @Test func aBusyVmDoesNotStopAtTheHostTargetButReleasesWhenWorkEnds() async throws {
        let machine = BalloonMachine()
        let stop = try await MemoryReclaimer.pulse(machine: machine, plan: busy, initial: Self.reading(machine)) {
            Self.reading(machine)
        }
        #expect(stop == .idle)
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test(arguments: [MemoryReclaimer.Stop.growth, .refaults, .unavailable])
    func aBusyVmGetsItsMemoryBackOnPressureOrMissingData(reason: MemoryReclaimer.Stop) async throws {
        let machine = BalloonMachine()
        let stop = try await MemoryReclaimer.pulse(machine: machine, plan: busy, initial: Self.reading(machine)) {
            var current = Self.reading(machine)
            if reason == .unavailable { return nil }
            if reason == .growth { current.usageBytes = 129 * mib }
            if reason == .refaults { current.fileRefaults = ReclaimPolicy.maximumFileRefaults }
            return current
        }
        #expect(stop == reason)
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test func aBlockedAgentCannotDelayDeflation() async throws {
        let machine = BalloonMachine()
        let stop = try await MemoryReclaimer.pulse(machine: machine, plan: busy, initial: Self.reading(machine)) {
            // Le RPC simulé ignore l'annulation, mais finit par répondre.
            await withCheckedContinuation { continuation in
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.7) { continuation.resume() }
            }
            #expect(machine.targets.withLock { $0.last } == 1024 * mib)
            return nil
        }
        #expect(stop == .timeout)
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test func aFailedReadStillRestoresTheMemory() async {
        let machine = BalloonMachine()
        struct ReadError: Error {}
        await #expect(throws: ReadError.self) {
            try await MemoryReclaimer.pulse(machine: machine, plan: busy, initial: Self.reading(machine)) {
                throw ReadError()
            }
        }
        #expect(machine.targets.withLock { $0 } == [400 * mib, 1024 * mib])
    }

    @Test func cancellationStillRestoresTheMemory() async throws {
        let machine = BalloonMachine(refuses: true)
        let task = Task {
            try await MemoryReclaimer.pulse(machine: machine, plan: idle, initial: Self.reading(machine)) {
                Self.reading(machine)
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
