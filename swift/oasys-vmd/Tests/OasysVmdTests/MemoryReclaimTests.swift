import Containerization
import Foundation
import Logging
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

private func shrunk(
    _ current: MemorySample, from previous: MemorySample = idleSample(), peak: UInt64 = 0, held: UInt64 = 6144,
    working: Bool = false
) -> UInt64? {
    ReclaimPolicy.shrunkSize(
        current: current, previous: previous, peakBytes: peak * mib, heldBytes: held * mib, working: working
    ).map { $0 / mib }
}

@Suite struct ReclaimPolicyTests {
    @Test func sleepingVmKeepsItsWorkingSetAndAReserve() {
        #expect(shrunk(idleSample(at: 30)) == 1500 + 192 + 768)
    }

    @Test func workingVmKeepsALargerReserve() {
        #expect(shrunk(idleSample(at: 30), working: true) == 1500 + 192 + 1536)
    }

    @Test func workingVmKeepsRoomToGrowAsMuchAgain() {
        let current = idleSample(at: 30) { $0.usageBytes += 1600 * mib }
        #expect(shrunk(current, working: true) == 3100 + 192 + 1600)
    }

    @Test func recentPeakIsKept() {
        #expect(shrunk(idleSample(at: 30), peak: 2500) == 2500 + 192 + 768)
    }

    @Test func smallGainIsNotWorthDisturbingTheVm() {
        #expect(shrunk(idleSample(at: 30), held: 2460 + 255) == nil)
        #expect(shrunk(idleSample(at: 30), held: 2460 + 256) == 2460)
        #expect(shrunk(idleSample(at: 30), held: 3228 + 511, working: true) == nil)
        #expect(shrunk(idleSample(at: 30) { $0.footprintBytes = (2460 + 255) * mib }) == nil)
    }

    @Test func restartedContainerIsLeftAlone() {
        #expect(shrunk(idleSample(at: 30) { $0.cpuUsec = 0 }) == nil)
    }

    @Test func fullVmIsLeftAlone() {
        #expect(shrunk(idleSample(at: 30) { $0.usageBytes = 6100 * mib; $0.inactiveFileBytes = 0 }) == nil)
    }

    @Test func aVmIsShortOnceHalfItsReserveIsUsed() {
        let current = idleSample(at: 1)
        let limit: UInt64 = 1500 + 192 + 768
        #expect(!ReclaimPolicy.isShort(current: current, previous: current, heldBytes: limit * mib))
        #expect(ReclaimPolicy.isShort(current: current, previous: current, heldBytes: (limit - 1) * mib))
    }
}

/// VM dont on lit les tailles demandées, et dont on règle la mémoire et le temps processeur.
private final class BalloonMachine: Machine {
    let sizes = Mutex<[UInt64]>([])
    let usedMib = Mutex<UInt64>(1500)
    let cpu = Mutex<Duration>(.zero)
    let probes = Mutex<Int>(0)
    let answerDelay = Mutex<Duration>(.zero)
    let answers = Mutex<Bool>(true)
    let hostStateDirectory = FileManager.default.temporaryDirectory

    func start() async throws {}
    func stop(timeoutSeconds: UInt32) async throws {}
    func isAlive() async -> Bool { true }
    func dialAgent() async throws -> any VirtualMachineAgent { throw VmdError.failedPrecondition("pas d'agent") }
    func listen(_ port: UInt32) throws -> VsockListener { throw VmdError.failedPrecondition("pas de vsock") }
    func attachedDisk(_ id: String) -> AttachedFilesystem? { nil }
    var hostPid: Int32? { nil }

    func setMemoryTarget(_ bytes: UInt64) async throws { sizes.withLock { $0.append(bytes / mib) } }

    var requested: [UInt64] { sizes.withLock { $0 } }
    func work() { cpu.withLock { $0 += .seconds(60) } }

    func balloon(inflationTime: Duration = .zero) -> MemoryBalloon {
        MemoryBalloon(
            id: "vm", machine: self, configuredBytes: 6144 * mib, logger: Logger(label: "test"),
            inflationTime: inflationTime,
            probe: {
                self.probes.withLock { $0 += 1 }
                let delay = self.answerDelay.withLock { $0 }
                if delay > .zero { try await Task.sleep(for: delay) }
                guard self.answers.withLock({ $0 }) else { throw VmdError.failedPrecondition("agent muet") }
                let used = self.usedMib.withLock { $0 }
                return idleSample {
                    $0.usageBytes = (used + 1700) * mib
                    $0.takenAt = .now
                }
            },
            cpuTime: { self.cpu.withLock { $0 } })
    }

    /// Ballon d'une VM déjà réduite pendant son sommeil.
    func shrunkBalloon(inflationTime: Duration = .zero) async -> MemoryBalloon {
        let balloon = balloon(inflationTime: inflationTime)
        await balloon.watch()
        await balloon.shrink()
        await balloon.shrink()
        return balloon
    }
}

@Suite struct MemoryBalloonTests {
    @Test func theBalloonStaysInflatedWhileTheVmSleeps() async {
        let machine = BalloonMachine()
        let balloon = await machine.shrunkBalloon()
        let probes = machine.probes.withLock { $0 }
        for _ in 0..<5 { await balloon.watch() }
        #expect(machine.requested == [2460])
        #expect(machine.probes.withLock { $0 } == probes, "une VM qui dort ne doit pas être réveillée")
    }

    @Test func aVmThatWakesUpGetsItsMemoryBackWithoutBeingAsked() async {
        let machine = BalloonMachine()
        let balloon = await machine.shrunkBalloon()
        let probes = machine.probes.withLock { $0 }
        machine.work()
        await balloon.watch()
        #expect(machine.requested == [2460, 6144])
        #expect(machine.probes.withLock { $0 } == probes)
    }

    @Test func inflatingTheBalloonIsNotAWakeUp() async {
        let machine = BalloonMachine()
        let balloon = await machine.shrunkBalloon(inflationTime: .seconds(60))
        machine.work()
        await balloon.watch()
        #expect(machine.requested == [2460])
    }

    @Test func aWorkingVmStaysSmallUntilItsReserveIsUsed() async {
        let machine = BalloonMachine()
        let balloon = machine.balloon()
        await balloon.shrink()
        await balloon.watch()
        machine.work()
        await balloon.watch()
        await balloon.shrink()
        #expect(machine.requested == [3228])
        machine.work()
        await balloon.watch()
        #expect(machine.requested == [3228])
        machine.usedMib.withLock { $0 = 2600 }
        machine.work()
        await balloon.watch()
        #expect(machine.requested == [3228, 6144])
    }

    @Test func aGuestSlowToAnswerGetsItsMemoryBackBeforeItsAnswer() async throws {
        let machine = BalloonMachine()
        let balloon = await machine.shrunkBalloon()
        machine.answerDelay.withLock { $0 = .seconds(3) }
        let shrinking = Task { await balloon.shrink() }
        let began = ContinuousClock.now
        while machine.requested.count < 2, ContinuousClock.now - began < .seconds(3) {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(ContinuousClock.now - began < .seconds(2))
        #expect(machine.requested.last == 6144)
        await shrinking.value
    }

    @Test func aGuestThatCannotBeMeasuredGetsItsMemoryBack() async {
        let machine = BalloonMachine()
        let balloon = await machine.shrunkBalloon()
        machine.answers.withLock { $0 = false }
        await balloon.shrink()
        #expect(machine.requested == [2460, 6144])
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
