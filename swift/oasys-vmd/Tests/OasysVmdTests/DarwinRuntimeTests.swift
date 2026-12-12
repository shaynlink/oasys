import Foundation
import Logging
import Testing

@testable import OasysVmdCore

/// Bout en bout sans VM : vmd lance le vrai `oasys-guest-agent` (compilé par cargo) en mode
/// runtime Darwin, puis exécute un processus confiné et lit son journal CRI.
@Suite struct DarwinRuntimeTests {
    static let agent: String? = {
        let built = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../target/debug/oasys-guest-agent").standardized.path
        let candidates: [String?] = [ProcessInfo.processInfo.environment["OASYS_GUEST_AGENT"], built]
        return candidates.compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0) }
    }()

    @Test(.enabled(if: agent != nil, "cargo build -p oasys-guest-agent requis"))
    func confinedProcessRunsOnTheHost() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("work"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let factory = DarwinHostMachineFactory(
            stateDirectory: root.appendingPathComponent("state"), agentBinary: Self.agent,
            logger: Logger(label: "test"))
        let spec = Oasys_Vmd_V1_VmSpec.with {
            $0.id = "darwin-test"
            $0.guestOs = .darwin
            $0.darwin = .with {
                $0.root = root.path
                $0.sandbox = true
            }
        }
        let machine = try await factory.make(spec: spec)
        try await machine.start()
        // L'agent tourne sur l'hôte : l'arrêter même si le test échoue en route.
        do {
            let table = ProcessTable()
            let log = root.appendingPathComponent("app.log").path
            _ = try await table.spawn(
                .with {
                    $0.vmID = spec.id
                    $0.containerID = "app"
                    $0.processID = "app"
                    $0.args = ["/bin/sh", "-c", "pwd; touch inside && echo ok; touch \(NSHomeDirectory())/oasys-ko 2>/dev/null || echo refused >&2; exit 4"]
                    $0.cwd = "/work"
                    $0.logPath = log
                }, machine: machine)
            let exit = try await table.wait(ProcessKey(vmID: spec.id, containerID: "app", processID: "app"))
            let stats = try await VmStatsCollector.collect(id: spec.id, machine: machine, containerIDs: [])
            try await machine.stop(timeoutSeconds: 5)
            #expect(exit.exitCode == 4)
            let content = try String(contentsOfFile: log, encoding: .utf8)
            // `pwd` donne le chemin réel (/private/var/…) : on vérifie la fin, sous la racine.
            #expect(content.contains("/\(root.lastPathComponent)/work\n"), "journal : \(content)")
            #expect(content.contains("stdout F ok"))
            #expect(content.contains("stderr F refused"))
            #expect(FileManager.default.fileExists(atPath: root.appendingPathComponent("work/inside").path))
            #expect(!FileManager.default.fileExists(atPath: "\(NSHomeDirectory())/oasys-ko"))
            #expect(stats.memUsedBytes >= 0)
        } catch {
            try? await machine.stop(timeoutSeconds: 5)
            throw error
        }
    }
}
