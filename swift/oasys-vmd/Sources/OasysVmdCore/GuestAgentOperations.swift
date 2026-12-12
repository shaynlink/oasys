import Foundation
import GRPCCore

/// Processus, exec, statistiques et réseau des invités macOS/Windows, via `oasys-guest-agent`.
/// La VM entière est le conteneur : un seul conteneur par pod, sans rootfs ni cgroup.
enum GuestAgentOperations {
    /// Lance `spec` par `Run` ; renvoie le PID invité et le processus suivi par la table.
    static func spawn(
        _ spec: Oasys_Vmd_V1_ProcessSpec, machine: any Machine, log: CriLogWriter?
    ) async throws -> (pid: Int32, process: ManagedProcess) {
        let endpoint = try machine.guestAgentEndpoint()
        let guestSpec = try GuestAgentClient.processSpec(spec)
        let (started, startedContinuation) = AsyncThrowingStream<Int32, any Error>.makeStream()
        let (tracked, trackedContinuation) = AsyncStream<ManagedProcess>.makeStream()
        Task.detached {
            var exitCode: Int32 = 255
            do {
                exitCode = try await GuestAgentClient.with(endpoint) { agent in
                    try await agent.run(.with { $0.spec = guestSpec }) { response in
                        var code: Int32 = 255
                        for try await event in response.messages {
                            switch event.kind {
                            case .startedPid(let pid):
                                startedContinuation.yield(Int32(bitPattern: pid))
                            case .stdout(let data):
                                log?.write(data, stream: .stdout)
                            case .stderr(let data):
                                log?.write(data, stream: .stderr)
                            case .exitCode(let value):
                                code = value
                            case nil:
                                break
                            }
                        }
                        return code
                    }
                }
                startedContinuation.finish()
            } catch {
                startedContinuation.finish(throwing: error)
            }
            let event = Oasys_Vmd_V1_WaitEvent.with {
                $0.exitCode = exitCode
                $0.finishedAtNs = Date().unixNanos
            }
            for await process in tracked {
                process.complete(event)
                break
            }
        }
        var iterator = started.makeAsyncIterator()
        guard let pid = try await iterator.next() else {
            trackedContinuation.finish()
            throw VmdError.backend("agent invité : processus \(spec.processID) terminé sans démarrer")
        }
        let process = ManagedProcess(pid: pid, log: log, openStreams: 0, connections: [])
        trackedContinuation.yield(process)
        trackedContinuation.finish()
        return (pid, process)
    }

    static func signal(_ key: ProcessKey, signal: Int32, machine: any Machine) async throws {
        try await GuestAgentClient.with(try machine.guestAgentEndpoint()) { agent in
            _ = try await agent.signal(
                .with {
                    $0.processID = key.processID
                    $0.signal = signal
                })
        }
    }

    /// Exec interactif : relaie le flux `ExecChunk` de vmd vers `Exec` de l'agent.
    static func exec(
        start: Oasys_Vmd_V1_ExecStart,
        requests: ExclusiveIterator<Oasys_Vmd_V1_ExecChunk>,
        response: RPCWriter<Oasys_Vmd_V1_ExecChunk>,
        machine: any Machine
    ) async throws {
        let guestSpec = try GuestAgentClient.processSpec(start.process)
        let exitCode = try await GuestAgentClient.with(try machine.guestAgentEndpoint()) { agent in
            try await agent.exec(
                requestProducer: { writer in
                    try await writer.write(.with { $0.start = guestSpec })
                    while let chunk = try await requests.next() {
                        switch chunk.kind {
                        case .stdin(let data):
                            try await writer.write(.with { $0.stdin = data })
                        case .resize(let size):
                            try await writer.write(
                                .with {
                                    $0.resize = .with {
                                        $0.width = size.width
                                        $0.height = size.height
                                    }
                                })
                        case .closeStdin:
                            try await writer.write(.with { $0.closeStdin = true })
                        default:
                            throw VmdError.invalidArgument("exec : message client inattendu")
                        }
                    }
                },
                onResponse: { stream in
                    var code: Int32 = 255
                    for try await event in stream.messages {
                        switch event.kind {
                        case .stdout(let data):
                            try await response.write(.with { $0.kind = .stdout(data) })
                        case .stderr(let data):
                            try await response.write(.with { $0.kind = .stderr(data) })
                        case .exitCode(let value):
                            code = value
                        case .startedPid, nil:
                            break
                        }
                    }
                    return code
                })
        }
        try await response.write(
            .with {
                $0.kind = .exit(
                    .with {
                        $0.exitCode = exitCode
                        $0.finishedAtNs = Date().unixNanos
                    })
            })
    }

    /// Statistiques de l'invité entier, attribuées à son unique conteneur.
    static func stats(id: String, machine: any Machine, containerIDs: [String]) async throws -> Oasys_Vmd_V1_VmStats {
        let guest = try await GuestAgentClient.with(try machine.guestAgentEndpoint()) { agent in
            try await agent.stats(Oasys_Guest_V1_Empty())
        }
        return .with {
            $0.id = id
            $0.timestampNs = Date().unixNanos
            $0.cpuNs = guest.cpuNs
            $0.memUsedBytes = guest.memoryUsedBytes
            $0.containers = containerIDs.map { container in
                .with {
                    $0.containerID = container
                    $0.cpuNs = guest.cpuNs
                    $0.memUsedBytes = guest.memoryUsedBytes
                    $0.memWorkingSetBytes = guest.memoryUsedBytes
                }
            }
        }
    }

    /// Réseau et pare-feu : pf (macOS) ou portproxy (Windows). Sur Windows, l'adresse est
    /// appliquée au démarrage depuis le média de configuration : la changer couperait le mTLS.
    static func configureNetwork(
        _ request: Oasys_Vmd_V1_ConfigureNetworkRequest, machine: any Machine, spec: Oasys_Vmd_V1_VmSpec
    ) async throws {
        guard machine.guestOS != .darwin else {
            throw VmdError.unsupported("réseau du runtime Darwin (réseau de l'hôte, ADR-012)")
        }
        guard request.nftRuleset.isEmpty else {
            throw VmdError.unsupported("ruleset nftables hors invité Linux (pf_ruleset ou port_proxies)")
        }
        let bootAddress = spec.nics.first?.addressCidr ?? ""
        if machine.guestOS == .windows, !request.addressCidr.isEmpty, request.addressCidr != bootAddress {
            throw VmdError.unsupported("changement d'adresse d'un invité Windows démarré")
        }
        try await GuestAgentClient.with(try machine.guestAgentEndpoint()) { agent in
            let reconfigure = !request.dnsServers.isEmpty || (machine.guestOS == .macos && !request.addressCidr.isEmpty)
            if reconfigure {
                _ = try await agent.configureNetwork(
                    .with {
                        // Windows : DNS seul (adresse fixée au démarrage, liée au certificat mTLS).
                        $0.addressCidr =
                            machine.guestOS == .windows
                            ? "" : (request.addressCidr.isEmpty ? bootAddress : request.addressCidr)
                        $0.gateway = request.gateway.isEmpty ? (spec.nics.first?.gateway ?? "") : request.gateway
                        $0.dnsServers = request.dnsServers
                        $0.dnsSearch = request.dnsSearch
                        $0.hostname = spec.hostname
                    })
            }
            if !request.pfRuleset.isEmpty || !request.portProxies.isEmpty {
                _ = try await agent.applyFirewall(
                    .with {
                        $0.pfRuleset = request.pfRuleset
                        $0.portProxies = request.portProxies.map { proxy in
                            .with {
                                $0.listenAddress = proxy.listenAddress
                                $0.listenPort = proxy.listenPort
                                $0.connectAddress = proxy.connectAddress
                                $0.connectPort = proxy.connectPort
                            }
                        }
                    })
            }
        }
    }
}

/// Aiguille la création des VM selon `VmSpec.guest_os`.
public struct GuestMachineFactory: MachineFactory {
    public let linux: any MachineFactory
    public let macos: any MachineFactory
    public let windows: any MachineFactory
    public let darwin: any MachineFactory

    public init(
        linux: any MachineFactory, macos: any MachineFactory, windows: any MachineFactory, darwin: any MachineFactory
    ) {
        self.linux = linux
        self.macos = macos
        self.windows = windows
        self.darwin = darwin
    }

    public func make(spec: Oasys_Vmd_V1_VmSpec) async throws -> any Machine {
        switch spec.guestOs {
        case .linux: try await linux.make(spec: spec)
        case .macos: try await macos.make(spec: spec)
        case .windows: try await windows.make(spec: spec)
        case .darwin: try await darwin.make(spec: spec)
        case .UNRECOGNIZED(let value): throw VmdError.invalidArgument("guest_os \(value) inconnu")
        }
    }
}
