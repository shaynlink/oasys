import Containerization
import ContainerizationOCI
import Foundation
import GRPCCore

/// Versions exposées par `Version`.
public enum VmdVersion {
    public static let daemon = "0.1.0"
    /// Version épinglée dans Package.swift (exact: "0.59.0").
    public static let containerization = "0.59.0"
}

/// Implémentation gRPC de `oasys.vmd.v1.Vmd`.
public struct VmdService: Oasys_Vmd_V1_Vmd.SimpleServiceProtocol {
    public let registry: VmRegistry
    public let processes: ProcessTable
    public let relays: VsockRelays

    public init(registry: VmRegistry, processes: ProcessTable = ProcessTable(), relays: VsockRelays = VsockRelays()) {
        self.registry = registry
        self.processes = processes
        self.relays = relays
    }

    public func version(
        request: Oasys_Vmd_V1_VersionRequest, context: ServerContext
    ) async throws -> Oasys_Vmd_V1_VersionResponse {
        .with {
            $0.vmdVersion = VmdVersion.daemon
            $0.containerizationVersion = VmdVersion.containerization
            $0.macosVersion = ProcessInfo.processInfo.operatingSystemVersionString
        }
    }

    public func createVm(request: Oasys_Vmd_V1_VmSpec, context: ServerContext) async throws -> Oasys_Vmd_V1_VmInfo {
        try await rpcCall { try await registry.create(request) }
    }

    public func startVm(request: Oasys_Vmd_V1_VmRef, context: ServerContext) async throws -> Oasys_Vmd_V1_VmInfo {
        try await rpcCall { try await registry.start(request.id) }
    }

    public func stopVm(request: Oasys_Vmd_V1_StopVmRequest, context: ServerContext) async throws -> Oasys_Vmd_V1_VmInfo {
        try await rpcCall {
            relays.stopAll(vmID: request.id)
            return try await registry.stop(request.id, timeoutSeconds: request.timeoutS)
        }
    }

    public func deleteVm(request: Oasys_Vmd_V1_VmRef, context: ServerContext) async throws -> Oasys_Vmd_V1_VmInfo {
        try await rpcCall {
            relays.stopAll(vmID: request.id)
            let info = try await registry.delete(request.id)
            await processes.forget(vmID: request.id)
            return info
        }
    }

    public func listVms(
        request: Oasys_Vmd_V1_ListVmsRequest, context: ServerContext
    ) async throws -> Oasys_Vmd_V1_ListVmsResponse {
        .with { $0.vms = [] }.merging(await registry.list(selector: request.labelSelector))
    }

    public func getVmStats(request: Oasys_Vmd_V1_VmRef, context: ServerContext) async throws -> Oasys_Vmd_V1_VmStats {
        try await rpcCall {
            let (machine, _) = try await registry.runningMachine(request.id)
            let containers = await processes.runningContainers(vmID: request.id)
            return try await VmStatsCollector.collect(id: request.id, machine: machine, containerIDs: containers)
        }
    }

    public func buildRootfs(
        request: Oasys_Vmd_V1_BuildRootfsRequest, context: ServerContext
    ) async throws -> Oasys_Vmd_V1_BuildRootfsResponse {
        try await rpcCall { try await RootfsBuilder.build(request) }
    }

    public func mountRootfs(
        request: Oasys_Vmd_V1_MountRootfsRequest, context: ServerContext
    ) async throws -> Oasys_Vmd_V1_Empty {
        try await rpcCall {
            try validateIdentifier(request.containerID, kind: "conteneur")
            guard request.target.hasPrefix("/") else {
                throw VmdError.invalidArgument("MountRootfs : target doit être absolu")
            }
            let (machine, spec) = try await registry.runningMachine(request.vmID)
            guard machine.guestOS == .linux else {
                throw VmdError.unsupported("MountRootfs hors invité Linux (la VM est le conteneur)")
            }
            guard let disk = machine.attachedDisk(request.diskID) else {
                throw VmdError.notFound(kind: "disque", id: request.diskID)
            }
            let declared = spec.disks.first { $0.id == request.diskID }
            let readOnly = declared?.readOnly ?? false
            let persistent = declared.flatMap { disk in
                !readOnly && GuestPaths.isPersistent(containerID: request.containerID)
                    ? URL(fileURLWithPath: disk.hostPath) : nil
            }
            if let persistent {
                try await DataDisks.prepare(
                    device: disk.source, image: persistent, vmID: request.vmID,
                    machine: machine, processes: processes)
            }
            let tmpfs = try request.tmpfs.map { try TmpfsPlan.mount($0, under: request.target) }
            try await machine.withAgent { agent in
                try await agent.mkdir(path: request.target, all: true, perms: 0o755)
                try await agent.mount(
                    ContainerizationOCI.Mount(
                        type: disk.type, source: disk.source, destination: request.target,
                        options: readOnly ? ["ro"] : []))
                if let persistent {
                    machine.dataDisks?.didMount(image: persistent, target: request.target)
                }
                for mount in tmpfs {
                    try await agent.mkdir(path: mount.destination, all: true, perms: 0o777)
                    try await agent.mount(mount)
                }
                if !spec.dnsServers.isEmpty, !GuestPaths.isDataDisk(containerID: request.containerID) {
                    try await ContainerDns.configure(
                        DNS(nameservers: spec.dnsServers, searchDomains: spec.dnsSearch),
                        containerID: request.containerID, rootfs: request.target, agent: agent)
                }
            }
            return Oasys_Vmd_V1_Empty()
        }
    }

    public func spawn(request: Oasys_Vmd_V1_ProcessSpec, context: ServerContext) async throws -> Oasys_Vmd_V1_SpawnResponse {
        try await rpcCall {
            let (machine, _) = try await registry.runningMachine(request.vmID)
            let pid = try await processes.spawn(request, machine: machine)
            return .with { $0.pid = UInt32(bitPattern: pid) }
        }
    }

    public func signal(request: Oasys_Vmd_V1_SignalRequest, context: ServerContext) async throws -> Oasys_Vmd_V1_Empty {
        try await rpcCall {
            let (machine, _) = try await registry.runningMachine(request.vmID)
            try await processes.signal(
                ProcessKey(vmID: request.vmID, containerID: request.containerID, processID: request.processID),
                signal: request.signal, machine: machine)
            return Oasys_Vmd_V1_Empty()
        }
    }

    public func wait(
        request: Oasys_Vmd_V1_ProcessRef, response: RPCWriter<Oasys_Vmd_V1_WaitEvent>, context: ServerContext
    ) async throws {
        let event = try await rpcCall {
            try await processes.wait(
                ProcessKey(vmID: request.vmID, containerID: request.containerID, processID: request.processID))
        }
        try await response.write(event)
    }

    public func reopenLog(request: Oasys_Vmd_V1_ProcessRef, context: ServerContext) async throws -> Oasys_Vmd_V1_Empty {
        try await rpcCall {
            try await processes.reopenLog(
                ProcessKey(vmID: request.vmID, containerID: request.containerID, processID: request.processID))
            return Oasys_Vmd_V1_Empty()
        }
    }

    public func exec(
        request: RPCAsyncSequence<Oasys_Vmd_V1_ExecChunk, any Error>,
        response: RPCWriter<Oasys_Vmd_V1_ExecChunk>,
        context: ServerContext
    ) async throws {
        try await rpcCall {
            var iterator = request.makeAsyncIterator()
            guard let first = try await iterator.next(), case .start(let start) = first.kind else {
                throw VmdError.invalidArgument("exec : le premier message doit être `start`")
            }
            let (machine, _) = try await registry.runningMachine(start.process.vmID)
            try await ExecSession.run(start: start, requests: iterator, response: response, machine: machine)
        }
    }

    public func portForward(
        request: RPCAsyncSequence<Oasys_Vmd_V1_PortForwardChunk, any Error>,
        response: RPCWriter<Oasys_Vmd_V1_PortForwardChunk>,
        context: ServerContext
    ) async throws {
        try await rpcCall {
            var iterator = request.makeAsyncIterator()
            guard let first = try await iterator.next(), case .open(let open) = first.kind else {
                throw VmdError.invalidArgument("port-forward : le premier message doit être `open`")
            }
            let (_, spec) = try await registry.runningMachine(open.vmID)
            try await PortForwardSession.run(open: open, requests: iterator, response: response, spec: spec)
        }
    }

    public func configureNetwork(
        request: Oasys_Vmd_V1_ConfigureNetworkRequest, context: ServerContext
    ) async throws -> Oasys_Vmd_V1_Empty {
        try await rpcCall {
            let (machine, spec) = try await registry.runningMachine(request.vmID)
            if machine.guestOS != .linux {
                try await GuestAgentOperations.configureNetwork(request, machine: machine, spec: spec)
            } else {
                try await NetworkConfigurator.apply(request, machine: machine, processes: processes)
            }
            return Oasys_Vmd_V1_Empty()
        }
    }

    public func relayVsock(request: Oasys_Vmd_V1_RelayVsockRequest, context: ServerContext) async throws -> Oasys_Vmd_V1_Empty {
        try await rpcCall {
            let (machine, _) = try await registry.runningMachine(request.vmID)
            try await relays.start(request, machine: machine)
            return Oasys_Vmd_V1_Empty()
        }
    }
}

extension Oasys_Vmd_V1_ListVmsResponse {
    func merging(_ vms: [Oasys_Vmd_V1_VmInfo]) -> Self {
        var copy = self
        copy.vms.append(contentsOf: vms)
        return copy
    }
}
