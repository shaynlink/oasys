import Darwin
import Foundation
import Synchronization
import vmnet

/// Découpage des trames du `-netdev stream` de QEMU : chaque trame Ethernet est précédée de
/// sa longueur sur 4 octets big-endian.
public struct StreamFramer: Sendable {
    private var buffer: [UInt8] = []
    public let maxFrame: Int

    public init(maxFrame: Int = 65_536) {
        self.maxFrame = maxFrame
    }

    /// Ajoute des octets reçus et renvoie les trames complètes.
    public mutating func push(_ bytes: some Sequence<UInt8>) throws -> [[UInt8]] {
        buffer.append(contentsOf: bytes)
        var frames: [[UInt8]] = []
        var offset = 0
        while buffer.count - offset >= 4 {
            let length =
                Int(buffer[offset]) << 24 | Int(buffer[offset + 1]) << 16 | Int(buffer[offset + 2]) << 8
                | Int(buffer[offset + 3])
            guard length <= maxFrame else {
                throw VmdError.backend("trame QEMU de \(length) octets (maximum \(maxFrame))")
            }
            guard buffer.count - offset - 4 >= length else { break }
            frames.append(Array(buffer[(offset + 4)..<(offset + 4 + length)]))
            offset += 4 + length
        }
        buffer.removeFirst(offset)
        return frames
    }

    public static func encode(_ frame: some Collection<UInt8>) -> [UInt8] {
        let length = UInt32(frame.count)
        return [UInt8(length >> 24), UInt8(length >> 16 & 0xff), UInt8(length >> 8 & 0xff), UInt8(length & 0xff)]
            + frame
    }
}

/// Interface vmnet démarrée sur le réseau des pods, pilotée hors Virtualization.framework.
/// `@unchecked Sendable` : la référence vmnet est thread-safe pour read/write (API C), et
/// l'arrêt n'a lieu qu'une fois (garde atomique).
public final class VmnetInterface: @unchecked Sendable {
    let reference: interface_ref
    public let macAddress: String
    public let maxPacketSize: Int
    let queue: DispatchQueue
    private let stopped = Atomic<Bool>(false)

    private init(reference: interface_ref, macAddress: String, maxPacketSize: Int, queue: DispatchQueue) {
        self.reference = reference
        self.macAddress = macAddress
        self.maxPacketSize = maxPacketSize
        self.queue = queue
    }

    static func start(on network: vmnet_network_ref) async throws -> VmnetInterface {
        let queue = DispatchQueue(label: "oasys.vmd.vmnet-relay")
        let description = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_bool(description, vmnet_allocate_mac_address_key, true)
        var started: interface_ref?
        let (mac, maxPacket): (String, Int) = try await withCheckedThrowingContinuation { continuation in
            started = vmnet_interface_start_with_network(network, description, queue) { status, parameters in
                guard status == .VMNET_SUCCESS, let parameters,
                    let mac = xpc_dictionary_get_string(parameters, vmnet_mac_address_key)
                else {
                    return continuation.resume(throwing: VmdError.backend("vmnet_interface_start_with_network: \(status)"))
                }
                let maxPacket = Int(xpc_dictionary_get_uint64(parameters, vmnet_max_packet_size_key))
                continuation.resume(returning: (String(cString: mac), maxPacket > 0 ? maxPacket : 1514))
            }
            // Sans interface, vmnet n'appelle pas le gestionnaire de démarrage.
            if started == nil {
                continuation.resume(throwing: VmdError.backend("vmnet : interface refusée"))
            }
        }
        guard let reference = started else {
            throw VmdError.backend("vmnet : interface absente")
        }
        return VmnetInterface(reference: reference, macAddress: mac, maxPacketSize: maxPacket, queue: queue)
    }

    /// Lit les paquets disponibles (appelé depuis le rappel `PACKETS_AVAILABLE`).
    func readAvailable(_ deliver: ([UInt8]) -> Void) {
        var buffer = [UInt8](repeating: 0, count: maxPacketSize + 12)
        while true {
            let length: Int? = buffer.withUnsafeMutableBytes { raw in
                var iov = iovec(iov_base: raw.baseAddress, iov_len: raw.count)
                return withUnsafeMutablePointer(to: &iov) { iovPointer in
                    var packet = vmpktdesc(vm_pkt_size: raw.count, vm_pkt_iov: iovPointer, vm_pkt_iovcnt: 1, vm_flags: 0)
                    var count: Int32 = 1
                    guard vmnet_read(reference, &packet, &count) == .VMNET_SUCCESS, count == 1 else { return nil }
                    return packet.vm_pkt_size
                }
            }
            guard let length else { return }
            deliver(Array(buffer.prefix(length)))
        }
    }

    func write(_ frame: [UInt8]) {
        var frame = frame
        frame.withUnsafeMutableBytes { raw in
            var iov = iovec(iov_base: raw.baseAddress, iov_len: raw.count)
            withUnsafeMutablePointer(to: &iov) { iovPointer in
                var packet = vmpktdesc(vm_pkt_size: raw.count, vm_pkt_iov: iovPointer, vm_pkt_iovcnt: 1, vm_flags: 0)
                var count: Int32 = 1
                _ = vmnet_write(reference, &packet, &count)
            }
        }
    }

    func onPacketsAvailable(_ handler: @escaping @Sendable () -> Void) {
        vmnet_interface_set_event_callback(reference, .VMNET_INTERFACE_PACKETS_AVAILABLE, queue) { _, _ in
            handler()
        }
    }

    public func stop() {
        guard !stopped.exchange(true, ordering: .relaxed) else { return }
        vmnet_interface_set_event_callback(reference, .VMNET_INTERFACE_PACKETS_AVAILABLE, nil, nil)
        vmnet_stop_interface(reference, queue) { _ in }
    }
}

/// Relie la carte réseau d'une VM QEMU (`-netdev stream` client d'un socket Unix) au réseau
/// vmnet des pods, sans privilèges : vmd tient l'interface vmnet et recopie les trames.
public final class VmnetFrameRelay: Sendable {
    public let socketPath: String
    public let interface: VmnetInterface
    private let listener: Mutex<UnixListener?>

    public init(socketPath: String, interface: VmnetInterface) throws {
        self.socketPath = socketPath
        self.interface = interface
        let listener = try UnixListener(path: socketPath) { connection in
            Self.relay(connection, interface: interface)
        }
        self.listener = Mutex(listener)
    }

    static func relay(_ connection: FileHandle, interface: VmnetInterface) {
        let fd = connection.fileDescriptor
        let writeLock = Mutex(())
        interface.onPacketsAvailable {
            interface.readAvailable { frame in
                let encoded = StreamFramer.encode(frame)
                writeLock.withLock { _ in
                    encoded.withUnsafeBytes { raw in
                        var offset = 0
                        while offset < raw.count {
                            let written = Darwin.write(fd, raw.baseAddress! + offset, raw.count - offset)
                            if written <= 0 { return }
                            offset += written
                        }
                    }
                }
            }
        }
        Thread.detachNewThread {
            var framer = StreamFramer(maxFrame: interface.maxPacketSize + 64)
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                guard count > 0 else { break }
                guard let frames = try? framer.push(buffer.prefix(count)) else { break }
                for frame in frames { interface.write(frame) }
            }
            try? connection.close()
        }
    }

    public func stop() {
        listener.withLock { listener in
            listener?.close()
            listener = nil
        }
        interface.stop()
    }
}
