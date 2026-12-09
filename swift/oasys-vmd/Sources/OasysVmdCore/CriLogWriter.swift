import Foundation
import Synchronization

/// Flux d'un journal CRI.
public enum CriStream: String, Sendable {
    case stdout
    case stderr
}

/// Formatage pur du journal CRI : `<RFC3339Nano> <stream> <F|P> <texte>\n`.
/// Une ligne de plus de `maxLineBytes` est découpée en fragments `P` suivis d'un `F`.
public struct CriLogFormatter: Sendable {
    public static let defaultMaxLineBytes = 16 * 1024
    public let maxLineBytes: Int
    private var pending = Data()

    public init(maxLineBytes: Int = CriLogFormatter.defaultMaxLineBytes) {
        precondition(maxLineBytes > 0, "maxLineBytes doit être positif")
        self.maxLineBytes = maxLineBytes
    }

    /// Ajoute des octets bruts et renvoie les enregistrements complets à écrire.
    public mutating func append(_ data: Data, stream: CriStream, at date: Date) -> Data {
        var out = Data()
        let timestamp = Self.timestamp(date)
        for byte in data {
            if byte == UInt8(ascii: "\n") {
                out.append(Self.record(timestamp, stream, "F", pending))
                pending.removeAll(keepingCapacity: true)
                continue
            }
            pending.append(byte)
            if pending.count >= maxLineBytes {
                out.append(Self.record(timestamp, stream, "P", pending))
                pending.removeAll(keepingCapacity: true)
            }
        }
        return out
    }

    /// Vide la ligne en cours (fin de flux) : elle est terminée par `F`.
    public mutating func finish(stream: CriStream, at date: Date) -> Data {
        guard !pending.isEmpty else { return Data() }
        let out = Self.record(Self.timestamp(date), stream, "F", pending)
        pending.removeAll()
        return out
    }

    static func record(_ timestamp: String, _ stream: CriStream, _ tag: String, _ line: Data) -> Data {
        var out = Data("\(timestamp) \(stream.rawValue) \(tag) ".utf8)
        out.append(line)
        out.append(UInt8(ascii: "\n"))
        return out
    }

    /// Horodatage RFC 3339 en UTC avec 9 décimales, comme containerd.
    public static func timestamp(_ date: Date) -> String {
        let interval = date.timeIntervalSince1970
        let seconds = Int64(interval.rounded(.down))
        let nanos = Int64(((interval - Double(seconds)) * 1_000_000_000).rounded(.down))
        var tm = tm()
        var time = time_t(seconds)
        gmtime_r(&time, &tm)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02d.%09lldZ",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, nanos
        )
    }
}

/// Écrit les deux flux d'un conteneur dans le fichier journal CRI (chemin hôte).
/// Thread-safe ; `reopen()` répond à `ReopenContainerLog` après rotation par le kubelet.
public final class CriLogWriter: Sendable {
    private struct State {
        var handle: FileHandle?
        var stdout = CriLogFormatter()
        var stderr = CriLogFormatter()
    }

    public let path: String
    private let state: Mutex<State>

    public init(path: String) throws {
        self.path = path
        self.state = Mutex(State(handle: try Self.open(path)))
    }

    private static func open(_ path: String) throws -> FileHandle {
        let url = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: path) {
            guard FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o640]) else {
                throw VmdError.failedPrecondition("impossible de créer le journal \(path)")
            }
        }
        let handle = try FileHandle(forWritingTo: url)
        try handle.seekToEnd()
        return handle
    }

    public func write(_ data: Data, stream: CriStream, at date: Date = Date()) {
        state.withLock { state in
            let records: Data
            switch stream {
            case .stdout: records = state.stdout.append(data, stream: .stdout, at: date)
            case .stderr: records = state.stderr.append(data, stream: .stderr, at: date)
            }
            if !records.isEmpty {
                try? state.handle?.write(contentsOf: records)
            }
        }
    }

    public func finish(stream: CriStream, at date: Date = Date()) {
        state.withLock { state in
            let records: Data
            switch stream {
            case .stdout: records = state.stdout.finish(stream: .stdout, at: date)
            case .stderr: records = state.stderr.finish(stream: .stderr, at: date)
            }
            if !records.isEmpty {
                try? state.handle?.write(contentsOf: records)
            }
        }
    }

    public func reopen() throws {
        let handle = try Self.open(path)
        state.withLock { state in
            try? state.handle?.close()
            state.handle = handle
        }
    }

    public func close() {
        state.withLock { state in
            try? state.handle?.close()
            state.handle = nil
        }
    }
}
