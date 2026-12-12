import Foundation
import Testing

@testable import OasysVmdCore

@Suite struct CriLogTests {
    let date = Date(timeIntervalSince1970: 1_700_000_000.123456789)

    @Test func timestampIsRfc3339NanoUtc() {
        let stamp = CriLogFormatter.timestamp(Date(timeIntervalSince1970: 0))
        #expect(stamp == "1970-01-01T00:00:00.000000000Z")
        #expect(CriLogFormatter.timestamp(date).hasPrefix("2023-11-14T22:13:20.12345"))
    }

    @Test func completeLinesAreTaggedF() {
        var formatter = CriLogFormatter()
        let out = String(decoding: formatter.append(Data("hi\nthere\n".utf8), stream: .stdout, at: date), as: UTF8.self)
        let lines = out.split(separator: "\n")
        #expect(lines.count == 2)
        #expect(lines[0].hasSuffix(" stdout F hi"))
        #expect(lines[1].hasSuffix(" stdout F there"))
    }

    @Test func linesAreBufferedAcrossWrites() {
        var formatter = CriLogFormatter()
        #expect(formatter.append(Data("he".utf8), stream: .stderr, at: date).isEmpty)
        let out = String(decoding: formatter.append(Data("llo\n".utf8), stream: .stderr, at: date), as: UTF8.self)
        #expect(out.hasSuffix(" stderr F hello\n"))
    }

    @Test func longLinesAreSplitIntoPartialRecords() {
        var formatter = CriLogFormatter(maxLineBytes: 4)
        let out = String(decoding: formatter.append(Data("abcdefghij\n".utf8), stream: .stdout, at: date), as: UTF8.self)
        let tags = out.split(separator: "\n").map { $0.split(separator: " ")[2] }
        #expect(tags == ["P", "P", "F"])
        #expect(out.contains(" stdout P abcd\n"))
        #expect(out.hasSuffix(" stdout F ij\n"))
    }

    @Test func finishFlushesTheTrailingLine() {
        var formatter = CriLogFormatter()
        _ = formatter.append(Data("no newline".utf8), stream: .stdout, at: date)
        let out = String(decoding: formatter.finish(stream: .stdout, at: date), as: UTF8.self)
        #expect(out.hasSuffix(" stdout F no newline\n"))
        #expect(formatter.finish(stream: .stdout, at: date).isEmpty)
    }

    @Test func writerAppendsAndReopens() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let path = dir.appendingPathComponent("0.log").path
        let writer = try CriLogWriter(path: path)
        writer.write(Data("one\n".utf8), stream: .stdout)
        try FileManager.default.moveItem(atPath: path, toPath: path + ".1")
        try writer.reopen()
        writer.write(Data("two\n".utf8), stream: .stderr)
        writer.close()
        #expect(try String(contentsOfFile: path + ".1", encoding: .utf8).hasSuffix(" stdout F one\n"))
        #expect(try String(contentsOfFile: path, encoding: .utf8).hasSuffix(" stderr F two\n"))
        try FileManager.default.removeItem(at: dir)
    }

    @Test func nftFailureMessagesAreExtractedFromCriLog() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("nftlog-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let log = dir.appendingPathComponent("nft.log")
        #expect(NetworkConfigurator.criLogMessages(at: log) == "sortie indisponible")
        var formatter = CriLogFormatter()
        let lines = formatter.append(Data("Error: Operation not permitted\nrule 3 refused\n".utf8), stream: .stderr, at: date)
        try lines.write(to: log)
        #expect(NetworkConfigurator.criLogMessages(at: log) == "Error: Operation not permitted | rule 3 refused")
        try FileManager.default.removeItem(at: dir)
    }
}
