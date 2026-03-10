import Foundation
import Testing

@testable import TrustCache

@Suite struct TrustCacheEntryTests {
    @Test func entrySerializationRoundTrip() {
        let cdhash = Data(repeating: 0xAB, count: kCDHashLength)
        let entry = TrustCacheEntry(cdhash: cdhash, hashType: .sha256, flags: .amfid)

        let serialized = entry.serialize()
        #expect(serialized.count == TrustCacheEntry.packedSize)

        let restored = TrustCacheEntry(from: serialized)
        #expect(restored != nil)
        #expect(restored?.cdhash == cdhash)
        #expect(restored?.hashType == .sha256)
        #expect(restored?.flags == .amfid)
    }

    @Test func entryOrdering() {
        let a = TrustCacheEntry(
            cdhash: Data([0x00] + Array(repeating: UInt8(0), count: 19)),
            hashType: .sha256
        )
        let b = TrustCacheEntry(
            cdhash: Data([0xFF] + Array(repeating: UInt8(0), count: 19)),
            hashType: .sha256
        )
        #expect(a < b)
        #expect(!(b < a))
        #expect(!(a < a))
    }

    @Test func invalidDataReturnsNil() {
        let short = Data(repeating: 0, count: 5)
        #expect(TrustCacheEntry(from: short) == nil)
    }

    @Test func invalidHashTypeReturnsNil() {
        var data = Data(repeating: 0xAA, count: kCDHashLength)
        data.append(0xFF) // invalid hash type
        data.append(0x00) // flags
        #expect(TrustCacheEntry(from: data) == nil)
    }
}

@Suite struct TrustCacheTests {
    @Test func emptyTrustCache() {
        let tc = TrustCache()
        #expect(tc.version == 1)
        #expect(tc.entries.isEmpty)

        let data = tc.serialize()
        #expect(data.count == TrustCache.headerSize)
    }

    @Test func serializationRoundTrip() {
        let entries = (0 ..< 5).map { i in
            TrustCacheEntry(
                cdhash: Data([UInt8(i)] + Array(repeating: UInt8(0), count: 19)),
                hashType: .sha256,
                flags: .amfid
            )
        }
        let tc = TrustCache(entries: entries)
        #expect(tc.entries.count == 5)

        let data = tc.serialize()
        let restored = TrustCache(from: data)
        #expect(restored != nil)
        #expect(restored?.version == 1)
        #expect(restored?.entries.count == 5)

        // Verify sorted order
        for i in 0 ..< 4 {
            #expect(restored!.entries[i] < restored!.entries[i + 1])
        }
    }

    @Test func deduplication() {
        var tc = TrustCache()
        let entry = TrustCacheEntry(
            cdhash: Data(repeating: 0xCC, count: kCDHashLength),
            hashType: .sha256
        )

        let first = tc.addEntry(entry)
        #expect(first == true)
        #expect(tc.entries.count == 1)

        let second = tc.addEntry(entry)
        #expect(second == false)
        #expect(tc.entries.count == 1)
    }

    @Test func addMultipleEntries() {
        var tc = TrustCache()
        let entries = (0 ..< 10).map { i in
            TrustCacheEntry(
                cdhash: Data([UInt8(i)] + Array(repeating: UInt8(0), count: 19)),
                hashType: .sha256
            )
        }
        let added = tc.addEntries(entries)
        #expect(added == 10)
        #expect(tc.entries.count == 10)

        // Add same + some new
        let moreEntries = (5 ..< 15).map { i in
            TrustCacheEntry(
                cdhash: Data([UInt8(i)] + Array(repeating: UInt8(0), count: 19)),
                hashType: .sha256
            )
        }
        let added2 = tc.addEntries(moreEntries)
        #expect(added2 == 5) // only 10-14 are new
        #expect(tc.entries.count == 15)
    }

    @Test func invalidFormatReturnsNil() {
        // Too short
        #expect(TrustCache(from: Data(repeating: 0, count: 10)) == nil)

        // Wrong version
        var data = Data(repeating: 0, count: TrustCache.headerSize)
        data[0] = 2 // version 2
        #expect(TrustCache(from: data) == nil)
    }

    @Test func fileRoundTrip() throws {
        let entries = (0 ..< 3).map { i in
            TrustCacheEntry(
                cdhash: Data([UInt8(i * 10)] + Array(repeating: UInt8(0), count: 19)),
                hashType: .sha256,
                flags: .amfid
            )
        }
        let tc = TrustCache(entries: entries)

        let tmpURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("test_\(UUID().uuidString).trustcache")
        defer { try? FileManager.default.removeItem(at: tmpURL) }

        try tc.write(to: tmpURL)
        let loaded = try TrustCache.load(from: tmpURL)
        #expect(loaded.version == 1)
        #expect(loaded.entries.count == 3)
        #expect(loaded.entries == tc.entries)
    }
}

@Suite struct TrustCacheBuilderTests {
    @Test func scanSystemBinary() throws {
        // /bin/ls should be a signed Mach-O on macOS
        var builder = TrustCacheBuilder()
        let count = try builder.scan(URL(fileURLWithPath: "/bin/ls"))
        #expect(count > 0)
        #expect(builder.trustCache.entries.count > 0)
        #expect(builder.addedPaths.contains("/bin/ls"))
    }

    @Test func scanNonMachOFile() throws {
        let tmpURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("test_\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: tmpURL) }
        try "not a mach-o".write(to: tmpURL, atomically: true, encoding: .utf8)

        var builder = TrustCacheBuilder()
        let count = try builder.scan(tmpURL)
        #expect(count == 0)
        #expect(builder.skippedPaths.contains(tmpURL.path))
    }

    @Test func scanDirectory() throws {
        // /bin should have multiple signed Mach-O binaries
        var builder = TrustCacheBuilder()
        let count = try builder.scan(URL(fileURLWithPath: "/bin"))
        #expect(count > 0)
        #expect(builder.trustCache.entries.count > 0)
    }

    @Test func scanFileNotFound() {
        var builder = TrustCacheBuilder()
        #expect(throws: TrustCacheError.self) {
            try builder.scan(URL(fileURLWithPath: "/nonexistent/path"))
        }
    }

    @Test func fullBuildAndSerialize() throws {
        var builder = TrustCacheBuilder()
        try builder.scan(URL(fileURLWithPath: "/bin/ls"))
        try builder.scan(URL(fileURLWithPath: "/bin/cat"))

        let data = builder.serialize()
        let tc = TrustCache(from: data)
        #expect(tc != nil)
        #expect(tc!.entries.count >= 2)
    }
}

// MARK: - Cross-Validation with CRKatri/trustcache

@Suite struct CrossValidationTests {
    /// Path to the reference C trustcache tool (CRKatri/trustcache).
    static let referenceTool = "/Users/qaq/Documents/GitHub/vphone-cli/.tools/bin/trustcache"

    /// Test binaries to validate against.
    static let testBinaries: [String] = [
        "/bin/ls",
        "/bin/cat",
        "/bin/cp",
        "/bin/mv",
        "/bin/rm",
        "/usr/bin/ssh",
        "/usr/bin/zip",
    ]

    /// Parse `trustcache info` output into a set of cdhash strings.
    private func parseReferenceOutput(_ output: String) -> Set<String> {
        // Output format: "cdhash [flags] [hashtype]" per line, after header lines
        var hashes: Set<String> = []
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            // CDHash lines are 40-char hex followed by space
            if trimmed.count >= 40,
               trimmed.prefix(40).allSatisfy({ $0.isHexDigit })
            {
                hashes.insert(String(trimmed.prefix(40)))
            }
        }
        return hashes
    }

    /// Run the reference trustcache tool and get its output.
    private func runReferenceTool(for paths: [String]) throws -> String {
        let tmpFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("tc_ref_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpFile) }

        // trustcache create <outfile> <paths...>
        let createArgs = [Self.referenceTool, "create", tmpFile.path] + paths
        let createProcess = Process()
        createProcess.executableURL = URL(fileURLWithPath: Self.referenceTool)
        createProcess.arguments = Array(createArgs.dropFirst())
        try createProcess.run()
        createProcess.waitUntilExit()

        guard createProcess.terminationStatus == 0 else {
            return ""
        }

        // trustcache info <file>
        let infoProcess = Process()
        infoProcess.executableURL = URL(fileURLWithPath: Self.referenceTool)
        infoProcess.arguments = ["info", tmpFile.path]
        let pipe = Pipe()
        infoProcess.standardOutput = pipe
        try infoProcess.run()
        infoProcess.waitUntilExit()

        return String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }

    @Test func crossValidateSingleBinary() throws {
        let toolURL = URL(fileURLWithPath: Self.referenceTool)
        guard FileManager.default.fileExists(atPath: toolURL.path) else {
            // Skip if reference tool not available
            return
        }

        let binaryPath = "/bin/ls"

        // Swift implementation
        let swiftEntries = try CDHashExtractor.extractCDHashes(from: URL(fileURLWithPath: binaryPath))
        let swiftHashes = Set(swiftEntries.map {
            $0.cdhash.map { String(format: "%02x", $0) }.joined()
        })

        // Reference tool
        let refOutput = try runReferenceTool(for: [binaryPath])
        let refHashes = parseReferenceOutput(refOutput)

        #expect(!swiftHashes.isEmpty, "Swift should extract at least one CDHash")
        #expect(!refHashes.isEmpty, "Reference tool should extract at least one CDHash")
        #expect(swiftHashes == refHashes,
                "CDHashes must match: swift=\(swiftHashes) ref=\(refHashes)")
    }

    @Test func crossValidateMultipleBinaries() throws {
        let toolURL = URL(fileURLWithPath: Self.referenceTool)
        guard FileManager.default.fileExists(atPath: toolURL.path) else {
            return
        }

        // Filter to binaries that actually exist
        let existing = Self.testBinaries.filter {
            FileManager.default.fileExists(atPath: $0)
        }
        guard !existing.isEmpty else { return }

        // Swift implementation — build trustcache
        var builder = TrustCacheBuilder()
        for path in existing {
            try builder.scan(URL(fileURLWithPath: path))
        }
        let swiftHashes = Set(builder.trustCache.entries.map {
            $0.cdhash.map { String(format: "%02x", $0) }.joined()
        })

        // Reference tool
        let refOutput = try runReferenceTool(for: existing)
        let refHashes = parseReferenceOutput(refOutput)

        let onlySwift = swiftHashes.subtracting(refHashes)
        let onlyRef = refHashes.subtracting(swiftHashes)
        #expect(onlySwift.isEmpty && onlyRef.isEmpty,
                "CDHash mismatch: onlySwift=\(onlySwift), onlyRef=\(onlyRef)")
    }

    @Test func crossValidateDirectoryScan() throws {
        let toolURL = URL(fileURLWithPath: Self.referenceTool)
        guard FileManager.default.fileExists(atPath: toolURL.path) else {
            return
        }

        // Swift: scan /bin
        var builder = TrustCacheBuilder()
        try builder.scan(URL(fileURLWithPath: "/bin"))
        let swiftHashes = Set(builder.trustCache.entries.map {
            $0.cdhash.map { String(format: "%02x", $0) }.joined()
        })

        // Reference: scan /bin
        let refOutput = try runReferenceTool(for: ["/bin"])
        let refHashes = parseReferenceOutput(refOutput)

        let onlySwift = swiftHashes.subtracting(refHashes)
        let onlyRef = refHashes.subtracting(swiftHashes)

        #expect(onlySwift.isEmpty && onlyRef.isEmpty,
                "Mismatch: onlySwift=\(onlySwift.prefix(5)), onlyRef=\(onlyRef.prefix(5))")
    }

    @Test func crossValidateSerializedFormat() throws {
        let toolURL = URL(fileURLWithPath: Self.referenceTool)
        guard FileManager.default.fileExists(atPath: toolURL.path) else {
            return
        }

        // Build trustcache with Swift, write to file, then read with reference tool
        var builder = TrustCacheBuilder()
        try builder.scan(URL(fileURLWithPath: "/bin/ls"))

        let tmpFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("tc_swift_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpFile) }
        try builder.write(to: tmpFile)

        // Read back with reference tool
        let infoProcess = Process()
        infoProcess.executableURL = URL(fileURLWithPath: Self.referenceTool)
        infoProcess.arguments = ["info", tmpFile.path]
        let pipe = Pipe()
        infoProcess.standardOutput = pipe
        infoProcess.standardError = pipe
        try infoProcess.run()
        infoProcess.waitUntilExit()

        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""

        // Reference tool should be able to parse our output without errors
        #expect(infoProcess.terminationStatus == 0,
                "Reference tool should parse Swift-generated trustcache. Output: \(output)")
        #expect(output.contains("version = 1"), "Should show version 1")
        #expect(output.contains("entry count"), "Should show entry count")
    }
}
