# swift-trustcache

Pure Swift library for creating and parsing Apple trust caches (v1 format).

Replaces the C-based [CRKatri/trustcache](https://github.com/CRKatri/trustcache) tool with a native Swift implementation suitable for embedding in Swift applications via SPM.

## Features

- Create trust cache v1 files from Mach-O binaries
- Parse existing trust cache files
- CDHash extraction using [MachOKit](https://github.com/p-x9/MachOKit)
- FAT/universal binary support (all architecture slices)
- Recursive directory scanning
- Sorted entries with deduplication (as required by XNU)
- Serialization compatible with Apple's trust cache format

## Requirements

- Swift 5.10+
- macOS 13+

## Installation

```swift
dependencies: [
    .package(url: "https://github.com/Lakr233/swift-trustcache", from: "0.1.0"),
]
```

```swift
.target(
    name: "YourTarget",
    dependencies: [
        .product(name: "TrustCache", package: "swift-trustcache"),
    ]
)
```

## Usage

### Build a Trust Cache from Binaries

```swift
import TrustCache

var builder = TrustCacheBuilder()
try builder.scan(URL(fileURLWithPath: "/path/to/binaries"))

// Write to file
try builder.write(to: URL(fileURLWithPath: "output.trustcache"))

// Or get raw bytes
let data = builder.serialize()
```

### Extract CDHash from a Single Binary

```swift
import TrustCache

if let entry = try CDHashExtractor.extractCDHash(from: binaryURL) {
    print(entry.cdhash.map { String(format: "%02x", $0) }.joined())
    print(entry.hashType)  // .sha256
}
```

### Parse an Existing Trust Cache

```swift
import TrustCache

let tc = try TrustCache.load(from: trustcacheURL)
for entry in tc.entries {
    let hash = entry.cdhash.map { String(format: "%02x", $0) }.joined()
    print("\(hash) [\(entry.hashType)]")
}
```

## Format Reference

Trust cache v1 (little-endian, packed):

```
uint32_t version        // 1
uuid_t   uuid           // 16 bytes
uint32_t num_entries
struct entry {          // 22 bytes each, sorted by cdhash
    uint8_t cdhash[20]
    uint8_t hash_type   // 1=SHA1, 2=SHA256, 3=SHA256_truncated, 4=SHA384
    uint8_t flags       // 0x1 = CS_TRUST_CACHE_AMFID
}[]
```

See [apple/darwin-xnu trustcache.h](https://github.com/apple/darwin-xnu/blob/main/osfmk/kern/trustcache.h).

## License

MIT
