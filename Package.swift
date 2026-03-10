// swift-tools-version: 5.10

import PackageDescription

let package = Package(
    name: "swift-trustcache",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "TrustCache", targets: ["TrustCache"]),
    ],
    dependencies: [
        .package(url: "https://github.com/p-x9/MachOKit", from: "0.46.0"),
    ],
    targets: [
        .target(
            name: "TrustCache",
            dependencies: [
                .product(name: "MachOKit", package: "MachOKit"),
            ]
        ),
        .testTarget(
            name: "TrustCacheTests",
            dependencies: ["TrustCache"]
        ),
    ]
)
