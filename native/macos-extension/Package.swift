// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "IngallMacOSExtension",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "IngallFilterCore",
            targets: ["IngallFilterCore"]
        ),
        .executable(
            name: "ingall-filter-selftest",
            targets: ["IngallFilterSelfTest"]
        )
    ],
    targets: [
        .target(
            name: "IngallFilterCore",
            path: "Sources/IngallFilterCore"
        ),
        .executableTarget(
            name: "IngallFilterSelfTest",
            dependencies: ["IngallFilterCore"],
            path: "Sources/IngallFilterSelfTest"
        )
    ]
)
