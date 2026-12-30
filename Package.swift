// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Torwaechter", platforms: [.macOS(.v15)], targets: [
    .executableTarget(name: "Torwaechter"),
    .testTarget(name: "InspectorTests", dependencies: ["Torwaechter"], path: "tests/InspectorTests")
])
