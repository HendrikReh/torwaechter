// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Torwaechter", platforms: [.macOS(.v15)], targets: [
    .target(name: "FlowPolicy"),
    .executableTarget(name: "Torwaechter", dependencies: ["FlowPolicy"]),
    .executableTarget(name: "FlowProvider", dependencies: ["FlowPolicy"]),
    .testTarget(name: "InspectorTests", dependencies: ["Torwaechter","FlowPolicy"], path: "tests/InspectorTests")
])
