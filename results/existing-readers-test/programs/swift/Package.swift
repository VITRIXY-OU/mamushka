// swift-tools-version:5.10
import PackageDescription
let package = Package(name: "t", platforms: [.macOS(.v13)], dependencies: [.package(url: "https://github.com/vapor/jwt-kit.git", exact: "5.1.0")],
  targets: [.executableTarget(name: "t", dependencies: [.product(name: "JWTKit", package: "jwt-kit")])])
