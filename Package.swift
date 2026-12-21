// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "UniversalPassportReader",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(
            name: "UniversalPassportReader",
            targets: ["UniversalPassportReader"]
        )
    ],
    dependencies: [],
    targets: [
        .target(
            name: "UniversalPassportReaderCore",
            path: "UniversalPassportReader/Sources/UniversalPassportReaderCore",
            publicHeadersPath: "include",
            cxxSettings: [
                .headerSearchPath(".")
            ]
        ),
        .target(
            name: "UniversalPassportReader",
            dependencies: ["UniversalPassportReaderCore"],
            path: "UniversalPassportReader/Sources/UniversalPassportReader",
            exclude: ["UniversalPassportReader.h"]
        ),
        .testTarget(
            name: "UniversalPassportReaderTests",
            dependencies: ["UniversalPassportReader"],
            path: "UniversalPassportReader/Tests/UniversalPassportReaderTests"
        )
    ],
    cxxLanguageStandard: .cxx17
)
