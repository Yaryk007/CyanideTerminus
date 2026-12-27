// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CyanideTerminus",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "CyanideTerminus", targets: ["CyanideTerminus"]),
    ],
    targets: [
        .target(
            name: "CyanideTerminus",
            path: "Sources/CyanideLib",
            resources: [
                .copy("Resources"),
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("include"),
                .headerSearchPath("internal_include"),
                .unsafeFlags(["-march=armv8.3-a"]),
                .unsafeFlags(["-Wno-unused-function", "-Wno-unused-variable",
                              "-Wno-shorten-64-to-32", "-Wno-implicit-function-declaration",
                              "-Wno-incompatible-pointer-types", "-Wno-int-conversion",
                              "-Wno-deprecated-declarations", "-Wno-objc-method-access",
                              "-Wno-format", "-fmodules"]),
            ],
            linkerSettings: [
                .linkedLibrary("compression"),
                .linkedLibrary("z"),
                .linkedFramework("UIKit"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("CoreMotion"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("WebKit"),
                .linkedFramework("JavaScriptCore"),
                .linkedFramework("Security"),
                .linkedFramework("IOSurface"),
                .linkedFramework("ImageIO"),
                .linkedFramework("MessageUI"),
                .linkedFramework("PhotosUI"),
                .linkedFramework("UniformTypeIdentifiers"),
                .linkedFramework("FileProvider"),
            ]
        ),
    ]
)
