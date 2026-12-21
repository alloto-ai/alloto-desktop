// List only on-screen SecurityAgent windows as JSON for the credential trial.
//
// Usage:
//   xcrun swift credentials-prompt-window.swift
//
// Each entry is {"pid": Int, "number": Int, "owner": "SecurityAgent",
// "layer": Int, "x": Double, "y": Double, "width": Double, "height": Double}.
// No window title, name, or other application is exported: the trial only
// needs the one system authorization dialog it owns, and window-only
// screenshots avoid the full-screen Screen Recording prompt.
//
// A positive disposable-guest guard runs first, the same as the input helper.

import CoreGraphics
import Foundation

func fail(_ message: String, _ code: Int32 = 64) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

func environment(_ key: String) -> String {
    ProcessInfo.processInfo.environment[key] ?? ""
}

func sysctlString(_ name: String) -> String? {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var buffer = [CChar](repeating: 0, count: size)
    guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
    return String(cString: buffer)
}

func sysctlFlag(_ name: String) -> Int32? {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return nil }
    return value
}

guard environment("ALLOTO_NATIVE_CREDENTIAL_TEST") == "1" else {
    fail("refusing: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment", 77)
}
let hosted = environment("GITHUB_ACTIONS") == "true"
    && environment("RUNNER_ENVIRONMENT") == "github-hosted"
let disposable = environment("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1"
guard hosted || disposable else {
    fail("refusing outside a GitHub-hosted runner or a disposable Tart VM", 77)
}
guard sysctlFlag("kern.hv_vmm_present") == 1 else {
    fail("refusing outside a virtual guest: kern.hv_vmm_present is not 1", 77)
}
guard let model = sysctlString("hw.model"), model.hasPrefix("VirtualMac") else {
    fail("refusing outside an Apple Virtualization guest: hw.model is not VirtualMac*", 77)
}

let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
    FileHandle.standardError.write(Data("window list unavailable\n".utf8))
    exit(2)
}

var records: [[String: Any]] = []
for info in windows {
    guard let owner = info[kCGWindowOwnerName as String] as? String,
          owner == "SecurityAgent" else { continue }
    guard let number = info[kCGWindowNumber as String] as? Int, number > 0 else { continue }
    let pid = info[kCGWindowOwnerPID as String] as? Int ?? 0
    let layer = info[kCGWindowLayer as String] as? Int ?? -1
    let bounds = info[kCGWindowBounds as String] as? [String: CGFloat] ?? [:]
    records.append([
        "pid": pid,
        "number": number,
        "owner": owner,
        "layer": layer,
        "x": Double(bounds["X"] ?? 0),
        "y": Double(bounds["Y"] ?? 0),
        "width": Double(bounds["Width"] ?? 0),
        "height": Double(bounds["Height"] ?? 0),
    ])
}

let data = try JSONSerialization.data(withJSONObject: records, options: [.sortedKeys])
print(String(decoding: data, as: UTF8.self))
