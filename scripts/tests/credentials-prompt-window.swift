// List on-screen layer-0 windows as JSON for the disposable credential trial.
//
// Usage:
//   xcrun swift credentials-prompt-window.swift
//
// Each entry is {"pid": Int, "number": Int, "owner": String, "name": String,
// "layer": Int, "x": Double, "y": Double, "width": Double, "height": Double}.
// The credential prompt is a SecurityAgent window. Window-only screenshots
// avoid the full-screen Screen Recording prompt and let the trial observe the
// real keychain dialog without taking over the guest desktop.

import CoreGraphics
import Foundation

let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
    FileHandle.standardError.write(Data("window list unavailable\n".utf8))
    exit(2)
}

var records: [[String: Any]] = []
for info in windows {
    let layer = info[kCGWindowLayer as String] as? Int ?? -1
    guard let number = info[kCGWindowNumber as String] as? Int, number > 0 else { continue }
    guard let owner = info[kCGWindowOwnerName as String] as? String else { continue }
    let name = info[kCGWindowName as String] as? String ?? ""
    let pid = info[kCGWindowOwnerPID as String] as? Int ?? 0
    let bounds = info[kCGWindowBounds as String] as? [String: CGFloat] ?? [:]
    records.append([
        "pid": pid,
        "number": number,
        "owner": owner,
        "name": name,
        "layer": layer,
        "x": Double(bounds["X"] ?? 0),
        "y": Double(bounds["Y"] ?? 0),
        "width": Double(bounds["Width"] ?? 0),
        "height": Double(bounds["Height"] ?? 0),
    ])
}

let data = try JSONSerialization.data(withJSONObject: records, options: [.sortedKeys])
print(String(decoding: data, as: UTF8.self))
