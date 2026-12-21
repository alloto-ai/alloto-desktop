// Print the on-screen, layer-0 window of one process with its global bounds.
//
// Usage:
//   xcrun swift macos-window-bounds.swift <pid>
//
// Output on success is exactly one JSON object:
//   {"number": 42, "pid": 123, "x": 0, "y": 0, "width": 1080, "height": 700}
//
// Coordinates are CoreGraphics global display points. Bounds include the title
// bar and exclude the window shadow. Only CGWindowList metadata is used, so no
// Accessibility or Screen Recording permission is involved here. A missing or
// ambiguous window is exit 3, invalid usage is exit 64.

import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2,
      let requested = Int32(CommandLine.arguments[1]),
      requested > 0
else {
    FileHandle.standardError.write(Data("usage: macos-window-bounds.swift <pid>\n".utf8))
    exit(64)
}

let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
    FileHandle.standardError.write(Data("window list unavailable\n".utf8))
    exit(2)
}

var candidates: [(number: Int, bounds: [String: CGFloat])] = []
for info in windows {
    guard let owner = info[kCGWindowOwnerPID as String] as? Int32, owner == requested else { continue }
    guard let layer = info[kCGWindowLayer as String] as? Int, layer == 0 else { continue }
    guard let number = info[kCGWindowNumber as String] as? Int, number > 0 else { continue }
    guard let bounds = info[kCGWindowBounds as String] as? [String: CGFloat],
          let width = bounds["Width"], let height = bounds["Height"],
          width > 0, height > 0
    else { continue }
    candidates.append((number, bounds))
}

guard candidates.count == 1 else {
    let message = candidates.isEmpty
        ? "no on-screen layer-0 window owned by pid \(requested)\n"
        : "expected exactly one on-screen layer-0 window owned by pid \(requested), found \(candidates.count)\n"
    FileHandle.standardError.write(Data(message.utf8))
    exit(3)
}

let window = candidates[0]
let record: [String: Any] = [
    "number": window.number,
    "pid": Int(requested),
    "x": Double(window.bounds["X"] ?? 0),
    "y": Double(window.bounds["Y"] ?? 0),
    "width": Double(window.bounds["Width"] ?? 0),
    "height": Double(window.bounds["Height"] ?? 0),
]
let data = try JSONSerialization.data(withJSONObject: record, options: [.sortedKeys])
print(String(decoding: data, as: UTF8.self))
