// Print the single on-screen, layer-0 window owned by one process.
//
// Usage:
//   xcrun swift scripts/release/macos-window-id.swift <pid>
//
// Output on success is exactly one line:
//   <windowNumber> <ownerPID> <width> <height>
//
// The shell harness re-checks the owner PID and uses the window number with
// `screencapture -l<windowid>`, so the uploaded image is the probe window only
// and never the surrounding desktop. Metadata such as owner PID, number, layer,
// and bounds does not require Screen Recording permission; the actual capture
// still does, and any failure is treated as fatal by the caller.
//
// Exit codes:
//   2  the window list API was unavailable,
//   3  zero candidate windows,
//   4  more than one candidate window (ambiguous),
//   64 invalid usage.

import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2,
      let requested = Int32(CommandLine.arguments[1]),
      requested > 0
else {
    FileHandle.standardError.write(Data("usage: macos-window-id.swift <pid>\n".utf8))
    exit(64)
}

let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
    FileHandle.standardError.write(Data("window list unavailable\n".utf8))
    exit(2)
}

var candidates: [(number: Int, width: CGFloat, height: CGFloat)] = []
for info in windows {
    guard let owner = info[kCGWindowOwnerPID as String] as? Int32, owner == requested else { continue }
    guard let layer = info[kCGWindowLayer as String] as? Int, layer == 0 else { continue }
    guard let number = info[kCGWindowNumber as String] as? Int, number > 0 else { continue }
    guard let bounds = info[kCGWindowBounds as String] as? [String: CGFloat],
          let width = bounds["Width"],
          let height = bounds["Height"],
          width > 0,
          height > 0
    else { continue }
    candidates.append((number, width, height))
}

guard candidates.count == 1 else {
    let message = candidates.isEmpty
        ? "no on-screen layer-0 window owned by pid \(requested)\n"
        : "expected exactly one on-screen layer-0 window owned by pid \(requested), found \(candidates.count)\n"
    FileHandle.standardError.write(Data(message.utf8))
    exit(candidates.isEmpty ? 3 : 4)
}

let window = candidates[0]
print("\(window.number) \(requested) \(Int(window.width)) \(Int(window.height))")
