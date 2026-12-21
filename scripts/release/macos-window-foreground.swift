// Print the single on-screen, layer-0 main window owned by one process and
// prove that process is the frontmost (active) application.
//
// Usage:
//   xcrun swift scripts/release/macos-window-foreground.swift <pid>
//
// Output on success is exactly one line:
//   <windowNumber> <ownerPID> <width> <height> foreground=true
//
// This deliberately uses only CGWindowList metadata and NSWorkspace's
// frontmost application. It does not use Accessibility, Screen Recording,
// synthetic events, or any global input injection. Metadata such as owner PID,
// number, layer, bounds, and frontmost state does not require Screen Recording
// permission; the later window capture still does, and the caller treats any
// failure as fatal.
//
// Exit codes:
//   2  the window list API was unavailable,
//   3  zero or more than one candidate window (the owner cannot be proven),
//   4  the process is not the frontmost/active application,
//   64 invalid usage.

import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2,
      let requested = Int32(CommandLine.arguments[1]),
      requested > 0
else {
    FileHandle.standardError.write(Data("usage: macos-window-foreground.swift <pid>\n".utf8))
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
    exit(3)
}

let frontmost = NSWorkspace.shared.frontmostApplication?.processIdentifier == requested
let active = NSRunningApplication(processIdentifier: requested)?.isActive == true
guard frontmost && active else {
    let message = "pid \(requested) is not the frontmost/active application\n"
    FileHandle.standardError.write(Data(message.utf8))
    exit(4)
}

let window = candidates[0]
print("\(window.number) \(requested) \(Int(window.width)) \(Int(window.height)) foreground=true")