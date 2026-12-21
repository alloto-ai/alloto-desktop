// Resize one process's single standard window to the screen's visible frame.
//
// Usage:
//   xcrun swift macos-window-resize.swift <pid>
//
// The old ordinary window opens at 1080x733, which clips the Settings language
// row. This helper uses the same Accessibility trust as the synthetic input
// helper and sets the window's position and size to the visible screen frame.
// It does not click window controls, so it cannot accidentally close or
// fullscreen the app. Only CGWindow bounds are used for the proof; the caller
// re-reads them with macos-window-bounds.swift.
//
// Exit 64 is invalid usage, 3 is no exactly-one-window, 4 is AXValue creation
// failure, 5 is the Accessibility set failure, and 6 is a missing main screen.

import AppKit
import ApplicationServices

guard AXIsProcessTrusted(), CommandLine.arguments.count == 2,
      let pid = Int32(CommandLine.arguments[1]), pid > 0
else {
    FileHandle.standardError.write(Data("usage: macos-window-resize.swift <pid>\n".utf8))
    exit(64)
}

guard let screen = NSScreen.main else {
    FileHandle.standardError.write(Data("no main screen\n".utf8))
    exit(6)
}

let app = AXUIElementCreateApplication(pid)
var value: CFTypeRef?
guard AXUIElementCopyAttributeValue(app, kAXWindowsAttribute as CFString, &value) == .success,
      let windows = value as? [AXUIElement], windows.count == 1
else {
    FileHandle.standardError.write(Data("expected exactly one AX window for pid \(pid)\n".utf8))
    exit(3)
}

let frame = screen.visibleFrame
var position = CGPoint(x: frame.minX, y: screen.frame.maxY - frame.maxY)
var size = CGSize(width: frame.width, height: frame.height)
guard let positionValue = AXValueCreate(.cgPoint, &position),
      let sizeValue = AXValueCreate(.cgSize, &size)
else {
    FileHandle.standardError.write(Data("could not create AX values\n".utf8))
    exit(4)
}

let moved = AXUIElementSetAttributeValue(windows[0], kAXPositionAttribute as CFString,
                                         positionValue)
let sized = AXUIElementSetAttributeValue(windows[0], kAXSizeAttribute as CFString, sizeValue)
print("screen=\(frame) position=\(moved.rawValue) size=\(sized.rawValue)")
exit(moved == .success && sized == .success ? 0 : 5)
