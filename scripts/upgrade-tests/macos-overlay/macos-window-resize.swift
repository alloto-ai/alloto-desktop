// Resize one process's single standard window below the menu bar, or enter
// native fullscreen.
//
// Usage:
//   xcrun swift macos-window-resize.swift <pid>
//   xcrun swift macos-window-resize.swift <pid> --fullscreen
//
// The old ordinary window opens at 1080x733, which clips the Settings language
// and About rows. This helper uses the same Accessibility trust as the
// synthetic input helper. The default mode extends the window to the full
// screen width and to the bottom of the screen, only keeping the menu bar
// clear. `--fullscreen` presses the window's own Accessibility fullscreen
// button when the window server clamps the ordinary frame. Neither mode clicks
// title-bar coordinates. Only CGWindow bounds are used for the proof; the
// caller re-reads them with macos-window-bounds.swift.
//
// Exit 64 is invalid usage, 3 is no exactly-one-window, 4 is AXValue creation
// failure, 5 is the Accessibility set failure, 6 is a missing main screen, and
// 7 is a missing or unpressable fullscreen button.

import AppKit
import ApplicationServices

let fullscreen = CommandLine.arguments.count == 3 && CommandLine.arguments[2] == "--fullscreen"
guard AXIsProcessTrusted(),
      (CommandLine.arguments.count == 2 || fullscreen),
      let pid = Int32(CommandLine.arguments[1]), pid > 0
else {
    FileHandle.standardError.write(
        Data("usage: macos-window-resize.swift <pid> [--fullscreen]\n".utf8))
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

if fullscreen {
    var buttonValue: CFTypeRef?
    guard AXUIElementCopyAttributeValue(windows[0], kAXFullScreenButtonAttribute as CFString,
                                        &buttonValue) == .success,
          let button = buttonValue as! AXUIElement?,
          AXUIElementPerformAction(button, kAXPressAction as CFString) == .success
    else {
        FileHandle.standardError.write(Data("fullscreen button is missing or unpressable\n".utf8))
        exit(7)
    }
    print("pressed fullscreen button for pid \(pid)")
    exit(0)
}

let topInset = screen.frame.maxY - screen.visibleFrame.maxY
var position = CGPoint(x: screen.frame.minX, y: topInset)
var size = CGSize(width: screen.frame.width, height: screen.frame.height - topInset)
guard let positionValue = AXValueCreate(.cgPoint, &position),
      let sizeValue = AXValueCreate(.cgSize, &size)
else {
    FileHandle.standardError.write(Data("could not create AX values\n".utf8))
    exit(4)
}

let moved = AXUIElementSetAttributeValue(windows[0], kAXPositionAttribute as CFString,
                                         positionValue)
let sized = AXUIElementSetAttributeValue(windows[0], kAXSizeAttribute as CFString, sizeValue)
print("screen=\(screen.frame) visible=\(screen.visibleFrame) topInset=\(topInset) "
      + "position=\(moved.rawValue) size=\(sized.rawValue)")
exit(moved == .success && sized == .success ? 0 : 5)
