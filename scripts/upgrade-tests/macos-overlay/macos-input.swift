// Post one synthetic mouse click or quit keystroke through CoreGraphics.
//
// Usage:
//   xcrun swift macos-input.swift click <x> <y>
//   xcrun swift macos-input.swift scroll <x> <y> <lines>
//   xcrun swift macos-input.swift cmd-q
//   xcrun swift macos-input.swift activate <pid>
//   xcrun swift macos-input.swift terminate <pid>
//
// `click` moves the cursor to the global display point, then posts a left mouse
// down/up pair. `scroll` moves the cursor and posts a continuous pixel wheel
// event (32 px per requested line; negative lines scroll the content down).
// `cmd-q` posts Command-Q to the current frontmost application. `activate`
// brings the PID's app to the front. `terminate` asks AppKit to terminate the
// process normally (a graceful quit request, not SIGKILL). Posting input events
// requires the calling process to be allowed under Accessibility/Input
// Monitoring TCC; when it is not, the events are silently dropped by the window
// server, so callers must observe the resulting UI rather than trust this
// helper's exit status. Exit 64 is invalid usage.

import AppKit
import CoreGraphics
import Foundation
import Darwin

func post(_ event: CGEvent?) {
    event?.post(tap: .cghidEventTap)
}

guard CommandLine.arguments.count >= 2 else {
    FileHandle.standardError.write(Data("usage: macos-input.swift click <x> <y> | cmd-q\n".utf8))
    exit(64)
}

switch CommandLine.arguments[1] {
case "click":
    guard CommandLine.arguments.count == 4,
          let x = Double(CommandLine.arguments[2]),
          let y = Double(CommandLine.arguments[3])
    else {
        FileHandle.standardError.write(Data("usage: macos-input.swift click <x> <y>\n".utf8))
        exit(64)
    }
    let point = CGPoint(x: x, y: y)
    post(CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left))
    usleep(120_000)
    post(CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left))
    usleep(90_000)
    post(CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left))
    usleep(120_000)
    print("posted click at \(x),\(y)")
    exit(0)
case "scroll":
    guard CommandLine.arguments.count == 5,
          let x = Double(CommandLine.arguments[2]),
          let y = Double(CommandLine.arguments[3]),
          let lines = Int32(CommandLine.arguments[4])
    else {
        FileHandle.standardError.write(Data("usage: macos-input.swift scroll <x> <y> <lines>\n".utf8))
        exit(64)
    }
    let point = CGPoint(x: x, y: y)
    post(CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left))
    // GPUI updates its scroll hitbox from the mouse-move event. Give the window
    // server a visible-session turn before posting the wheel events.
    usleep(350_000)
    let step = lines * 8
    for _ in 0..<4 {
        if let event = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1,
                               wheel1: step, wheel2: 0, wheel3: 0) {
            event.location = point
            event.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
            event.post(tap: .cghidEventTap)
        }
        usleep(50_000)
    }
    usleep(500_000)
    print("posted scroll \(lines) lines (\(lines * 32) px) at \(x),\(y)")
    exit(0)
case "cmd-q":
    let source = CGEventSource(stateID: .hidSystemState)
    let down = CGEvent(keyboardEventSource: source, virtualKey: 12, keyDown: true)
    down?.flags = .maskCommand
    let up = CGEvent(keyboardEventSource: source, virtualKey: 12, keyDown: false)
    up?.flags = .maskCommand
    post(down)
    usleep(90_000)
    post(up)
    print("posted cmd-q")
    exit(0)
case "activate":
    guard CommandLine.arguments.count == 3,
          let pid = Int32(CommandLine.arguments[2]), pid > 0,
          let application = NSRunningApplication(processIdentifier: pid)
    else {
        FileHandle.standardError.write(Data("usage: macos-input.swift activate <pid>\n".utf8))
        exit(64)
    }
    let activated = application.activate(options: [.activateAllWindows])
    print("activated pid=\(pid) accepted=\(activated)")
    exit(activated ? 0 : 5)
case "terminate":
    guard CommandLine.arguments.count == 3,
          let pid = Int32(CommandLine.arguments[2]), pid > 0,
          let application = NSRunningApplication(processIdentifier: pid)
    else {
        FileHandle.standardError.write(Data("usage: macos-input.swift terminate <pid>\n".utf8))
        exit(64)
    }
    let requested = application.terminate()
    print("requested terminate pid=\(pid) accepted=\(requested)")
    exit(requested ? 0 : 5)
default:
    FileHandle.standardError.write(Data("unknown command\n".utf8))
    exit(64)
}
