// Synthetic input for the disposable Keychain reauthorization trial.
//
// Usage:
//   xcrun swift credentials-prompt-input.swift type <text>
//   xcrun swift credentials-prompt-input.swift return
//   xcrun swift credentials-prompt-input.swift click <x> <y>
//
// This helper is only for the throwaway SecurityAgent prompt in a disposable
// guest. It posts ordinary CoreGraphics events; it does not read a prompt,
// inspect a secure field, or bypass secure input. When the window server
// protects the prompt, the events are dropped and the trial records that.
// Exit 64 is invalid usage.

import AppKit
import CoreGraphics
import Foundation

func post(_ event: CGEvent?) {
    event?.post(tap: .cghidEventTap)
}

func fail(_ message: String, _ code: Int32 = 64) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

guard CommandLine.arguments.count >= 2 else {
    fail("usage: credentials-prompt-input.swift type <text> | return | click <x> <y>")
}

switch CommandLine.arguments[1] {
case "type":
    guard CommandLine.arguments.count == 3, !CommandLine.arguments[2].isEmpty else {
        fail("usage: credentials-prompt-input.swift type <text>")
    }
    let text = CommandLine.arguments[2]
    guard let source = CGEventSource(stateID: .combinedSessionState) else {
        fail("could not create a CoreGraphics event source", 1)
    }
    // One keyboard event carries the whole string as Unicode. This does not
    // depend on a key layout and never writes the string anywhere else.
    let down = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true)
    let up = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false)
    let utf16 = Array(text.utf16)
    down?.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: utf16)
    up?.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: utf16)
    post(down)
    usleep(80_000)
    post(up)
    usleep(120_000)
    print("posted \(utf16.count) UTF-16 units")
    exit(0)
case "return":
    guard let source = CGEventSource(stateID: .combinedSessionState) else {
        fail("could not create a CoreGraphics event source", 1)
    }
    // Virtual key 36 is Return on the ANSI layout.
    post(CGEvent(keyboardEventSource: source, virtualKey: 36, keyDown: true))
    usleep(80_000)
    post(CGEvent(keyboardEventSource: source, virtualKey: 36, keyDown: false))
    usleep(120_000)
    print("posted return")
    exit(0)
case "click":
    guard CommandLine.arguments.count == 4,
          let x = Double(CommandLine.arguments[2]),
          let y = Double(CommandLine.arguments[3])
    else {
        fail("usage: credentials-prompt-input.swift click <x> <y>")
    }
    let point = CGPoint(x: x, y: y)
    post(CGEvent(mouseEventSource: nil, mouseType: .mouseMoved,
                 mouseCursorPosition: point, mouseButton: .left))
    usleep(120_000)
    post(CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown,
                 mouseCursorPosition: point, mouseButton: .left))
    usleep(90_000)
    post(CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp,
                 mouseCursorPosition: point, mouseButton: .left))
    usleep(120_000)
    print("posted click at \(x),\(y)")
    exit(0)
default:
    fail("unknown command")
}
