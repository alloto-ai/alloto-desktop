// Hosted Settings only. Never post a session-wide event or focus click.
import AppKit
import CoreGraphics
import Foundation

func postIfUnobstructed(pid: pid_t, windowID: CGWindowID, bounds: CGRect, point: CGPoint,
                        windows: [[String: Any]]?, foreground: Bool, post: () -> Void) -> Bool {
    guard foreground, bounds.contains(point), let windows else { return false }
    var foundTarget = false
    for window in windows {
        guard let owner = window[kCGWindowOwnerPID as String] as? pid_t,
              let layer = window[kCGWindowLayer as String] as? Int,
              let number = window[kCGWindowNumber as String] as? CGWindowID
        else { return false }
        let isTarget = owner == pid && layer == 0 && number == windowID
        if owner == pid && layer == 0 && (!isTarget || foundTarget) { return false }
        if !foundTarget {
            guard let raw = window[kCGWindowBounds as String] as? NSDictionary,
                  let rect = CGRect(dictionaryRepresentation: raw as CFDictionary),
                  [rect.minX, rect.minY, rect.width, rect.height].allSatisfy({ $0.isFinite })
            else { return false }
            // The window list is front to back. Even transparent overlays can take input.
            if isTarget {
                guard rect == bounds else { return false }
                foundTarget = true
            } else if rect.contains(point) {
                return false
            }
        }
    }
    guard foundTarget else { return false }
    post()
    return true
}

func stop(_ message: String) -> Never {
    FileHandle.standardError.write(Data("\(message); no further input posted\n".utf8))
    exit(3)
}

func runHostedInput() {
    let args = CommandLine.arguments
    guard (args.count == 10 && args[1] == "click") || (args.count == 11 && args[1] == "scroll"),
          let pid = Int32(args[2]), pid > 0, let windowID = CGWindowID(args[3]), windowID > 0
    else { stop("invalid hosted input target") }
    let coordinates = args[4...9].compactMap { Double($0) }
    guard coordinates.count == 6, coordinates.allSatisfy({ $0.isFinite }),
          coordinates[2] > 0, coordinates[3] > 0
    else { stop("invalid captured bounds or event point") }
    let bounds = CGRect(x: coordinates[0], y: coordinates[1], width: coordinates[2], height: coordinates[3])
    let point = CGPoint(x: coordinates[4], y: coordinates[5])
    let lines = args.count == 11 ? Int32(args[10]) : 0
    guard let lines, (-120...120).contains(lines) else { stop("invalid scroll distance") }

    func send(_ event: CGEvent?) {
        guard let event, CGPreflightPostEventAccess() else { stop("event posting access unavailable") }
        var displayCount: UInt32 = 0
        guard CGGetDisplaysWithPoint(point, 0, nil, &displayCount) == .success, displayCount > 0
        else { stop("event point is not on a display") }
        event.location = point
        event.setIntegerValueField(.mouseEventWindowUnderMousePointer, value: Int64(windowID))
        event.setIntegerValueField(.mouseEventWindowUnderMousePointerThatCanHandleThisEvent, value: Int64(windowID))
        let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]]
        let foreground = NSRunningApplication(processIdentifier: pid)?.isActive == true
            && NSWorkspace.shared.frontmostApplication?.processIdentifier == pid
        // ponytail: WindowServer offers no atomic check-and-post here; keep them in-process and PID-scoped.
        guard postIfUnobstructed(pid: pid, windowID: windowID, bounds: bounds, point: point,
                                 windows: windows, foreground: foreground, post: { event.postToPid(pid) })
        else { stop("pid \(pid) window \(windowID) not proven foreground and unobstructed at \(point)") }
    }

    func mouse(_ type: CGEventType) {
        send(CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: point, mouseButton: .left))
    }

    mouse(.mouseMoved)
    if args[1] == "click" {
        usleep(120_000)
        mouse(.leftMouseDown)
        mouse(.leftMouseUp)
    } else {
        // Let GPUI update its scroll hitbox before the first wheel event.
        usleep(350_000)
        for _ in 0..<4 {
            let event = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1,
                                wheel1: lines * 8, wheel2: 0, wheel3: 0)
            event?.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
            send(event)
            usleep(50_000)
        }
        usleep(500_000)
    }
    print("posted \(args[1]) to pid=\(pid) window=\(windowID) at \(point)")
}

#if !HOSTED_INPUT_FIXTURES
runHostedInput()
#endif
