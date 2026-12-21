// Hosted Settings only. Never post a session-wide event or focus click.
// A refusal exits 3 with the exact non-sensitive reason code at the predicate
// that failed; an unsafe verdict is revalidated at most once, with no event
// posted, before the helper stops.
import AppKit
import CoreGraphics
import Foundation

/// The exact predicate that refused a post. The codes are stable and carry no
/// window names, titles, or data from other processes, so a hosted failure can
/// still name the unproven check without leaking the runner's screen state.
enum UnsafeReason: String, Equatable {
    case foregroundUnproven = "foreground_unproven"
    case pointOutsideCapturedBounds = "point_outside_captured_bounds"
    case windowListUnavailable = "window_list_unavailable"
    case windowMetadataUnreadable = "window_metadata_unreadable"
    case targetWindowAbsent = "target_window_absent"
    case sameProcessOtherLayerZeroWindow = "same_pid_other_layer0_window"
    case sameProcessExtraLayerZeroWindow = "same_pid_extra_layer0_window"
    case targetBoundsChanged = "target_bounds_changed"
    case foreignWindowAtPoint = "foreign_window_at_point"
}

func windowRect(_ window: [String: Any]) -> CGRect? {
    guard let raw = window[kCGWindowBounds as String] as? NSDictionary,
          let rect = CGRect(dictionaryRepresentation: raw as CFDictionary),
          [rect.minX, rect.minY, rect.width, rect.height].allSatisfy({ $0.isFinite })
    else { return nil }
    return rect
}

func obstructionReason(pid: pid_t, windowID: CGWindowID, bounds: CGRect, point: CGPoint,
                       windows: [[String: Any]]?, foreground: Bool) -> UnsafeReason? {
    guard foreground else { return .foregroundUnproven }
    guard bounds.contains(point) else { return .pointOutsideCapturedBounds }
    guard let windows else { return .windowListUnavailable }
    var targetIndex: Int?
    for (index, window) in windows.enumerated() {
        guard let owner = window[kCGWindowOwnerPID as String] as? pid_t,
              let layer = window[kCGWindowLayer as String] as? Int,
              let number = window[kCGWindowNumber as String] as? CGWindowID
        else { return .windowMetadataUnreadable }
        guard owner == pid, layer == 0 else { continue }
        if number == windowID {
            guard targetIndex == nil else { return .sameProcessExtraLayerZeroWindow }
            targetIndex = index
        } else if targetIndex == nil {
            return .sameProcessOtherLayerZeroWindow
        } else {
            return .sameProcessExtraLayerZeroWindow
        }
    }
    guard let targetIndex else { return .targetWindowAbsent }
    guard let rect = windowRect(windows[targetIndex]) else { return .windowMetadataUnreadable }
    guard rect == bounds else { return .targetBoundsChanged }
    for window in windows[..<targetIndex] {
        // The window list is front to back. Even transparent overlays can take input.
        guard let rect = windowRect(window) else { return .windowMetadataUnreadable }
        if rect.contains(point) { return .foreignWindowAtPoint }
    }
    return nil
}

func postIfUnobstructed(pid: pid_t, windowID: CGWindowID, bounds: CGRect, point: CGPoint,
                        windows: [[String: Any]]?, foreground: Bool, post: () -> Void) -> Bool {
    guard obstructionReason(pid: pid, windowID: windowID, bounds: bounds, point: point,
                            windows: windows, foreground: foreground) == nil
    else { return false }
    post()
    return true
}

/// Post only after a complete proof, with at most one bounded, event-free
/// revalidation while the same installed PID/window may still be settling.
/// Every attempt re-reads the live window list and foreground state, so the
/// retry either proves the same exact thing or reports the second reason.
func postOnceProven(_ reason: () -> UnsafeReason?, pause: () -> Void,
                    post: () -> Void) -> (first: UnsafeReason, second: UnsafeReason)? {
    guard let first = reason() else {
        post()
        return nil
    }
    pause()
    guard let second = reason() else {
        post()
        return nil
    }
    return (first, second)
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
        func currentReason() -> UnsafeReason? {
            let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]]
            let foreground = NSRunningApplication(processIdentifier: pid)?.isActive == true
                && NSWorkspace.shared.frontmostApplication?.processIdentifier == pid
            return obstructionReason(pid: pid, windowID: windowID, bounds: bounds, point: point,
                                     windows: windows, foreground: foreground)
        }
        // ponytail: WindowServer offers no atomic check-and-post here; keep them in-process and PID-scoped.
        let refused = postOnceProven(currentReason, pause: { usleep(300_000) },
                                     post: { event.postToPid(pid) })
        if let refused {
            let detail = refused.first == refused.second
                ? "reason=\(refused.second.rawValue)"
                : "reason=\(refused.second.rawValue) first=\(refused.first.rawValue)"
            stop("pid \(pid) window \(windowID) not proven foreground and unobstructed at \(point); "
                 + detail)
        }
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
