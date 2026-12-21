// Hosted Settings only. Never post a session-wide event or focus click. A
// scroll may try another interior point of the same captured window, but only
// after a foreign-at-point refusal that posted nothing.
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
                    post: () -> Void) -> Refusal? {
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

typealias Refusal = (first: UnsafeReason, second: UnsafeReason)

/// The centre first, so an unblocked window keeps the same write, then a small
/// fixed interior set of the same captured window.
// ponytail: offsets stay inside the captured window; a candidate that is not on
// a display aborts the probe rather than falling back to a global event.
func scrollPoints(around point: CGPoint, in bounds: CGRect) -> [CGPoint] {
    let dx = bounds.width / 4, dy = bounds.height / 4
    return [CGPoint.zero, CGPoint(x: -dx, y: 0), CGPoint(x: dx, y: 0), CGPoint(x: 0, y: dy)]
        .map { CGPoint(x: point.x + $0.x, y: point.y + $0.y) }
        .filter { bounds.contains($0) }
}

/// Writes a scroll only at a point the unchanged guard proves unobstructed. A
/// foreign window at one point is never ignored: nothing is posted there and the
/// next point of the same window is tried. Any other refusal, or any refusal
/// after an event was already posted, stops probing.
func postScrollProbed(points: [CGPoint],
                      attempt: (CGPoint) -> (refused: Refusal?, posted: Bool))
    -> (posted: CGPoint?, blocked: Int, failed: (point: CGPoint, refused: Refusal)?) {
    var blocked = 0
    for point in points {
        let result = attempt(point)
        guard let refused = result.refused else { return (point, blocked, nil) }
        if result.posted || refused.second != .foreignWindowAtPoint {
            return (nil, blocked, (point, refused))
        }
        blocked += 1
    }
    return (nil, blocked, points.last.map { ($0, (.foreignWindowAtPoint, .foreignWindowAtPoint)) })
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

    func send(_ event: CGEvent?, at location: CGPoint) -> Refusal? {
        guard let event, CGPreflightPostEventAccess() else { stop("event posting access unavailable") }
        var displayCount: UInt32 = 0
        guard CGGetDisplaysWithPoint(location, 0, nil, &displayCount) == .success, displayCount > 0
        else { stop("event point is not on a display") }
        event.location = location
        event.setIntegerValueField(.mouseEventWindowUnderMousePointer, value: Int64(windowID))
        event.setIntegerValueField(.mouseEventWindowUnderMousePointerThatCanHandleThisEvent, value: Int64(windowID))
        func currentReason() -> UnsafeReason? {
            let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]]
            let foreground = NSRunningApplication(processIdentifier: pid)?.isActive == true
                && NSWorkspace.shared.frontmostApplication?.processIdentifier == pid
            return obstructionReason(pid: pid, windowID: windowID, bounds: bounds, point: location,
                                     windows: windows, foreground: foreground)
        }
        // ponytail: WindowServer offers no atomic check-and-post here; keep them in-process and PID-scoped.
        return postOnceProven(currentReason, pause: { usleep(300_000) },
                              post: { event.postToPid(pid) })
    }

    func stopRefused(_ refused: Refusal, at location: CGPoint, coverage: String = "") -> Never {
        let detail = refused.first == refused.second
            ? "reason=\(refused.second.rawValue)"
            : "reason=\(refused.second.rawValue) first=\(refused.first.rawValue)"
        stop("pid \(pid) window \(windowID) not proven foreground and unobstructed at \(location); "
             + detail + coverage)
    }

    func mouse(_ type: CGEventType, at location: CGPoint) -> Refusal? {
        send(CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: location,
                     mouseButton: .left), at: location)
    }

    var wrote = point
    if args[1] == "click" {
        if let refused = mouse(.mouseMoved, at: point) { stopRefused(refused, at: point) }
        usleep(120_000)
        for type in [CGEventType.leftMouseDown, .leftMouseUp] {
            if let refused = mouse(type, at: point) { stopRefused(refused, at: point) }
        }
    } else {
        let candidates = scrollPoints(around: point, in: bounds)
        guard !candidates.isEmpty else { stop("no interior scroll point in the captured window") }
        let outcome = postScrollProbed(points: candidates) { candidate in
            if let refused = mouse(.mouseMoved, at: candidate) { return (refused, false) }
            // Let GPUI update its scroll hitbox before the first wheel event.
            usleep(350_000)
            for _ in 0..<4 {
                let event = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1,
                                    wheel1: lines * 8, wheel2: 0, wheel3: 0)
                event?.setIntegerValueField(.scrollWheelEventIsContinuous, value: 1)
                if let refused = send(event, at: candidate) { return (refused, true) }
                usleep(50_000)
            }
            return (nil, true)
        }
        if let posted = outcome.posted {
            wrote = posted
        } else if let failed = outcome.failed {
            let coverage = outcome.blocked == candidates.count
                ? " points_blocked=\(outcome.blocked)/\(candidates.count)" : ""
            stopRefused(failed.refused, at: failed.point, coverage: coverage)
        }
        usleep(500_000)
    }
    print("posted \(args[1]) to pid=\(pid) window=\(windowID) at \(wrote)")
}

#if !HOSTED_INPUT_FIXTURES
runHostedInput()
#endif
