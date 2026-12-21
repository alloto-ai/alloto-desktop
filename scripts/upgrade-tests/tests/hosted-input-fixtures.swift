let capture = CGRect(x: 10, y: 20, width: 800, height: 600)
let point = CGPoint(x: 100, y: 100)
func window(_ id: UInt32, _ pid: Int32, _ layer: Int, _ rect: CGRect) -> [String: Any] {
    [kCGWindowNumber as String: id, kCGWindowOwnerPID as String: pid,
     kCGWindowLayer as String: layer, kCGWindowBounds as String: rect.dictionaryRepresentation]
}
let target = window(42, 123, 0, capture)
let overlay = window(50, 99, 20, CGRect(x: 80, y: 80, width: 80, height: 80))
let samePIDOverlay = window(50, 123, 20, capture)
let cases: [(String, [[String: Any]]?, Bool, CGPoint, Int, UnsafeReason?)] = [
    ("clear", [target], true, point, 1, nil),
    ("foreign overlay appeared after prior post", [overlay, target], true, point, 0,
     .foreignWindowAtPoint),
    ("overlay behind target", [target, overlay], true, point, 1, nil),
    ("same PID overlay", [samePIDOverlay, target], true, point, 0, .foreignWindowAtPoint),
    ("overlay away from event point", [overlay, target], true, CGPoint(x: 200, y: 200), 1, nil),
    ("replacement window", [window(43, 123, 0, capture)], true, point, 0,
     .sameProcessOtherLayerZeroWindow),
    ("wrong owner", [window(42, 99, 0, capture)], true, point, 0, .targetWindowAbsent),
    ("second main window", [target, window(43, 123, 0, capture)], true, point, 0,
     .sameProcessExtraLayerZeroWindow),
    ("background", [target], false, point, 0, .foregroundUnproven),
    ("bounds changed", [window(42, 123, 0, capture.offsetBy(dx: 5, dy: 0))], true, point, 0,
     .targetBoundsChanged),
    ("outside captured bounds", [target], true, .zero, 0, .pointOutsideCapturedBounds),
    ("unavailable list", nil, true, point, 0, .windowListUnavailable),
    ("unprovable bounds of front window", [[:], target], true, point, 0,
     .windowMetadataUnreadable),
]
for (label, windows, foreground, location, expectedPosts, expectedReason) in cases {
    var posts = 0
    let accepted = postIfUnobstructed(pid: 123, windowID: 42, bounds: capture,
                                    point: location, windows: windows, foreground: foreground) {
        posts += 1
    }
    let reason = obstructionReason(pid: 123, windowID: 42, bounds: capture, point: location,
                                   windows: windows, foreground: foreground)
    guard posts == expectedPosts, accepted == (expectedPosts == 1), reason == expectedReason else {
        FileHandle.standardError.write(Data(
            "\(label): posted \(posts), reason \(String(describing: reason))\n".utf8))
        exit(1)
    }
}

func checkRefresh(_ label: String, _ verdicts: [UnsafeReason?], posts expectedPosts: Int,
                  pauses expectedPauses: Int, reason expectedReason: (UnsafeReason, UnsafeReason)?) {
    var remaining = verdicts
    var posts = 0
    var pauses = 0
    let refused = postOnceProven({ remaining.removeFirst() }, pause: { pauses += 1 },
                                 post: { posts += 1 })
    let reasonMatches = refused.map {
        $0.first == expectedReason?.0 && $0.second == expectedReason?.1
    } ?? (expectedReason == nil)
    guard posts == expectedPosts, pauses == expectedPauses, reasonMatches, remaining.isEmpty else {
        FileHandle.standardError.write(Data(
            ("refresh \(label): posted \(posts), pauses \(pauses), "
             + "reason \(String(describing: refused))\n").utf8))
        exit(1)
    }
}
// A safe verdict posts at once; an unsafe one is revalidated at most once, and
// no event is posted on either unsafe verdict.
checkRefresh("safe", [nil], posts: 1, pauses: 0, reason: nil)
checkRefresh("cleared after one refresh", [.targetBoundsChanged, nil], posts: 1, pauses: 1,
             reason: nil)
checkRefresh("still obstructed", [.foreignWindowAtPoint, .foregroundUnproven], posts: 0,
             pauses: 1, reason: (.foreignWindowAtPoint, .foregroundUnproven))
print("inert input fixtures passed")
