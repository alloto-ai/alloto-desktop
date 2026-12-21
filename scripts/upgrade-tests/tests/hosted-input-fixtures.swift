let capture = CGRect(x: 10, y: 20, width: 800, height: 600)
let point = CGPoint(x: 100, y: 100)
func window(_ id: UInt32, _ pid: Int32, _ layer: Int, _ rect: CGRect) -> [String: Any] {
    [kCGWindowNumber as String: id, kCGWindowOwnerPID as String: pid,
     kCGWindowLayer as String: layer, kCGWindowBounds as String: rect.dictionaryRepresentation]
}
let target = window(42, 123, 0, capture)
let overlay = window(50, 99, 20, CGRect(x: 80, y: 80, width: 80, height: 80))
let samePIDOverlay = window(50, 123, 20, capture)
let cases: [(String, [[String: Any]]?, Bool, CGPoint, Int)] = [
    ("clear", [target], true, point, 1),
    ("foreign overlay appeared after prior post", [overlay, target], true, point, 0),
    ("overlay behind target", [target, overlay], true, point, 1),
    ("same PID overlay", [samePIDOverlay, target], true, point, 0),
    ("overlay away from event point", [overlay, target], true, CGPoint(x: 200, y: 200), 1),
    ("replacement window", [window(43, 123, 0, capture)], true, point, 0),
    ("wrong owner", [window(42, 99, 0, capture)], true, point, 0),
    ("second main window", [target, window(43, 123, 0, capture)], true, point, 0),
    ("background", [target], false, point, 0),
    ("bounds changed", [window(42, 123, 0, capture.offsetBy(dx: 5, dy: 0))], true, point, 0),
    ("outside captured bounds", [target], true, .zero, 0),
    ("unavailable list", nil, true, point, 0),
    ("unprovable bounds of front window", [[:], target], true, point, 0),
]
for (label, windows, foreground, location, expectedPosts) in cases {
    var posts = 0
    let accepted = postIfUnobstructed(pid: 123, windowID: 42, bounds: capture,
                                    point: location, windows: windows, foreground: foreground) {
        posts += 1
    }
    guard posts == expectedPosts, accepted == (expectedPosts == 1) else {
        FileHandle.standardError.write(Data("\(label): posted \(posts), expected \(expectedPosts)\n".utf8))
        exit(1)
    }
}
print("inert input fixtures passed")
