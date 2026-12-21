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

// A scroll tries a small fixed interior set of the same captured window, and
// only moves on after an event-free foreign-at-point refusal.
func checkScroll(_ label: String, windows: [[String: Any]], foreground: Bool = true,
                 posts expectedPosts: [CGPoint], blocked expectedBlocked: Int,
                 probes expectedProbes: Int, failure expectedFailure: CGPoint?) {
    let candidates = scrollPoints(around: CGPoint(x: 410, y: 320), in: capture)
    guard candidates.first == CGPoint(x: 410, y: 320), candidates.count == 4,
          candidates == scrollPoints(around: CGPoint(x: 410, y: 320), in: capture),
          candidates.allSatisfy({ capture.contains($0) })
    else {
        FileHandle.standardError.write(Data("scroll candidates \(label): \(candidates)\n".utf8))
        exit(1)
    }
    var posts: [CGPoint] = []
    var probes = 0
    let outcome = postScrollProbed(points: candidates) { point in
        probes += 1
        guard let reason = obstructionReason(pid: 123, windowID: 42, bounds: capture,
                                             point: point, windows: windows, foreground: foreground)
        else {
            posts.append(point)
            return (nil, true)
        }
        return ((reason, reason), false)
    }
    guard posts == expectedPosts, outcome.blocked == expectedBlocked, probes == expectedProbes,
          outcome.failed?.point == expectedFailure, (outcome.posted != nil) == (expectedFailure == nil)
    else {
        FileHandle.standardError.write(Data(
            ("scroll \(label): posts \(posts), blocked \(outcome.blocked), probes \(probes), "
             + "posted \(String(describing: outcome.posted)), "
             + "failed \(String(describing: outcome.failed))\n").utf8))
        exit(1)
    }
}
let centreOnly = window(60, 99, 20, CGRect(x: 380, y: 280, width: 60, height: 80))
checkScroll("centre clear", windows: [target], posts: [CGPoint(x: 410, y: 320)],
            blocked: 0, probes: 1, failure: nil)
checkScroll("foreign at centre only", windows: [centreOnly, target],
            posts: [CGPoint(x: 210, y: 320)], blocked: 1, probes: 2, failure: nil)
checkScroll("every interior point blocked", windows: [window(60, 99, 20, capture), target],
            posts: [], blocked: 4, probes: 4, failure: CGPoint(x: 410, y: 470))
checkScroll("other reason stops at the first point", windows: [target], foreground: false,
            posts: [], blocked: 0, probes: 1, failure: CGPoint(x: 410, y: 320))
// A refusal after an event was posted cannot be undone, so probing stops there.
var partialProbes = 0
let partial = postScrollProbed(points: scrollPoints(around: CGPoint(x: 410, y: 320), in: capture)) {
    point in
    partialProbes += 1
    return ((.targetBoundsChanged, .targetBoundsChanged), point == CGPoint(x: 410, y: 320))
}
guard partial.posted == nil, partial.failed?.point == CGPoint(x: 410, y: 320), partialProbes == 1,
      partial.blocked == 0
else {
    FileHandle.standardError.write(Data("scroll after an event: \(partial)\n".utf8))
    exit(1)
}

// The AppKit mouse-down hit test is read-only and only runs at the point the
// guard already refused. It flips the Quartz top-left event point into AppKit
// screen space using the primary screen height, accepts the mapping only when
// exactly one screen contains it, and reports a category only.
func hitFailure(_ label: String, _ detail: String) -> Never {
    FileHandle.standardError.write(Data("hit test \(label): \(detail)\n".utf8))
    exit(1)
}
let primaryScreen = CGRect(x: 0, y: 0, width: 1600, height: 1000)
let secondScreen = CGRect(x: 1600, y: 0, width: 1200, height: 900)
guard let flipped = appKitScreenPoint(quartz: CGPoint(x: 10, y: 20),
                                      primaryFrame: primaryScreen,
                                      screens: [primaryScreen, secondScreen]),
      flipped == CGPoint(x: 10, y: 980)
else { hitFailure("flip", "quartz (10,20) did not land at AppKit (10,980)") }
guard appKitScreenPoint(quartz: CGPoint(x: 10, y: 5000), primaryFrame: primaryScreen,
                        screens: [primaryScreen, secondScreen]) == nil
else { hitFailure("off screen", "an off-display point was accepted") }
guard appKitScreenPoint(quartz: CGPoint(x: 10, y: 20), primaryFrame: primaryScreen,
                        screens: [primaryScreen, primaryScreen]) == nil
else { hitFailure("ambiguous", "two screens containing the point were accepted") }

func checkCategory(_ label: String, hit: Int, known: Set<CGWindowID>, expected: HitCategory) {
    guard classifyHitCategory(hit: hit, expected: 42, earlierOverlaps: known) == expected else {
        hitFailure(label, "hit \(hit) was not \(expected.rawValue)")
    }
}
checkCategory("expected", hit: 42, known: [60], expected: .expectedWindow)
checkCategory("known overlap", hit: 60, known: [60], expected: .earlierOverlap)
checkCategory("no window", hit: 0, known: [60], expected: .inconclusive)
checkCategory("unknown window", hit: 77, known: [60], expected: .inconclusive)

// Exactly one AppKit query, at the converted point, and only when the point
// mapping is proven. Missing screens never reach the native query.
func checkHit(_ label: String, entryPoint: CGPoint, screens: [CGRect],
              expectedCalls: Int, hit: Int, known: Set<CGWindowID>,
              expected: HitCategory) {
    var calls: [CGPoint] = []
    let category = appKitHitCategory(
        quartzPoint: entryPoint, expected: 42, earlierOverlaps: known,
        primaryFrame: primaryScreen, screens: screens,
        windowNumberAt: { point, below in
            calls.append(point)
            guard below == 0 else { hitFailure(label, "hit test excluded windows \(below)") }
            return hit
        })
    guard category == expected, calls.count == expectedCalls else {
        hitFailure(label, "category \(category.rawValue), calls \(calls.count)")
    }
    if expectedCalls == 1, calls[0] != CGPoint(x: entryPoint.x, y: primaryScreen.maxY - entryPoint.y) {
        hitFailure(label, "queried \(calls[0]) not the converted point")
    }
}
checkHit("one query at the point", entryPoint: CGPoint(x: 410, y: 320),
         screens: [primaryScreen, secondScreen], expectedCalls: 1, hit: 42, known: [],
         expected: .expectedWindow)
checkHit("no screen, no query", entryPoint: CGPoint(x: 10, y: 5000),
         screens: [primaryScreen], expectedCalls: 0, hit: 42, known: [], expected: .inconclusive)
checkHit("ambiguous screen, no query", entryPoint: CGPoint(x: 10, y: 20),
         screens: [primaryScreen, primaryScreen], expectedCalls: 0, hit: 42, known: [],
         expected: .inconclusive)

// The known overlap set is read-only and front-to-back: only windows in front of
// the target that cover the point, never the target's own or windows behind it.
let diagCapture = CGRect(x: 10, y: 20, width: 800, height: 600)
let diagPoint = CGPoint(x: 100, y: 100)
let frontOverlap = window(60, 99, 20, CGRect(x: 80, y: 80, width: 80, height: 80))
let awayOverlap = window(61, 99, 20, CGRect(x: 700, y: 500, width: 20, height: 20))
func occluders(_ windows: [[String: Any]]) -> Set<CGWindowID>? {
    occludingWindowNumbers(pid: 123, windowID: 42, bounds: diagCapture, point: diagPoint,
                           windows: windows)
}
guard occluders([frontOverlap, target]) == [60],
      occluders([awayOverlap, target]) == [],
      occluders([target, frontOverlap]) == [],
      occluders([frontOverlap]) == nil
else { hitFailure("occluders", "front-to-back overlap set was not exact") }

// The diagnostic prints only the category plus the mouse-down label; it carries
// no window numbers, names, titles, or captures.
for category in [HitCategory.expectedWindow, .earlierOverlap, .inconclusive] {
    let line = hitCategoryLine(category)
    guard line.contains("category=\(category.rawValue)"),
          line.contains("mouse-down hit test"),
          line.contains("not proof of scroll delivery"),
          !line.contains(where: { $0.isNumber })
    else { hitFailure("line", "unsafe or incomplete diagnostic line") }
}
print("inert input fixtures passed")
