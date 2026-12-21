// Inspect the Accessibility tree of one running process (read-only).
//
// Usage:
//   xcrun swift macos-ax-tree.swift trusted
//       -> prints "trusted=true" or "trusted=false" for this helper process
//   xcrun swift macos-ax-tree.swift tree <pid> [maxdepth]
//       -> prints a JSON array of {role, subrole, title, value, description,
//          identifier, x, y, width, height} in top-to-bottom tree order
//   xcrun swift macos-ax-tree.swift press <pid> <x> <y>
//       -> reads the element at the screen point and performs AXPress
//   xcrun swift macos-ax-tree.swift press-name <pid> <text> [exact|contains]
//       -> finds the first exposed element whose title, value, description or
//          identifier matches, then performs AXPress
//
// This helper only reads metadata and (for `press`) requests the standard
// AXPress action on an element the application itself exposes. It never uses
// private APIs. A process without Accessibility trust gets exit 4 for
// `tree`/`press` with a message containing "not trusted".

import ApplicationServices
import Foundation

guard CommandLine.arguments.count >= 2 else {
    FileHandle.standardError.write(Data("usage: macos-ax-tree.swift trusted|tree|press ...\n".utf8))
    exit(64)
}

func attribute(_ element: AXUIElement, _ name: String) -> AnyObject? {
    var value: CFTypeRef?
    let status = AXUIElementCopyAttributeValue(element, name as CFString, &value)
    guard status == .success else { return nil }
    return value
}

func stringAttribute(_ element: AXUIElement, _ name: String) -> String? {
    guard let value = attribute(element, name) else { return nil }
    if let text = value as? String { return text }
    if let number = value as? NSNumber { return number.stringValue }
    return nil
}

func frame(_ element: AXUIElement) -> [String: Double]? {
    guard let positionValue = attribute(element, kAXPositionAttribute),
          let sizeValue = attribute(element, kAXSizeAttribute)
    else { return nil }
    var point = CGPoint.zero
    var size = CGSize.zero
    guard CFGetTypeID(positionValue) == AXValueGetTypeID(),
          CFGetTypeID(sizeValue) == AXValueGetTypeID(),
          AXValueGetValue(positionValue as! AXValue, .cgPoint, &point),
          AXValueGetValue(sizeValue as! AXValue, .cgSize, &size)
    else { return nil }
    return ["x": Double(point.x), "y": Double(point.y),
            "width": Double(size.width), "height": Double(size.height)]
}

let command = CommandLine.arguments[1]

if command == "trusted" {
    print("trusted=\(AXIsProcessTrusted() ? "true" : "false")")
    exit(0)
}

guard CommandLine.arguments.count >= 3, let pid = Int32(CommandLine.arguments[2]), pid > 0 else {
    FileHandle.standardError.write(Data("missing or invalid pid\n".utf8))
    exit(64)
}

guard AXIsProcessTrusted() else {
    FileHandle.standardError.write(Data("process is not trusted for Accessibility\n".utf8))
    exit(4)
}

let app = AXUIElementCreateApplication(pid)

if command == "tree" {
    let maxDepth = CommandLine.arguments.count > 3 ? (Int(CommandLine.arguments[3]) ?? 12) : 12
    var rows: [[String: Any]] = []
    var visited = 0
    func walk(_ element: AXUIElement, _ depth: Int) {
        guard depth <= maxDepth, visited < 4000 else { return }
        visited += 1
        var row: [String: Any] = [:]
        if let role = stringAttribute(element, kAXRoleAttribute) { row["role"] = role }
        if let subrole = stringAttribute(element, kAXSubroleAttribute) { row["subrole"] = subrole }
        if let title = stringAttribute(element, kAXTitleAttribute), !title.isEmpty { row["title"] = title }
        if let value = stringAttribute(element, kAXValueAttribute), !value.isEmpty { row["value"] = value }
        if let description = stringAttribute(element, kAXDescriptionAttribute), !description.isEmpty {
            row["description"] = description
        }
        if let identifier = stringAttribute(element, kAXIdentifierAttribute), !identifier.isEmpty {
            row["identifier"] = identifier
        }
        if let help = stringAttribute(element, kAXHelpAttribute), !help.isEmpty { row["help"] = help }
        if let bounds = frame(element) { row.merge(bounds) { current, _ in current } }
        row["depth"] = depth
        rows.append(row)
        if let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
            for child in children { walk(child, depth + 1) }
        }
    }
    walk(app, 0)
    let data = try JSONSerialization.data(withJSONObject: rows, options: [.sortedKeys])
    print(String(decoding: data, as: UTF8.self))
    exit(0)
}

if command == "press" {
    guard CommandLine.arguments.count == 5,
          let x = Double(CommandLine.arguments[3]),
          let y = Double(CommandLine.arguments[4])
    else {
        FileHandle.standardError.write(Data("usage: macos-ax-tree.swift press <pid> <x> <y>\n".utf8))
        exit(64)
    }
    var target: AXUIElement?
    let status = AXUIElementCopyElementAtPosition(app, Float(x), Float(y), &target)
    guard status == .success, let element = target else {
        FileHandle.standardError.write(Data("no element at position (\(x), \(y)): AX error \(status.rawValue)\n".utf8))
        exit(5)
    }
    let press = AXUIElementPerformAction(element, kAXPressAction as CFString)
    if press != .success {
        FileHandle.standardError.write(Data("AXPress failed: AX error \(press.rawValue)\n".utf8))
        exit(5)
    }
    let role = stringAttribute(element, kAXRoleAttribute) ?? ""
    let title = stringAttribute(element, kAXTitleAttribute) ?? ""
    let description = stringAttribute(element, kAXDescriptionAttribute) ?? ""
    print("pressed role=\(role) title=\(title) description=\(description)")
    exit(0)
}

if command == "press-name" {
    guard CommandLine.arguments.count >= 4 else {
        FileHandle.standardError.write(Data("usage: macos-ax-tree.swift press-name <pid> <text> [exact|contains]\n".utf8))
        exit(64)
    }
    let needle = CommandLine.arguments[3].lowercased()
    let mode = CommandLine.arguments.count > 4 ? CommandLine.arguments[4] : "exact"
    var matches: [[String: Any]] = []
    var target: AXUIElement?
    var visited = 0
    func walk(_ element: AXUIElement, _ depth: Int) {
        guard depth <= 20, visited < 6000 else { return }
        visited += 1
        let fields = [stringAttribute(element, kAXTitleAttribute),
                      stringAttribute(element, kAXValueAttribute),
                      stringAttribute(element, kAXDescriptionAttribute),
                      stringAttribute(element, kAXIdentifierAttribute),
                      stringAttribute(element, kAXHelpAttribute)]
            .compactMap { $0?.lowercased() }
        let hit = fields.contains { field in
            mode == "contains" ? field.contains(needle) : field == needle
        }
        if hit {
            var row: [String: Any] = [:]
            if let role = stringAttribute(element, kAXRoleAttribute) { row["role"] = role }
            if let title = stringAttribute(element, kAXTitleAttribute) { row["title"] = title }
            if let value = stringAttribute(element, kAXValueAttribute) { row["value"] = value }
            if let description = stringAttribute(element, kAXDescriptionAttribute) {
                row["description"] = description
            }
            if let identifier = stringAttribute(element, kAXIdentifierAttribute) {
                row["identifier"] = identifier
            }
            if let help = stringAttribute(element, kAXHelpAttribute) { row["help"] = help }
            if let bounds = frame(element) { row.merge(bounds) { current, _ in current } }
            matches.append(row)
            if target == nil { target = element }
        }
        if let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
            for child in children { walk(child, depth + 1) }
        }
    }
    walk(app, 0)
    guard let element = target else {
        FileHandle.standardError.write(Data("no exposed element matched \(needle) (\(mode))\n".utf8))
        exit(5)
    }
    let status = AXUIElementPerformAction(element, kAXPressAction as CFString)
    let output: [String: Any] = [
        "pressed": status == .success,
        "ax_error": Int(status.rawValue),
        "match_count": matches.count,
        "matches": Array(matches.prefix(20)),
    ]
    let data = try JSONSerialization.data(withJSONObject: output, options: [.sortedKeys])
    print(String(decoding: data, as: UTF8.self))
    exit(status == .success ? 0 : 5)
}

FileHandle.standardError.write(Data("unknown command \(command)\n".utf8))
exit(64)
