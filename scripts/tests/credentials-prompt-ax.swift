// Accessibility fallback for the disposable Keychain reauthorization trial.
//
// Usage:
//   xcrun swift credentials-prompt-ax.swift tree <pid>
//   xcrun swift credentials-prompt-ax.swift fill <pid> <text>
//   xcrun swift credentials-prompt-ax.swift press <pid> <title>
//
// This helper never prints a secure field value. It is only used in a
// disposable guest after the real SecurityAgent prompt is observed. If the
// protected prompt refuses accessibility writes, the caller records the
// returned error instead of editing a keychain ACL or claiming success.

import ApplicationServices
import AppKit
import Foundation

func attribute(_ element: AXUIElement, _ name: String) -> AnyObject? {
    var value: AnyObject?
    let status = AXUIElementCopyAttributeValue(element, name as CFString, &value)
    return status == .success ? value : nil
}

func role(_ element: AXUIElement) -> String {
    attribute(element, kAXRoleAttribute) as? String ?? ""
}

func title(_ element: AXUIElement) -> String {
    (attribute(element, kAXTitleAttribute) as? String)
        ?? (attribute(element, kAXDescriptionAttribute) as? String)
        ?? ""
}

func walk(_ element: AXUIElement, depth: Int, into rows: inout [[String: Any]]) {
    let currentRole = role(element)
    var row: [String: Any] = [
        "depth": depth,
        "role": currentRole,
        "title": title(element),
    ]
    if currentRole != "AXSecureTextField" {
        if let value = attribute(element, kAXValueAttribute) as? String {
            row["value"] = value.count > 120 ? String(value.prefix(120)) : value
        }
    }
    rows.append(row)
    guard depth < 12 else { return }
    if let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
        for child in children {
            walk(child, depth: depth + 1, into: &rows)
        }
    }
}

func find(_ element: AXUIElement, depth: Int, where predicate: (AXUIElement) -> Bool) -> AXUIElement? {
    if predicate(element) { return element }
    guard depth < 12 else { return nil }
    if let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
        for child in children {
            if let match = find(child, depth: depth + 1, where: predicate) {
                return match
            }
        }
    }
    return nil
}

func statusName(_ status: AXError) -> String {
    switch status {
    case .success: return "success"
    case .failure: return "failure"
    case .illegalArgument: return "illegalArgument"
    case .invalidUIElement: return "invalidUIElement"
    case .invalidUIElementObserver: return "invalidUIElementObserver"
    case .cannotComplete: return "cannotComplete"
    case .attributeUnsupported: return "attributeUnsupported"
    case .actionUnsupported: return "actionUnsupported"
    case .notificationUnsupported: return "notificationUnsupported"
    case .notImplemented: return "notImplemented"
    case .notificationAlreadyRegistered: return "notificationAlreadyRegistered"
    case .notificationNotRegistered: return "notificationNotRegistered"
    case .apiDisabled: return "apiDisabled"
    case .noValue: return "noValue"
    case .parameterizedAttributeUnsupported: return "parameterizedAttributeUnsupported"
    case .notEnoughPrecision: return "notEnoughPrecision"
    @unknown default: return "unknown(\(status.rawValue))"
    }
}

guard CommandLine.arguments.count >= 3,
      let pid = pid_t(CommandLine.arguments[2]), pid > 0
else {
    FileHandle.standardError.write(Data("usage: credentials-prompt-ax.swift tree|fill|press <pid> [text|title]\n".utf8))
    exit(64)
}

let app = AXUIElementCreateApplication(pid)
let trusted = AXIsProcessTrusted()
let command = CommandLine.arguments[1]

switch command {
case "tree":
    var rows: [[String: Any]] = []
    walk(app, depth: 0, into: &rows)
    let data = try JSONSerialization.data(withJSONObject: [
        "trusted": trusted,
        "pid": Int(pid),
        "elements": rows,
    ], options: [.sortedKeys])
    print(String(decoding: data, as: UTF8.self))
    exit(0)
case "fill":
    guard CommandLine.arguments.count == 4 else {
        FileHandle.standardError.write(Data("usage: credentials-prompt-ax.swift fill <pid> <text>\n".utf8))
        exit(64)
    }
    guard let field = find(app, depth: 0, where: {
        role($0) == "AXSecureTextField" || role($0) == "AXTextField"
    }) else {
        print("{\"trusted\":\(trusted),\"status\":\"field-not-found\"}")
        exit(3)
    }
    let status = AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString,
                                              CommandLine.arguments[3] as CFTypeRef)
    print("{\"trusted\":\(trusted),\"status\":\"\(statusName(status))\",\"role\":\"\(role(field))\"}")
    exit(status == .success ? 0 : 4)
case "press":
    guard CommandLine.arguments.count == 4 else {
        FileHandle.standardError.write(Data("usage: credentials-prompt-ax.swift press <pid> <title>\n".utf8))
        exit(64)
    }
    let wanted = CommandLine.arguments[3]
    guard let button = find(app, depth: 0, where: {
        role($0) == "AXButton" && title($0) == wanted
    }) else {
        print("{\"trusted\":\(trusted),\"status\":\"button-not-found\",\"title\":\"\(wanted)\"}")
        exit(3)
    }
    let status = AXUIElementPerformAction(button, kAXPressAction as CFString)
    print("{\"trusted\":\(trusted),\"status\":\"\(statusName(status))\",\"title\":\"\(wanted)\"}")
    exit(status == .success ? 0 : 4)
default:
    FileHandle.standardError.write(Data("unknown command\n".utf8))
    exit(64)
}
