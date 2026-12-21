// Accessibility-only input for the disposable Keychain reauthorization trial.
//
// Usage:
//   xcrun swift credentials-prompt-ax.swift inspect <pid>
//   xcrun swift credentials-prompt-ax.swift fill <pid>        # password on stdin
//   xcrun swift credentials-prompt-ax.swift press-allow <pid>
//
// A positive disposable-guest guard runs before any Accessibility read or
// write: the explicit opt-in is not enough on its own, the process must also
// see an Apple Virtualization guest (kern.hv_vmm_present=1, hw.model
// VirtualMac*), matching the disposable Tart guest or hosted macOS runner.
//
// The target must be the system authorization dialog (bundle
// com.apple.SecurityAgent). Input is limited to the one window whose text
// names the trial item `ai.alloto.desktop`: the single password text field
// that accompanies the exact `Password:` label and the button whose title is
// exactly `Allow` (never "Always Allow"). Nothing else is exported: no window
// list, no accessibility tree, no field values, and no unrelated titles. The
// password is read from stdin, never argv.
//
// When secure input or Accessibility refuses the write, the command exits
// non-zero and the caller records the real prompt as blocked instead of
// editing an ACL or claiming an authorization that did not happen.

import ApplicationServices
import AppKit
import Foundation

let ITEM = "ai.alloto.desktop"
let PROMPT_BUNDLE = "com.apple.SecurityAgent"
let ALLOW_TITLE = "Allow"

func fail(_ message: String, _ code: Int32 = 64) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

func environment(_ key: String) -> String {
    ProcessInfo.processInfo.environment[key] ?? ""
}

func sysctlString(_ name: String) -> String? {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var buffer = [CChar](repeating: 0, count: size)
    guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
    return String(cString: buffer)
}

func sysctlFlag(_ name: String) -> Int32? {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return nil }
    return value
}

func requireDisposableGuest() {
    guard environment("ALLOTO_NATIVE_CREDENTIAL_TEST") == "1" else {
        fail("refusing: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment", 77)
    }
    let hosted = environment("GITHUB_ACTIONS") == "true"
        && environment("RUNNER_ENVIRONMENT") == "github-hosted"
    let disposable = environment("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1"
    guard hosted || disposable else {
        fail("refusing outside a GitHub-hosted runner or a disposable Tart VM", 77)
    }
    guard sysctlFlag("kern.hv_vmm_present") == 1 else {
        fail("refusing outside a virtual guest: kern.hv_vmm_present is not 1", 77)
    }
    guard let model = sysctlString("hw.model"), model.hasPrefix("VirtualMac") else {
        fail("refusing outside an Apple Virtualization guest: hw.model is not VirtualMac*", 77)
    }
}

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

func children(_ element: AXUIElement) -> [AXUIElement] {
    attribute(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
}

// Read only the strings needed to identify the trial item, never a secure
// field value. The collected text stays in this process.
func textFragments(_ element: AXUIElement, depth: Int, into fragments: inout [String]) {
    guard depth < 12 else { return }
    let currentRole = role(element)
    let currentTitle = title(element)
    if !currentTitle.isEmpty {
        fragments.append(currentTitle)
    }
    if currentRole != "AXSecureTextField" && currentRole != "AXTextField",
       let value = attribute(element, kAXValueAttribute) as? String,
       !value.isEmpty {
        fragments.append(value)
    }
    for child in children(element) {
        textFragments(child, depth: depth + 1, into: &fragments)
    }
}

func find(_ element: AXUIElement, depth: Int, where predicate: (AXUIElement) -> Bool) -> AXUIElement? {
    if predicate(element) { return element }
    guard depth < 12 else { return nil }
    for child in children(element) {
        if let match = find(child, depth: depth + 1, where: predicate) {
            return match
        }
    }
    return nil
}

func trialWindow(_ app: AXUIElement) -> AXUIElement? {
    let listed = attribute(app, kAXWindowsAttribute) as? [AXUIElement] ?? []
    let windows = listed.isEmpty
        ? children(app).filter { role($0) == "AXWindow" }
        : listed
    var matching: [AXUIElement] = []
    for window in windows {
        var fragments: [String] = []
        textFragments(window, depth: 0, into: &fragments)
        if fragments.contains(where: { $0.contains(ITEM) }) {
            matching.append(window)
        }
    }
    // One throwaway keychain means one trial dialog. Two matches are
    // ambiguous, so do not guess.
    return matching.count == 1 ? matching[0] : nil
}

func passwordField(_ window: AXUIElement) -> AXUIElement? {
    var fragments: [String] = []
    textFragments(window, depth: 0, into: &fragments)
    guard fragments.contains("Password:") else { return nil }
    var fields: [AXUIElement] = []
    collectFields(window, depth: 0, into: &fields)
    // The trial dialog has exactly one password field. Anything else is not
    // the dialog this trial verified, so do not guess.
    guard fields.count == 1 else { return nil }
    return fields[0]
}

func collectFields(_ element: AXUIElement, depth: Int, into fields: inout [AXUIElement]) {
    guard depth < 12 else { return }
    if role(element) == "AXSecureTextField" || role(element) == "AXTextField" {
        fields.append(element)
    }
    for child in children(element) {
        collectFields(child, depth: depth + 1, into: &fields)
    }
}

func allowButton(_ window: AXUIElement) -> AXUIElement? {
    find(window, depth: 0, where: {
        role($0) == "AXButton" && title($0) == ALLOW_TITLE
    })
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

func emit(_ payload: [String: Any], exitCode: Int32 = 0) -> Never {
    let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    if let data {
        print(String(decoding: data, as: UTF8.self))
    }
    exit(exitCode)
}

requireDisposableGuest()

guard CommandLine.arguments.count >= 3,
      let pid = pid_t(CommandLine.arguments[2]), pid > 0
else {
    fail("usage: credentials-prompt-ax.swift inspect|fill|press-allow <pid>")
}

guard NSRunningApplication(processIdentifier: pid)?.bundleIdentifier == PROMPT_BUNDLE else {
    fail("refusing: pid \(pid) is not the system authorization dialog", 3)
}

let app = AXUIElementCreateApplication(pid)
AXUIElementSetMessagingTimeout(app, 5.0)
guard AXIsProcessTrusted() else {
    fail("refusing: Accessibility is not authorized in this guest", 3)
}
guard let window = trialWindow(app) else {
    emit(["status": "dialog-not-found", "bundle": PROMPT_BUNDLE, "item": ITEM], exitCode: 3)
}
let field = passwordField(window)
let button = allowButton(window)
let command = CommandLine.arguments[1]

switch command {
case "inspect":
    emit([
        "status": "ok",
        "bundle": PROMPT_BUNDLE,
        "item": ITEM,
        "secure_field": field != nil,
        "allow_button": button != nil,
    ])
case "fill":
    guard let field else {
        emit(["status": "field-not-found", "field": "password"], exitCode: 3)
    }
    let data = FileHandle.standardInput.readDataToEndOfFile()
    var password = String(decoding: data, as: UTF8.self)
    while password.hasSuffix("\n") || password.hasSuffix("\r") {
        password.removeLast()
    }
    guard !password.isEmpty else {
        fail("refusing: the trial password must arrive on stdin", 64)
    }
    let status = AXUIElementSetAttributeValue(
        field, kAXValueAttribute as CFString, password as CFTypeRef
    )
    emit([
        "status": statusName(status),
        "role": role(field),
        "window": "trial-item",
    ], exitCode: status == .success ? 0 : 4)
case "press-allow":
    guard let button else {
        emit(["status": "button-not-found", "title": ALLOW_TITLE], exitCode: 3)
    }
    let status = AXUIElementPerformAction(button, kAXPressAction as CFString)
    emit([
        "status": statusName(status),
        "title": ALLOW_TITLE,
        "window": "trial-item",
    ], exitCode: status == .success ? 0 : 4)
default:
    fail("unknown command: \(command)")
}
