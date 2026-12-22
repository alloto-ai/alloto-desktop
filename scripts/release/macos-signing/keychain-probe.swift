// Disposable macOS Keychain fixture for approved Developer ID work.
//
// This is not a product entry point and never uses the Alloto credential store,
// its service/account, the default keychain, or the keychain search list. It
// opens one explicitly supplied scratch keychain and uses only the fixed
// test-only service and accounts below.
//
// Build two distinct binaries:
//
//   swiftc -D PROBE_OLD keychain-probe.swift -o keychain-probe-old
//   swiftc -D PROBE_NEW keychain-probe.swift -o keychain-probe-new
//
// The old variant creates and explicitly adds the synthetic bytes read from
// stdin as both the tested item and a separate sentinel. The new variant
// matches and deletes the tested item, then reads back the sentinel and checks
// absence. Both must be Developer ID signed with the identifier
// `ai.alloto.desktop.keychain-test` (never `ai.alloto.desktop`) and a real team
// identifier. The same Developer ID team is assumed by the external signing
// step; this file checks that a team is present, and the signer/acceptance
// worker must check the exact team.
//
// Safety boundaries:
//   * hosted GitHub Actions markers, a numeric run id/attempt, a runtime Darwin
//     check, and a Developer ID team are required; markers alone never qualify;
//   * the scratch path must be `probe.keychain-db` inside a fresh private
//     `alloto-keychain-probe-<run-id>-<attempt>` directory strictly below
//     RUNNER_TEMP and outside GITHUB_WORKSPACE, owned by the current user;
//   * the directory may not be a symlink and the file may not be a symlink,
//     hard link, multiply linked file, or foreign-owned file;
//   * the writer uses `SecKeychainItemAddNoUI` on an explicit keychain ref.
//     Apple's `SecKeychainAddGenericPassword` and
//     `SecKeychainItemCreateFromContent` fall back to the default keychain when
//     the supplied keychain is absent (Security lib/SecKeychain.cpp and
//     SecKeychainItem.cpp), so they are never used here;
//   * Keychain user interaction is disabled for the whole process, so a
//     missing unlock or ACL authorization fails instead of showing UI;
//   * no default/search-list switch, no ACL edit or reader preauthorization,
//     and no "allow any application" relaxation. The item keeps the normal
//     default access object that trusts its creating application, and silent
//     access itself is the behavior under test;
//   * synthetic bytes arrive only on stdin, are never put in argv, and are
//     never printed. Output is a fixed, redacted JSON line per process;
//   * the probe only emits observations. A qualifying result exists only after
//     the verified hosted workflow has run both builds, matched the emitted
//     directory/file identity, and torn the owned scratch directory down.

import CoreFoundation
import Darwin
import Foundation
import Security

#if PROBE_OLD
private let probeRole = "old"
#elseif PROBE_NEW
private let probeRole = "new"
#else
#error("compile with -D PROBE_OLD or -D PROBE_NEW")
#endif

// Private Security SPI, exported by the framework and used by the `security`
// tool. `SecKeychainItemAddNoUI` adds only to the supplied keychain ref and has
// no default-keychain fallback in Apple's open source.
@_silgen_name("SecKeychainItemCreateNew")
private func secKeychainItemCreateNew(
    _ itemClass: UInt32,
    _ itemCreator: OSType,
    _ length: UInt32,
    _ data: UnsafeRawPointer?,
    _ itemRef: UnsafeMutablePointer<SecKeychainItem?>?
) -> OSStatus

@_silgen_name("SecKeychainItemSetAttribute")
private func secKeychainItemSetAttribute(
    _ itemRef: SecKeychainItem,
    _ attribute: UnsafeMutablePointer<SecKeychainAttribute>
) -> OSStatus

@_silgen_name("SecKeychainItemAddNoUI")
private func secKeychainItemAddNoUI(
    _ keychainRef: SecKeychain,
    _ itemRef: SecKeychainItem
) -> OSStatus

private let testSigningIdentifier = "ai.alloto.desktop.keychain-test"
private let service = "ai.alloto.desktop.keychain-test"
private let account = "probe-v1"
private let sentinelAccount = "probe-sentinel-v1"
private let expectedRepository = "alloto-ai/alloto-desktop"
private let scratchDirectoryPrefix = "alloto-keychain-probe-"
private let scratchFileName = "probe.keychain-db"
private let maxSyntheticBytes = 256

private let genericPasswordItemClass: UInt32 = 0x67656e70          // 'genp'
private let serviceItemAttr: SecKeychainAttrType = 0x73766365    // 'svce'
private let accountItemAttr: SecKeychainAttrType = 0x61636374    // 'acct'
private let itemCreator: OSType = 0x6161706c                     // 'aapl'

private struct Identity: Equatable {
    let dirDevice: UInt64
    let dirInode: UInt64
    let fileDevice: UInt64
    let fileInode: UInt64
}

private struct FileIdentity {
    let device: UInt64
    let inode: UInt64
}

private struct Scratch {
    let url: URL
    let identity: Identity
}

private struct RunnerMarkers {
    let runID: String
    let attempt: String
}

private enum ProbeFailure: Error {
    case refused
    case input
    case keychain(OSStatus)
    case denied(OSStatus)
    case missing
    case mismatch
    case cleanup(OSStatus)
    case inconclusive(OSStatus)
}

private enum ProbeExit: Int32 {
    case ok = 0
    case refused = 2
    case input = 3
    case keychain = 4
    case missing = 10
    case mismatch = 11
    case denied = 12
    case cleanup = 13
    case inconclusive = 14
}

private func emit(_ result: String, status: OSStatus? = nil, identity: Identity? = nil) {
    var line = "{\"probe\":\"\(probeRole)\",\"result\":\"\(result)\""
    if let status {
        line += ",\"status\":\(status)"
    }
    if let identity {
        line += ",\"dir_dev\":\(identity.dirDevice),\"dir_ino\":\(identity.dirInode)"
        line += ",\"file_dev\":\(identity.fileDevice),\"file_ino\":\(identity.fileInode)"
    }
    line += "}"
    print(line)
}

private func requireRunMarker(_ environment: [String: String], _ name: String) throws -> String {
    // Matches [1-9][0-9]{0,19}: numeric, non-zero, and length-bounded.
    guard let value = environment[name],
          !value.isEmpty,
          value.count <= 20,
          value.first != "0",
          value.allSatisfy({ $0.isASCII && $0.isNumber })
    else {
        throw ProbeFailure.refused
    }
    return value
}

private func requireHostedRunner() throws -> RunnerMarkers {
    let environment = ProcessInfo.processInfo.environment
    guard environment["GITHUB_ACTIONS"] == "true",
          environment["RUNNER_ENVIRONMENT"] == "github-hosted",
          environment["RUNNER_OS"] == "macOS",
          environment["GITHUB_REPOSITORY"] == expectedRepository,
          environment["TART_CI"] == nil
    else {
        throw ProbeFailure.refused
    }

    let runID = try requireRunMarker(environment, "GITHUB_RUN_ID")
    let attempt = try requireRunMarker(environment, "GITHUB_RUN_ATTEMPT")

    var system = utsname()
    guard uname(&system) == 0 else { throw ProbeFailure.refused }
    let name = withUnsafeBytes(of: system.sysname) { raw in
        String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
    }
    guard name == "Darwin" else { throw ProbeFailure.refused }
    return RunnerMarkers(runID: runID, attempt: attempt)
}

private func requireTestSignature() throws {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code else {
        throw ProbeFailure.refused
    }

    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
          let staticCode
    else {
        throw ProbeFailure.refused
    }

    var information: CFDictionary?
    let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
    guard SecCodeCopySigningInformation(staticCode, flags, &information) == errSecSuccess,
          let dictionary = information as? [String: Any],
          let identifier = dictionary[kSecCodeInfoIdentifier as String] as? String,
          identifier == testSigningIdentifier,
          let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
          !team.isEmpty
    else {
        throw ProbeFailure.refused
    }
}

private func requireOwnedRegularFile(_ url: URL) throws -> FileIdentity {
    var linkStatus = stat()
    let linked = url.withUnsafeFileSystemRepresentation { pointer -> Int32 in
        guard let pointer else { return -1 }
        return lstat(pointer, &linkStatus)
    }
    guard linked == 0, (linkStatus.st_mode & S_IFMT) != S_IFLNK else {
        throw ProbeFailure.refused
    }

    let descriptor = url.withUnsafeFileSystemRepresentation { pointer -> Int32 in
        guard let pointer else { return -1 }
        return open(pointer, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    }
    guard descriptor >= 0 else { throw ProbeFailure.refused }
    defer { close(descriptor) }

    var status = stat()
    guard fstat(descriptor, &status) == 0,
          (status.st_mode & S_IFMT) == S_IFREG,
          status.st_uid == geteuid(),
          status.st_nlink == 1,
          (status.st_mode & 0o077) == 0,
          status.st_dev == linkStatus.st_dev,
          status.st_ino == linkStatus.st_ino
    else {
        throw ProbeFailure.refused
    }
    return FileIdentity(device: UInt64(status.st_dev), inode: UInt64(status.st_ino))
}

private func requireScratchPath(
    _ raw: String,
    markers: RunnerMarkers
) throws -> Scratch {
    guard raw.hasPrefix("/"), raw.hasSuffix(".keychain-db") else {
        throw ProbeFailure.refused
    }

    let candidate = URL(fileURLWithPath: raw).standardizedFileURL
    guard candidate.lastPathComponent == scratchFileName else {
        throw ProbeFailure.refused
    }

    let environment = ProcessInfo.processInfo.environment
    guard let runnerTemp = environment["RUNNER_TEMP"],
          runnerTemp.hasPrefix("/")
    else {
        throw ProbeFailure.refused
    }
    let tempRoot = URL(fileURLWithPath: runnerTemp).resolvingSymlinksInPath().standardizedFileURL

    let parent = candidate.deletingLastPathComponent().standardizedFileURL
    let expectedName = "\(scratchDirectoryPrefix)\(markers.runID)-\(markers.attempt)"
    guard parent.lastPathComponent == expectedName else { throw ProbeFailure.refused }

    var dirStatus = stat()
    let hasParent = parent.withUnsafeFileSystemRepresentation { pointer -> Bool in
        guard let pointer else { return false }
        return lstat(pointer, &dirStatus) == 0
    }
    guard hasParent,
          (dirStatus.st_mode & S_IFMT) == S_IFDIR,
          dirStatus.st_uid == geteuid(),
          (dirStatus.st_mode & 0o077) == 0
    else {
        throw ProbeFailure.refused
    }

    // The immediate parent is not a symlink. Its canonical path must be a
    // direct child of RUNNER_TEMP and outside the checked-out workspace.
    let realParent = parent.resolvingSymlinksInPath().standardizedFileURL
    let tempPrefix = tempRoot.path.hasSuffix("/") ? tempRoot.path : tempRoot.path + "/"
    guard realParent.path.hasPrefix(tempPrefix),
          realParent.path != tempRoot.path,
          realParent.deletingLastPathComponent().path == tempRoot.path
    else {
        throw ProbeFailure.refused
    }
    if let workspace = environment["GITHUB_WORKSPACE"], workspace.hasPrefix("/") {
        let realWorkspace = URL(fileURLWithPath: workspace).resolvingSymlinksInPath().standardizedFileURL
        let workspacePrefix = realWorkspace.path.hasSuffix("/")
            ? realWorkspace.path
            : realWorkspace.path + "/"
        guard !(realParent.path == realWorkspace.path
                || realParent.path.hasPrefix(workspacePrefix))
        else {
            throw ProbeFailure.refused
        }
    }

    let scratchURL = parent.appendingPathComponent(scratchFileName)
    let fileIdentity = try requireOwnedRegularFile(scratchURL)
    let identity = Identity(
        dirDevice: UInt64(dirStatus.st_dev),
        dirInode: UInt64(dirStatus.st_ino),
        fileDevice: fileIdentity.device,
        fileInode: fileIdentity.inode
    )
    return Scratch(url: scratchURL, identity: identity)
}

private func sampleScratch(
    _ prior: Scratch, markers: RunnerMarkers, afterMutation: Bool = false
) throws -> Scratch {
    // A DB commit can replace the file, not the owned directory anchoring it.
    guard let current = try? requireScratchPath(prior.url.path, markers: markers),
          current.identity.dirDevice == prior.identity.dirDevice,
          current.identity.dirInode == prior.identity.dirInode,
          current.identity.fileDevice == prior.identity.fileDevice,
          afterMutation || current.identity == prior.identity
    else {
        throw ProbeFailure.inconclusive(errSecInvalidKeychain)
    }
    return current
}

private func openKeychain(_ url: URL) throws -> SecKeychain {
    var keychain: SecKeychain?
    let status = url.withUnsafeFileSystemRepresentation { pointer -> OSStatus in
        guard let pointer else { return errSecParam }
        return SecKeychainOpen(pointer, &keychain)
    }
    guard status == errSecSuccess, let keychain else {
        throw ProbeFailure.keychain(status)
    }
    try requireKeychainPath(keychain, equals: url)
    return keychain
}

private func requireKeychainPath(_ keychain: SecKeychain, equals url: URL) throws {
    var length = UInt32(PATH_MAX)
    var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
    let status = buffer.withUnsafeMutableBufferPointer { bytes -> OSStatus in
        SecKeychainGetPath(keychain, &length, bytes.baseAddress!)
    }
    guard status == errSecSuccess, String(cString: buffer) == url.path else {
        throw ProbeFailure.refused
    }
}

private func requireKeychainWritable(_ keychain: SecKeychain) throws {
    var status: SecKeychainStatus = 0
    let result = SecKeychainGetStatus(keychain, &status)
    guard result == errSecSuccess,
          (status & kSecUnlockStateStatus) != 0,
          (status & kSecWritePermStatus) != 0
    else {
        throw ProbeFailure.keychain(result == errSecSuccess ? errSecAuthFailed : result)
    }
}

private func requireItemPath(_ item: SecKeychainItem, equals url: URL) throws {
    var keychain: SecKeychain?
    let status = SecKeychainItemCopyKeychain(item, &keychain)
    guard status == errSecSuccess, let keychain else {
        throw ProbeFailure.inconclusive(status == errSecSuccess ? errSecInvalidKeychain : status)
    }
    guard (try? requireKeychainPath(keychain, equals: url)) != nil else {
        throw ProbeFailure.inconclusive(errSecInvalidKeychain)
    }
}

private func readSyntheticBytes() throws -> Data {
    var data = FileHandle.standardInput.readDataToEndOfFile()
    guard !data.isEmpty, data.count <= maxSyntheticBytes else {
        data.resetBytes(in: 0..<data.count)
        throw ProbeFailure.input
    }
    return data
}

private func setItemString(
    _ value: String,
    tag: SecKeychainAttrType,
    on item: SecKeychainItem
) throws {
    let bytes = Array(value.utf8)
    let status = bytes.withUnsafeBytes { raw -> OSStatus in
        var attribute = SecKeychainAttribute(
            tag: tag,
            length: UInt32(raw.count),
            data: UnsafeMutableRawPointer(mutating: raw.baseAddress)
        )
        return secKeychainItemSetAttribute(item, &attribute)
    }
    guard status == errSecSuccess else { throw ProbeFailure.keychain(status) }
}

private func addSyntheticItem(
    _ data: Data, account: String, in scratch: Scratch, markers: RunnerMarkers
) throws -> Scratch {
    let keychain = try openKeychain(scratch.url)
    try requireKeychainWritable(keychain)
    var item: SecKeychainItem?
    let created = data.withUnsafeBytes { raw -> OSStatus in
        secKeychainItemCreateNew(
            genericPasswordItemClass,
            itemCreator,
            UInt32(raw.count),
            raw.baseAddress,
            &item
        )
    }
    guard created == errSecSuccess, let item else {
        throw ProbeFailure.keychain(created)
    }

    try setItemString(service, tag: serviceItemAttr, on: item)
    try setItemString(account, tag: accountItemAttr, on: item)

    // Explicit no-default mutation: this call only adds to the supplied
    // keychain ref. It never falls back to the default keychain.
    _ = try sampleScratch(scratch, markers: markers)
    let added = secKeychainItemAddNoUI(keychain, item)
    let installed = try sampleScratch(scratch, markers: markers, afterMutation: true)
    guard added == errSecSuccess else { throw ProbeFailure.keychain(added) }
    return installed
}

// A nil result is only the lookup status, not proof the DB was active.
private func findItem(
    in keychain: SecKeychain,
    account: String
) throws -> (item: SecKeychainItem, data: Data)? {
    var passwordLength: UInt32 = 0
    var passwordData: UnsafeMutableRawPointer?
    var item: SecKeychainItem?
    let status = service.withCString { servicePointer in
        account.withCString { accountPointer in
            SecKeychainFindGenericPassword(
                keychain,
                UInt32(service.utf8.count),
                servicePointer,
                UInt32(account.utf8.count),
                accountPointer,
                &passwordLength,
                &passwordData,
                &item
            )
        }
    }

    defer {
        if let passwordData { SecKeychainItemFreeContent(nil, passwordData) }
    }
    switch status {
    case errSecSuccess:
        guard let item, let passwordData else {
            throw ProbeFailure.keychain(errSecInternalComponent)
        }
        return (item, Data(bytes: passwordData, count: Int(passwordLength)))
    case errSecItemNotFound:
        return nil
    case errSecAuthFailed, errSecInteractionNotAllowed, errSecUserCanceled:
        throw ProbeFailure.denied(status)
    default:
        throw ProbeFailure.keychain(status)
    }
}

private func requireSentinel(in keychain: SecKeychain, at url: URL, expected: Data) throws {
    do {
        guard let found = try findItem(in: keychain, account: sentinelAccount) else {
            throw ProbeFailure.inconclusive(errSecItemNotFound)
        }
        var stored = found.data
        defer { stored.resetBytes(in: 0..<stored.count) }
        try requireItemPath(found.item, equals: url)
        guard stored == expected else { throw ProbeFailure.inconclusive(errSecInvalidKeychain) }
    } catch ProbeFailure.denied(let status) {
        throw ProbeFailure.inconclusive(status)
    } catch ProbeFailure.keychain(let status) {
        throw ProbeFailure.inconclusive(status)
    }
}

// Raw tested-item lookup for absence verification, without asking for its data.
private func itemLookupStatus(in keychain: SecKeychain) -> OSStatus {
    var item: SecKeychainItem?
    return service.withCString { servicePointer in
        account.withCString { accountPointer in
            SecKeychainFindGenericPassword(
                keychain,
                UInt32(service.utf8.count),
                servicePointer,
                UInt32(account.utf8.count),
                accountPointer,
                nil,
                nil,
                &item
            )
        }
    }
}

private func consumeItem(in scratch: Scratch, markers: RunnerMarkers, expected: Data) throws -> Scratch {
    let keychain = try openKeychain(scratch.url)
    _ = try sampleScratch(scratch, markers: markers)
    guard let found = try findItem(in: keychain, account: account) else {
        try requireSentinel(in: keychain, at: scratch.url, expected: expected)
        let status = itemLookupStatus(in: keychain)
        guard status == errSecItemNotFound else {
            throw ProbeFailure.inconclusive(status == errSecSuccess ? errSecDuplicateItem : status)
        }
        _ = try sampleScratch(scratch, markers: markers)
        throw ProbeFailure.missing
    }
    var stored = found.data
    defer { stored.resetBytes(in: 0..<stored.count) }

    guard stored == expected else {
        throw ProbeFailure.mismatch
    }

    try requireItemPath(found.item, equals: scratch.url)
    let preDelete = try sampleScratch(scratch, markers: markers)
    let deleteStatus = SecKeychainItemDelete(found.item)
    guard deleteStatus == errSecSuccess else {
        throw ProbeFailure.cleanup(deleteStatus)
    }

    let installed = try sampleScratch(preDelete, markers: markers, afterMutation: true)
    guard let verificationKeychain = try? openKeychain(installed.url) else {
        throw ProbeFailure.inconclusive(errSecInvalidKeychain)
    }
    _ = try sampleScratch(installed, markers: markers)
    // A negative search can mask DB activation failure. First prove the same
    // explicit keychain can return the independent sentinel's content.
    try requireSentinel(in: verificationKeychain, at: installed.url, expected: expected)
    let absentStatus = itemLookupStatus(in: verificationKeychain)
    switch absentStatus {
    case errSecItemNotFound:
        break
    case errSecSuccess:
        // The lookup found the item, so the delete did not take effect.
        throw ProbeFailure.cleanup(errSecDuplicateItem)
    default:
        // A lookup error after mutation is inconclusive, not a denial.
        throw ProbeFailure.inconclusive(absentStatus)
    }

    _ = try sampleScratch(installed, markers: markers)
    return preDelete
}

private func run() -> ProbeExit {
    var identity: Identity?
    do {
        let markers = try requireHostedRunner()
        try requireTestSignature()

        let arguments = CommandLine.arguments
        guard arguments.count == 3, arguments[1] == "--scratch-keychain" else {
            throw ProbeFailure.refused
        }
        let scratch = try requireScratchPath(arguments[2], markers: markers)
        identity = scratch.identity

        guard SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else {
            throw ProbeFailure.keychain(errSecInteractionNotAllowed)
        }
        defer { _ = SecKeychainSetUserInteractionAllowed(true) }

        var synthetic = try readSyntheticBytes()
        defer { synthetic.resetBytes(in: 0..<synthetic.count) }
#if PROBE_OLD
        let tested = try addSyntheticItem(synthetic, account: account, in: scratch, markers: markers)
        identity = tested.identity
        let installed = try addSyntheticItem(synthetic, account: sentinelAccount, in: tested, markers: markers)
        identity = installed.identity
        let keychain = try openKeychain(installed.url)
        _ = try sampleScratch(installed, markers: markers)
        guard let reread = try findItem(in: keychain, account: account) else {
            throw ProbeFailure.cleanup(errSecItemNotFound)
        }
        try requireItemPath(reread.item, equals: installed.url)
        var written = reread.data
        defer { written.resetBytes(in: 0..<written.count) }
        guard written == synthetic else { throw ProbeFailure.mismatch }
        try requireSentinel(in: keychain, at: installed.url, expected: synthetic)
        _ = try sampleScratch(installed, markers: markers)
        emit("written", identity: installed.identity)
#elseif PROBE_NEW
        let preDelete = try consumeItem(in: scratch, markers: markers, expected: synthetic)
        emit("consumed", identity: preDelete.identity)
#endif
        return .ok
    } catch let failure as ProbeFailure {
        switch failure {
        case .refused:
            emit("refused", identity: identity)
            return .refused
        case .input:
            emit("invalid", identity: identity)
            return .input
        case .keychain(let status):
            emit("failed", status: status, identity: identity)
            return .keychain
        case .denied(let status):
            emit("denied", status: status, identity: identity)
            return .denied
        case .missing:
            emit("missing", identity: identity)
            return .missing
        case .mismatch:
            emit("mismatch", identity: identity)
            return .mismatch
        case .cleanup(let status):
            emit("cleanup", status: status, identity: identity)
            return .cleanup
        case .inconclusive(let status):
            emit("inconclusive", status: status, identity: identity)
            return .inconclusive
        }
    } catch {
        emit("failed", identity: identity)
        return .keychain
    }
}

exit(run().rawValue)
