// Verify one raw Ed25519 signature with Apple's CryptoKit.
//
// Usage:
//   xcrun swift ed25519_verify.swift <base64-public-key> <message-file> <base64-signature>
//
// The public key is the raw 32-byte key, standard padded base64, exactly as the
// repository's published inert updater fixture stores it. The signature is the
// raw 64-byte detached signature, standard padded base64. This helper only
// verifies; it never reads, creates, or prints a private key.
//
// Exit codes:
//   0  signature is valid for the exact message bytes
//   1  signature is invalid
//   2  malformed input or an unavailable verifier
//   64 invalid usage

import CryptoKit
import Foundation

func stop(_ message: String, _ code: Int32) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

let arguments = CommandLine.arguments
guard arguments.count == 4 else {
    stop("usage: ed25519_verify.swift <base64-public-key> <message-file> <base64-signature>", 64)
}
guard let keyBytes = Data(base64Encoded: arguments[1]), keyBytes.count == 32 else {
    stop("public key is not 32-byte standard base64", 2)
}
guard let signatureBytes = Data(base64Encoded: arguments[3]), signatureBytes.count == 64 else {
    stop("signature is not 64-byte standard base64", 2)
}
guard let message = FileManager.default.contents(atPath: arguments[2]) else {
    stop("cannot read the message file", 2)
}

do {
    let key = try Curve25519.Signing.PublicKey(rawRepresentation: keyBytes)
    if key.isValidSignature(signatureBytes, for: message) {
        print("valid")
        exit(0)
    }
    print("invalid")
    exit(1)
} catch {
    stop("could not construct the Ed25519 public key: \(error)", 2)
}
