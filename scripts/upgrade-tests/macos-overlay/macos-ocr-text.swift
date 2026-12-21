// Recognise text in a screenshot with the system Vision framework.
//
// Usage:
//   xcrun swift macos-ocr-text.swift <image.png> [recognition-language ...]
//
// Output is a JSON array, ordered top-to-bottom then left-to-right. Each entry
// is {"text": "...", "confidence": 0.0..1.0, "x": px, "y": px, "width": px,
// "height": px}; pixel coordinates are relative to the image with the origin at
// its top-left corner. No network access is used. Exit 65 when Vision cannot
// read the image, exit 64 for invalid usage.

import AppKit
import Foundation
import Vision

guard CommandLine.arguments.count >= 2 else {
    FileHandle.standardError.write(Data("usage: macos-ocr-text.swift <image.png> [language ...]\n".utf8))
    exit(64)
}

let imageURL = URL(fileURLWithPath: CommandLine.arguments[1])
guard let image = NSImage(contentsOf: imageURL),
      let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil)
else {
    FileHandle.standardError.write(Data("image could not be read\n".utf8))
    exit(65)
}

let requestedLanguages = CommandLine.arguments.count > 2
    ? Array(CommandLine.arguments.dropFirst(2))
    : ["en-US", "zh-Hans"]

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
request.usesLanguageCorrection = false
request.recognitionLanguages = requestedLanguages
request.minimumTextHeight = 0.008

let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
do {
    try handler.perform([request])
} catch {
    FileHandle.standardError.write(Data("vision recognition failed: \(error)\n".utf8))
    exit(65)
}

let imageWidth = Double(cgImage.width)
let imageHeight = Double(cgImage.height)
var entries: [[String: Any]] = []
for observation in request.results ?? [] {
    guard let candidate = observation.topCandidates(1).first else { continue }
    let box = observation.boundingBox
    let x = Double(box.minX) * imageWidth
    let y = (1.0 - Double(box.maxY)) * imageHeight
    entries.append([
        "text": candidate.string,
        "confidence": Double(candidate.confidence),
        "x": (x * 10).rounded() / 10,
        "y": (y * 10).rounded() / 10,
        "width": (Double(box.width) * imageWidth * 10).rounded() / 10,
        "height": (Double(box.height) * imageHeight * 10).rounded() / 10,
    ])
}
entries.sort { a, b in
    let ay = a["y"] as? Double ?? 0, by = b["y"] as? Double ?? 0
    if abs(ay - by) > 6 { return ay < by }
    return (a["x"] as? Double ?? 0) < (b["x"] as? Double ?? 0)
}
let data = try JSONSerialization.data(withJSONObject: entries, options: [.sortedKeys])
print(String(decoding: data, as: UTF8.self))
