// Crop and upscale one region of a PNG for a bounded high-resolution OCR retry.
//
// Usage:
//   xcrun swift macos-image-crop.swift <input.png> <output.png> \
//     <x> <y> <width> <height> <scale>
//
// The rectangle is in source pixels with the origin at the top-left corner,
// matching macos-ocr-text.swift. The output is PNG. Exit 64 is invalid usage,
// 65 is an unreadable image or crop failure, and 66 is a write failure.

import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

guard CommandLine.arguments.count == 8,
      let x = Int(CommandLine.arguments[3]),
      let y = Int(CommandLine.arguments[4]),
      let width = Int(CommandLine.arguments[5]),
      let height = Int(CommandLine.arguments[6]),
      let scale = Int(CommandLine.arguments[7]),
      x >= 0, y >= 0, width > 0, height > 0, scale > 0
else {
    FileHandle.standardError.write(
        Data("usage: macos-image-crop.swift <input> <output> <x> <y> <width> <height> <scale>\n".utf8))
    exit(64)
}

let inputURL = URL(fileURLWithPath: CommandLine.arguments[1])
let outputURL = URL(fileURLWithPath: CommandLine.arguments[2])
guard let source = CGImageSourceCreateWithURL(inputURL as CFURL, nil),
      let image = CGImageSourceCreateImageAtIndex(source, 0, nil)
else {
    FileHandle.standardError.write(Data("input image could not be read\n".utf8))
    exit(65)
}
guard x + width <= image.width, y + height <= image.height,
      let cropped = image.cropping(to: CGRect(x: x, y: y, width: width, height: height))
else {
    FileHandle.standardError.write(Data("crop rectangle is outside the image\n".utf8))
    exit(65)
}

let outputWidth = width * scale
let outputHeight = height * scale
guard let colorSpace = CGColorSpace(name: CGColorSpace.sRGB),
      let context = CGContext(data: nil, width: outputWidth, height: outputHeight,
                              bitsPerComponent: 8, bytesPerRow: 0, space: colorSpace,
                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
else {
    FileHandle.standardError.write(Data("could not create the scaled image context\n".utf8))
    exit(65)
}
context.interpolationQuality = .high
context.draw(cropped, in: CGRect(x: 0, y: 0, width: outputWidth, height: outputHeight))
guard let scaled = context.makeImage(),
      let destination = CGImageDestinationCreateWithURL(
          outputURL as CFURL, UTType.png.identifier as CFString, 1, nil)
else {
    FileHandle.standardError.write(Data("could not create the output image\n".utf8))
    exit(66)
}
CGImageDestinationAddImage(destination, scaled, nil)
guard CGImageDestinationFinalize(destination) else {
    FileHandle.standardError.write(Data("could not write the output image\n".utf8))
    exit(66)
}
print("cropped=\(width)x\(height) scale=\(scale) output=\(outputWidth)x\(outputHeight)")
