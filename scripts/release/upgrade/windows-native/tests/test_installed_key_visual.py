#!/usr/bin/env python3
"""Offline tests for the pure PNG evidence helpers.

Synthetic bitmaps only: no Windows API, no app launch, no heuristic verdict.
"""

from __future__ import annotations

import struct
import sys
import unittest
import zlib
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_visual as visual  # noqa: E402


def bitmap(width: int, height: int) -> dict:
    bgra = bytearray(width * height * 4)
    for index in range(width * height):
        bgra[index * 4] = 30
        bgra[index * 4 + 1] = 20
        bgra[index * 4 + 2] = 10
        bgra[index * 4 + 3] = 255
    return {"width": width, "height": height, "bgra": bytes(bgra)}


class PngEncodingTests(unittest.TestCase):
    def test_encode_client_png_has_readable_signature_and_dimensions(self) -> None:
        payload = visual.encode_client_png(bitmap(17, 9))
        self.assertTrue(payload.startswith(visual.PNG_SIGNATURE))
        self.assertEqual(visual.png_dimensions(payload), (17, 9))
        self.assertIn(b"IHDR", payload[:32])
        self.assertIn(b"IDAT", payload)
        self.assertTrue(payload.endswith(b"IEND" + struct.pack(">I", zlib.crc32(b"IEND"))))

    def test_encode_rejects_invalid_bitmap(self) -> None:
        for bad in (
            None,
            {},
            {"width": 0, "height": 4, "bgra": b""},
            {"width": 4, "height": 4, "bgra": b"short"},
            {"width": True, "height": 4, "bgra": b"x" * 16},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    visual.encode_client_png(bad)

    def test_png_dimensions_rejects_bad_or_incomplete_images(self) -> None:
        payload = visual.encode_client_png(bitmap(12, 7))
        cases = [
            b"",
            b"not a png",
            payload[:-1],
            payload + b"trailing",
            payload[:8] + payload[8:12] + b"\x00\x00\x00\x00" + payload[16:],
            visual.PNG_SIGNATURE
            + struct.pack(">I", 13)
            + b"IHDR"
            + struct.pack(">IIBBBBB", 0, 7, 8, 2, 0, 0, 0)
            + struct.pack(">I", zlib.crc32(b"IHDR" + struct.pack(">IIBBBBB", 0, 7, 8, 2, 0, 0, 0))),
            visual.PNG_SIGNATURE
            + struct.pack(">I", 13)
            + b"IHDR"
            + struct.pack(">IIBBBBB", 12, 7, 8, 6, 0, 0, 0)
            + struct.pack(">I", zlib.crc32(b"IHDR" + struct.pack(">IIBBBBB", 12, 7, 8, 6, 0, 0, 0))),
        ]
        for bad in cases:
            with self.subTest(length=len(bad)):
                self.assertIsNone(visual.png_dimensions(bad))
        # An IHDR-only file has no IDAT/IEND and is not a readable PNG.
        ihdr = struct.pack(">IIBBBBB", 12, 7, 8, 2, 0, 0, 0)
        header_only = (
            visual.PNG_SIGNATURE
            + struct.pack(">I", len(ihdr))
            + b"IHDR"
            + ihdr
            + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr))
        )
        self.assertIsNone(visual.png_dimensions(header_only))

    def test_png_dimensions_rejects_bad_crc(self) -> None:
        payload = bytearray(visual.encode_client_png(bitmap(12, 7)))
        payload[20] ^= 0xFF
        self.assertIsNone(visual.png_dimensions(bytes(payload)))


if __name__ == "__main__":
    unittest.main()
