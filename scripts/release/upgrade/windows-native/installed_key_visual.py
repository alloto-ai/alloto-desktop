#!/usr/bin/env python3
"""Pure PNG evidence helpers for the Windows installed-key startup trial.

This module is host-agnostic and uses only the Python standard library. The
Windows trial runner captures the exact launched PID's verified foreground,
unobstructed, cropped app-client BGRA bitmap in memory, then encodes exactly
one PNG per scenario here and saves it in the confined evidence directory.

There is no pixel classification, OCR, threshold, or heuristic verdict for the
Key state. The PNG is evidence for a human to inspect; the automated contract
checks only that the files exist, are readable PNGs with the recorded positive
dimensions, and match the recorded digests and capture provenance.
"""

from __future__ import annotations

import struct
import zlib
from typing import Any

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_COLOR_TYPE_RGB = 2
PNG_BIT_DEPTH = 8


def _chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def encode_client_png(bitmap: dict[str, Any]) -> bytes:
    """Encode one top-down BGRA client bitmap as a standard 8-bit RGB PNG."""
    if not isinstance(bitmap, dict):
        raise ValueError("bitmap must be an object")
    width = bitmap.get("width")
    height = bitmap.get("height")
    bgra = bitmap.get("bgra")
    if (
        not isinstance(width, int)
        or isinstance(width, bool)
        or not isinstance(height, int)
        or isinstance(height, bool)
        or width <= 0
        or height <= 0
    ):
        raise ValueError("bitmap dimensions must be positive integers")
    if not isinstance(bgra, (bytes, bytearray)) or len(bgra) != width * height * 4:
        raise ValueError("bitmap pixel buffer does not match its dimensions")
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type 0: None
        base = y * width * 4
        for x in range(width):
            offset = base + x * 4
            raw.extend((bgra[offset + 2], bgra[offset + 1], bgra[offset]))
    header = struct.pack(
        ">IIBBBBB",
        width,
        height,
        PNG_BIT_DEPTH,
        PNG_COLOR_TYPE_RGB,
        0,
        0,
        0,
    )
    return (
        PNG_SIGNATURE
        + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + _chunk(b"IEND", b"")
    )


def png_dimensions(data: bytes) -> tuple[int, int] | None:
    """Return (width, height) for a complete readable RGB PNG, else None."""
    if not isinstance(data, (bytes, bytearray)) or not bytes(data).startswith(PNG_SIGNATURE):
        return None
    payload = bytes(data)
    position = len(PNG_SIGNATURE)
    dimensions: tuple[int, int] | None = None
    first = True
    seen_idat = False
    seen_iend = False
    while position + 12 <= len(payload):
        (length,) = struct.unpack(">I", payload[position : position + 4])
        kind = payload[position + 4 : position + 8]
        body_start = position + 8
        body_end = body_start + length
        if body_end + 4 > len(payload):
            return None
        body = payload[body_start:body_end]
        (expected_crc,) = struct.unpack(">I", payload[body_end : body_end + 4])
        if (zlib.crc32(kind + body) & 0xFFFFFFFF) != expected_crc:
            return None
        if first:
            if kind != b"IHDR" or length != 13:
                return None
            (
                width,
                height,
                bit_depth,
                color_type,
                compression,
                filter_method,
                interlace,
            ) = struct.unpack(">IIBBBBB", body)
            if (
                width <= 0
                or height <= 0
                or bit_depth != PNG_BIT_DEPTH
                or color_type != PNG_COLOR_TYPE_RGB
                or compression != 0
                or filter_method != 0
                or interlace != 0
            ):
                return None
            dimensions = (width, height)
            first = False
        elif kind == b"IDAT":
            seen_idat = True
        elif kind == b"IEND":
            if length != 0:
                return None
            seen_iend = True
            position = body_end + 4
            break
        position = body_end + 4
    if dimensions is None or not seen_idat or not seen_iend:
        return None
    if position != len(payload):
        return None
    return dimensions
