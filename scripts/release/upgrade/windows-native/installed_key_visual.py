#!/usr/bin/env python3
"""Narrow in-memory pixel witness for the Windows installed-key startup trial.

This module is pure Python and host-agnostic. The Windows trial runner captures
the exact launched PID's visible client area into an in-memory BGRA bitmap and
passes it here; nothing is written to disk, no PNG is produced, and the result
is a typed verdict with secret-free counters only.

The witness answers one narrow visual question on the ordinary Key screen:

* ``loaded``: the key field is painted with the loaded/saved state (its border
  uses the theme success color), the value slot shows the fixed eight-dot mask
  (``KEY_MASK``) and the helper line below the field is painted; or
* ``blank``: the field border uses the normal input-line color, the value slot
  shows the placeholder text (a small number of full-height glyph clusters) and
  the helper line is painted.

Everything else is ``unproven``: an occluded or non-app image, an unexpected
window layout, a missing/empty value slot, a solid bar, an ambiguous pattern,
or a clipped region. There is no default-pass path and no generic OCR or
computer-vision library; the checks are tied to the committed Key-screen layout
and palette constants in ``crates/alloto-desktop/src/ui``.

The captured client bitmap is a ``bytes`` object of top-down 32-bit BGRA pixels
with ``width`` x ``height`` physical pixels. ``logical_origin`` is the client
logical coordinate of the bitmap's top-left pixel, so a partially off-screen
window can still be classified when the whole analysis region is visible.
"""

from __future__ import annotations

from typing import Any

SCHEMA = "alloto.windows-installed-key-startup.visual.v1"

# Palette values copied from crates/alloto-desktop/src/ui/theme.rs. Only the
# colors this narrow witness reads are kept.
THEMES: dict[str, dict[str, tuple[int, int, int]]] = {
    "light": {
        "app_bg": (0xFA, 0xF9, 0xF5),
        "sidebar_bg": (0xF2, 0xF0, 0xE8),
        "card": (0xFF, 0xFF, 0xFF),
        "input_line": (0xD9, 0xD5, 0xC6),
        "success": (0x3F, 0x7A, 0x4E),
        "muted": (0x6B, 0x67, 0x5A),
        "text": (0x2B, 0x2A, 0x25),
    },
    "dark": {
        "app_bg": (0x26, 0x26, 0x24),
        "sidebar_bg": (0x1F, 0x1E, 0x1D),
        "card": (0x30, 0x30, 0x2E),
        "input_line": (0x4A, 0x49, 0x45),
        "success": (0x8F, 0xC5, 0x9B),
        "muted": (0xB4, 0xB1, 0xA4),
        "text": (0xF3, 0xF2, 0xEC),
    },
}

# Committed Key-screen layout constants from crates/alloto-desktop/src/ui/app.rs.
SIDEBAR_WIDTH = 220.0
CONTENT_PAD_X = 40.0
KEY_COLUMN_MAX_WIDTH = 560.0
KEY_CONTENT_TOP = 150.0
# The field's 40 px action buttons plus py 11 and the 1 px border make the
# ordinary Key field 64 logical px tall (min_h 46 never wins).
FIELD_HEIGHT_MIN = 56.0
FIELD_HEIGHT_MAX = 72.0
HELPER_GAP = 12.0
HELPER_HEIGHT = 36.0

# Narrow analysis windows in logical client pixels.
BORDER_SCAN_INSET = 24.0
BORDER_SCAN_TOP = 160.0
BORDER_SCAN_BOTTOM_LIMIT = 440.0
BORDER_ROW_FRACTION = 0.70
BORDER_MIN_COVERAGE = 0.30
BORDER_BLEND_TOLERANCE = 18
CARD_TOLERANCE = 10
BACKGROUND_TOLERANCE = 10
INK_THRESHOLD = 48
VALUE_OFFSET_X = 40.0
# Wide enough for the eight-dot mask or the localized placeholder, and narrow
# enough to stop before the loaded-state check icon and action buttons.
VALUE_WIDTH = 78.0
VALUE_VERTICAL_INSET = 6.0
MASK_CLUSTER_COUNT = 8
MASK_CLUSTER_MIN_WIDTH = 2.0
MASK_CLUSTER_MAX_WIDTH = 9.0
MASK_VERTICAL_MIN = 3.0
MASK_VERTICAL_MAX = 8.0
MASK_SPACING_MIN = 5.0
MASK_SPACING_MAX = 11.0
MASK_SPACING_UNIFORMITY = 2.5
MASK_TOTAL_MIN = 40.0
MASK_TOTAL_MAX = 90.0
MASK_MIN_INK = 24
PLACEHOLDER_MIN_VERTICAL = 8.0
PLACEHOLDER_MAX_CLUSTERS = 7
PLACEHOLDER_MAX_CLUSTER_WIDTH = 20.0
PLACEHOLDER_MAX_TOTAL_WIDTH = 90.0
PLACEHOLDER_MIN_INK = 15
HELPER_MIN_INK_PER_AREA = 12.0
# A helper line is a small amount of text, not a solid bar or opaque block.
HELPER_MAX_COVERAGE = 0.30
HELPER_MAX_ROW_FRACTION = 0.75
HELPER_MIN_COLUMN_CLUSTERS = 6
# The pinned English helper prose is 12 px. Under ClearType-like subpixel
# coverage, adjacent glyphs can join into one contiguous word cluster; the
# longest words in the expected states ("available", "checked;") are under
# 50 logical px. This bound admits a real word, while HELPER_MAX_HORIZONTAL_RUN
# rejects the long solid runs of a bar or block without shrinking it.
HELPER_MAX_CLUSTER_WIDTH = 64.0
# Preserve the original 28 px solid-bar bound, now measured against a single
# row's contiguous ink run (12 px glyph strokes stay well below it).
HELPER_MAX_HORIZONTAL_RUN = 28.0
HELPER_MIN_VERTICAL_SPAN = 4.0
HELPER_MAX_VERTICAL_SPAN = 18.0
HELPER_MAX_ROW_BANDS = 2
HELPER_CHECK_NAMES = (
    "coverage",
    "column_clusters",
    "cluster_width",
    "vertical_span",
    "row_bands",
    "max_row_fraction",
    "horizontal_run",
)

VERDICTS = ("loaded", "blank", "unproven")


def logical_column(logical_width: float) -> dict[str, float]:
    """Return the committed Key-screen content column for a client width."""
    inner_left = SIDEBAR_WIDTH + CONTENT_PAD_X
    inner_width = logical_width - inner_left - CONTENT_PAD_X
    column_width = min(KEY_COLUMN_MAX_WIDTH, inner_width)
    column_left = inner_left + max(0.0, (inner_width - column_width) / 2.0)
    return {
        "column_left": column_left,
        "column_width": column_width,
        "column_right": column_left + column_width,
    }


def _matches(
    pixel: tuple[int, int, int], target: tuple[int, int, int], tolerance: int
) -> bool:
    return (
        abs(pixel[0] - target[0]) <= tolerance
        and abs(pixel[1] - target[1]) <= tolerance
        and abs(pixel[2] - target[2]) <= tolerance
    )


def _pixel(bgra: bytes, width: int, x: int, y: int) -> tuple[int, int, int]:
    offset = (y * width + x) * 4
    return (bgra[offset + 2], bgra[offset + 1], bgra[offset])


def _unproven(reason: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "verdict": "unproven",
        "reason": reason,
        "theme": None,
        "border_state": "not_found",
        "value_pattern": "unclassified",
        "helper_failed_checks": [],
        "metrics": {},
    }
    result.update(extra)
    return result


def _visible_bounds(bitmap: dict[str, Any]) -> tuple[float, float, float, float]:
    width = int(bitmap["width"])
    height = int(bitmap["height"])
    scale = float(bitmap["scale"])
    origin_x = float(bitmap["logical_origin"][0])
    origin_y = float(bitmap["logical_origin"][1])
    return (
        origin_x,
        origin_y,
        origin_x + width / scale,
        origin_y + height / scale,
    )


def _region_physical(
    bitmap: dict[str, Any],
    x0: float,
    y0: float,
    x1: float,
    y1: float,
) -> tuple[int, int, int, int] | None:
    """Map a logical region to inclusive physical bounds inside the bitmap."""
    width = int(bitmap["width"])
    height = int(bitmap["height"])
    scale = float(bitmap["scale"])
    origin_x = float(bitmap["logical_origin"][0])
    origin_y = float(bitmap["logical_origin"][1])
    px0 = int(round((x0 - origin_x) * scale))
    py0 = int(round((y0 - origin_y) * scale))
    px1 = int(round((x1 - origin_x) * scale)) - 1
    py1 = int(round((y1 - origin_y) * scale)) - 1
    if px0 < 0 or py0 < 0 or px1 >= width or py1 >= height:
        return None
    if px1 < px0 or py1 < py0:
        return None
    return (px0, py0, px1, py1)


def _sample_matches(
    bgra: bytes, width: int, x: int, y: int, target: tuple[int, int, int], tol: int
) -> bool:
    return _matches(_pixel(bgra, width, x, y), target, tol)


def _detect_theme(
    bitmap: dict[str, Any],
    logical_width: float,
) -> tuple[str | None, int, int, int]:
    """Sample guaranteed app-background points to identify the window theme."""
    bgra: bytes = bitmap["bgra"]
    width = int(bitmap["width"])
    height = int(bitmap["height"])
    scale = float(bitmap["scale"])
    origin_x = float(bitmap["logical_origin"][0])
    origin_y = float(bitmap["logical_origin"][1])
    vis_x0, vis_y0, vis_x1, vis_y1 = _visible_bounds(bitmap)
    layout = logical_column(logical_width)
    column_left = layout["column_left"]
    column_right = layout["column_right"]

    logical_points: list[tuple[float, float]] = []
    right_margin = vis_x1 - column_right
    if right_margin >= 24.0:
        sample_x = column_right + min(40.0, right_margin / 2.0)
        for sample_y in (70.0, 160.0, 300.0, 450.0, 600.0):
            logical_points.append((sample_x, sample_y))
    for sample_x, sample_y in (
        (column_left + 20.0, 70.0),
        (column_left + 120.0, 90.0),
    ):
        logical_points.append((sample_x, sample_y))

    light_hits = 0
    dark_hits = 0
    total = 0
    for logical_x, logical_y in logical_points:
        px = int(round((logical_x - origin_x) * scale))
        py = int(round((logical_y - origin_y) * scale))
        if not (0 <= px < width and 0 <= py < height):
            continue
        if logical_x < vis_x0 or logical_x > vis_x1 or logical_y < vis_y0 or logical_y > vis_y1:
            continue
        total += 1
        pixel = _pixel(bgra, width, px, py)
        if _matches(pixel, THEMES["light"]["app_bg"], BACKGROUND_TOLERANCE):
            light_hits += 1
        elif _matches(pixel, THEMES["dark"]["app_bg"], BACKGROUND_TOLERANCE):
            dark_hits += 1

    if total < 4:
        return None, light_hits, dark_hits, total
    if light_hits >= total - 1 and dark_hits == 0:
        return "light", light_hits, dark_hits, total
    if dark_hits >= total - 1 and light_hits == 0:
        return "dark", light_hits, dark_hits, total
    return None, light_hits, dark_hits, total


def _on_blend_segment(
    pixel: tuple[int, int, int],
    foreground: tuple[int, int, int],
    background: tuple[int, int, int],
) -> bool:
    """True when pixel is an antialiased blend of foreground over background."""
    vector = [foreground[channel] - background[channel] for channel in range(3)]
    length_sq = sum(component * component for component in vector)
    if length_sq == 0:
        return False
    offset = [pixel[channel] - background[channel] for channel in range(3)]
    coverage = sum(offset[channel] * vector[channel] for channel in range(3)) / length_sq
    if coverage < BORDER_MIN_COVERAGE or coverage > 1.08:
        return False
    coverage = min(1.0, coverage)
    residual = max(
        abs(offset[channel] - coverage * vector[channel]) for channel in range(3)
    )
    return residual <= BORDER_BLEND_TOLERANCE


def _border_pixel_state(
    pixel: tuple[int, int, int], theme: dict[str, tuple[int, int, int]]
) -> str | None:
    """Classify one border-row pixel against the loaded/blank border colors.

    A 1 px rounded-rect border can land between physical rows at a fractional
    layout position; each row then holds a partial blend over the app/card
    background. The border is still an antialiased grayscale blend of the exact
    theme color, so segment coverage replaces exact-color matching.
    """
    backgrounds = (theme["app_bg"], theme["card"])
    loaded = any(
        _on_blend_segment(pixel, theme["success"], background) for background in backgrounds
    )
    blank = any(
        _on_blend_segment(pixel, theme["input_line"], background) for background in backgrounds
    )
    if loaded and not blank:
        return "loaded"
    if blank and not loaded:
        return "blank"
    return None


def _row_border_state(
    bgra: bytes,
    width: int,
    row: int,
    x0: int,
    x1: int,
    theme: dict[str, tuple[int, int, int]],
) -> str | None:
    count = x1 - x0 + 1
    input_hits = 0
    success_hits = 0
    for x in range(x0, x1 + 1):
        state = _border_pixel_state(_pixel(bgra, width, x, row), theme)
        if state == "blank":
            input_hits += 1
        elif state == "loaded":
            success_hits += 1
    if input_hits >= BORDER_ROW_FRACTION * count:
        return "blank"
    if success_hits >= BORDER_ROW_FRACTION * count:
        return "loaded"
    return None


def _find_field_borders(
    bitmap: dict[str, Any],
    theme: dict[str, tuple[int, int, int]],
    column_left: float,
    column_right: float,
) -> tuple[list[tuple[str, int, int]], tuple[int, int, int, int]] | None:
    bgra: bytes = bitmap["bgra"]
    width = int(bitmap["width"])
    height = int(bitmap["height"])
    scale = float(bitmap["scale"])
    origin_x = float(bitmap["logical_origin"][0])
    origin_y = float(bitmap["logical_origin"][1])
    vis_x0, vis_y0, vis_x1, vis_y1 = _visible_bounds(bitmap)

    scan_left = column_left + BORDER_SCAN_INSET
    scan_right = column_right - BORDER_SCAN_INSET
    if scan_left < vis_x0 or scan_right > vis_x1:
        return None
    x0 = int(round((scan_left - origin_x) * scale))
    x1 = int(round((scan_right - origin_x) * scale)) - 1
    if x0 < 0 or x1 >= width or x1 - x0 < int(200 * scale):
        return None

    top_logical = max(BORDER_SCAN_TOP, vis_y0)
    bottom_logical = min(BORDER_SCAN_BOTTOM_LIMIT, vis_y1)
    if bottom_logical <= top_logical:
        return None
    y0 = max(0, int(round((top_logical - origin_y) * scale)))
    y1 = min(height - 1, int(round((bottom_logical - origin_y) * scale)) - 1)

    bands: list[tuple[str, int, int]] = []
    row = y0
    while row <= y1:
        state = _row_border_state(bgra, width, row, x0, x1, theme)
        if state is None:
            row += 1
            continue
        start = row
        row += 1
        while row <= y1 and _row_border_state(bgra, width, row, x0, x1, theme) == state:
            row += 1
        bands.append((state, start, row - 1))
    return bands, (x0, y0, x1, y1)


def _clusters(columns: list[int]) -> list[tuple[int, int]]:
    clusters: list[tuple[int, int]] = []
    start: int | None = None
    for index, count in enumerate(columns):
        if count > 0 and start is None:
            start = index
        elif count == 0 and start is not None:
            clusters.append((start, index - 1))
            start = None
    if start is not None:
        clusters.append((start, len(columns) - 1))
    return clusters


def _classify_value(
    bitmap: dict[str, Any],
    theme: dict[str, tuple[int, int, int]],
    region: tuple[int, int, int, int],
) -> dict[str, Any]:
    bgra: bytes = bitmap["bgra"]
    width = int(bitmap["width"])
    scale = float(bitmap["scale"])
    card = theme["card"]
    x0, y0, x1, y1 = region
    ink_columns = [0] * (x1 - x0 + 1)
    ink_rows = [0] * (y1 - y0 + 1)
    ink_pixels = 0
    for yy in range(y0, y1 + 1):
        row_base = yy * width
        for xx in range(x0, x1 + 1):
            offset = (row_base + xx) * 4
            blue = bgra[offset]
            green = bgra[offset + 1]
            red = bgra[offset + 2]
            if (
                abs(red - card[0]) >= INK_THRESHOLD
                or abs(green - card[1]) >= INK_THRESHOLD
                or abs(blue - card[2]) >= INK_THRESHOLD
            ):
                ink_pixels += 1
                ink_columns[xx - x0] += 1
                ink_rows[yy - y0] += 1

    metrics: dict[str, Any] = {
        "value_ink_pixels": ink_pixels,
        "value_cluster_count": 0,
        "value_vertical_span_logical": 0.0,
        "value_total_width_logical": 0.0,
        "value_max_spacing_delta_logical": 0.0,
    }
    if ink_pixels == 0:
        return {"pattern": "empty", "metrics": metrics}

    inked_rows = [index for index, count in enumerate(ink_rows) if count > 0]
    vertical_span = (inked_rows[-1] - inked_rows[0] + 1) / scale
    clusters = _clusters(ink_columns)
    widths = [(end - start + 1) / scale for start, end in clusters]
    centers = [(start + end) / 2.0 for start, end in clusters]
    spacings = [
        (centers[index + 1] - centers[index]) / scale
        for index in range(len(centers) - 1)
    ]
    total_width = (clusters[-1][1] - clusters[0][0] + 1) / scale
    spacing_delta = (max(spacings) - min(spacings)) if spacings else 0.0
    metrics.update(
        {
            "value_cluster_count": len(clusters),
            "value_vertical_span_logical": round(vertical_span, 2),
            "value_total_width_logical": round(total_width, 2),
            "value_max_spacing_delta_logical": round(spacing_delta, 2),
        }
    )

    masked = (
        len(clusters) == MASK_CLUSTER_COUNT
        and all(
            MASK_CLUSTER_MIN_WIDTH <= width_logical <= MASK_CLUSTER_MAX_WIDTH
            for width_logical in widths
        )
        and MASK_VERTICAL_MIN <= vertical_span <= MASK_VERTICAL_MAX
        and all(MASK_SPACING_MIN <= spacing <= MASK_SPACING_MAX for spacing in spacings)
        and spacing_delta <= MASK_SPACING_UNIFORMITY
        and MASK_TOTAL_MIN <= total_width <= MASK_TOTAL_MAX
        and ink_pixels >= MASK_MIN_INK
    )
    if masked:
        return {"pattern": "masked_key", "metrics": metrics}

    placeholder = (
        1 <= len(clusters) <= PLACEHOLDER_MAX_CLUSTERS
        and all(width_logical <= PLACEHOLDER_MAX_CLUSTER_WIDTH for width_logical in widths)
        and total_width <= PLACEHOLDER_MAX_TOTAL_WIDTH
        and vertical_span >= PLACEHOLDER_MIN_VERTICAL
        and ink_pixels >= PLACEHOLDER_MIN_INK
    )
    if placeholder:
        return {"pattern": "placeholder", "metrics": metrics}
    return {"pattern": "unclassified", "metrics": metrics}


def _helper_metrics(
    bitmap: dict[str, Any],
    theme: dict[str, tuple[int, int, int]],
    region: tuple[int, int, int, int],
) -> dict[str, Any]:
    """Measure helper-line ink and reject solid bars or opaque blocks."""
    bgra: bytes = bitmap["bgra"]
    width = int(bitmap["width"])
    scale = float(bitmap["scale"])
    background = theme["app_bg"]
    x0, y0, x1, y1 = region
    region_width = x1 - x0 + 1
    region_height = y1 - y0 + 1
    columns = [0] * region_width
    rows = [0] * region_height
    ink = 0
    max_horizontal_run = 0
    for yy in range(y0, y1 + 1):
        row_base = yy * width
        run = 0
        for xx in range(x0, x1 + 1):
            offset = (row_base + xx) * 4
            if (
                abs(bgra[offset + 2] - background[0]) >= INK_THRESHOLD
                or abs(bgra[offset + 1] - background[1]) >= INK_THRESHOLD
                or abs(bgra[offset] - background[2]) >= INK_THRESHOLD
            ):
                ink += 1
                columns[xx - x0] += 1
                rows[yy - y0] += 1
                run += 1
                if run > max_horizontal_run:
                    max_horizontal_run = run
            else:
                run = 0
    clusters = _clusters(columns)
    widths = [(end - start + 1) / scale for start, end in clusters]
    inked_rows = [index for index, count in enumerate(rows) if count > 0]
    vertical_span = (
        (inked_rows[-1] - inked_rows[0] + 1) / scale if inked_rows else 0.0
    )
    row_bands = 0
    previous_inked = False
    for count in rows:
        if count > 0 and not previous_inked:
            row_bands += 1
        previous_inked = count > 0
    area = region_width * region_height
    return {
        "ink": ink,
        "coverage": ink / area if area else 0.0,
        "column_clusters": len(clusters),
        "max_cluster_width": max(widths) if widths else 0.0,
        "max_horizontal_run": max_horizontal_run / scale,
        "vertical_span": vertical_span,
        "row_bands": row_bands,
        "max_row_fraction": max(rows) / region_width if region_width else 0.0,
    }


def classify_client(bitmap: dict[str, Any]) -> dict[str, Any]:
    """Classify one in-memory client bitmap as loaded, blank or unproven."""
    if not isinstance(bitmap, dict):
        return _unproven("invalid_bitmap")
    try:
        width = int(bitmap["width"])
        height = int(bitmap["height"])
        scale = float(bitmap["scale"])
        bgra = bitmap["bgra"]
        origin_x = float(bitmap["logical_origin"][0])
        origin_y = float(bitmap["logical_origin"][1])
    except (KeyError, TypeError, ValueError, IndexError):
        return _unproven("invalid_bitmap")
    if (
        not isinstance(bgra, (bytes, bytearray))
        or width <= 0
        or height <= 0
        or len(bgra) != width * height * 4
        or not (0.75 <= scale <= 3.0)
    ):
        return _unproven("invalid_bitmap")
    if bitmap.get("foreground") is not True:
        return _unproven("window_not_foreground")
    if bitmap.get("covered") is not False:
        return _unproven("window_occluded")

    origin_x = float(origin_x)
    origin_y = float(origin_y)
    vis_x0, vis_y0, vis_x1, vis_y1 = _visible_bounds(bitmap)
    logical_size = bitmap.get("logical_size")
    if (
        isinstance(logical_size, (list, tuple))
        and len(logical_size) == 2
        and all(isinstance(value, (int, float)) for value in logical_size)
    ):
        logical_width = float(logical_size[0])
    else:
        logical_width = vis_x1 - origin_x
    if logical_width < 860.0:
        return _unproven("client_too_narrow")

    theme_name, light_hits, dark_hits, total = _detect_theme(bitmap, logical_width)
    if theme_name is None:
        return _unproven(
            "background_mismatch",
            metrics={
                "background_samples_matched_light": light_hits,
                "background_samples_matched_dark": dark_hits,
                "background_samples_total": total,
            },
        )
    theme = THEMES[theme_name]
    layout = logical_column(logical_width)
    column_left = layout["column_left"]
    column_right = layout["column_right"]

    found = _find_field_borders(bitmap, theme, column_left, column_right)
    if found is None:
        return _unproven("field_not_found", theme=theme_name)
    bands, _scan = found
    first_index = None
    for index, band in enumerate(bands):
        band_top_logical = origin_y + band[1] / scale
        if band_top_logical >= KEY_CONTENT_TOP:
            first_index = index
            break
    if first_index is None or first_index + 1 >= len(bands):
        return _unproven("field_not_found", theme=theme_name)
    top_band = bands[first_index]
    bottom_band = bands[first_index + 1]
    field_top = origin_y + top_band[1] / scale
    field_bottom = origin_y + bottom_band[1] / scale
    field_height = field_bottom - field_top
    if not (FIELD_HEIGHT_MIN <= field_height <= FIELD_HEIGHT_MAX):
        return _unproven(
            "field_height_out_of_range",
            theme=theme_name,
            metrics={"field_height_logical": round(field_height, 2)},
        )
    if top_band[0] != bottom_band[0]:
        return _unproven(
            "border_state_mixed",
            theme=theme_name,
            border_state="mixed",
        )
    border_state = top_band[0]

    # The field interior must be the theme card color at three points this
    # witness reads: the left and right padding beside the value and buttons,
    # and the upper-left padding inside the rounded corner.
    interior_top = origin_y + top_band[2] / scale
    interior_bottom = field_bottom
    mid_y = (interior_top + interior_bottom) / 2.0
    card = theme["card"]
    card_points = (
        (column_left + 8.0, mid_y),
        (column_right - 8.0, mid_y),
        (column_left + 12.0, field_top + 12.0),
    )
    for logical_x, logical_y in card_points:
        px = int(round((logical_x - origin_x) * scale))
        py = int(round((logical_y - origin_y) * scale))
        if not (0 <= px < width and 0 <= py < height):
            return _unproven("card_not_visible", theme=theme_name)
        if not _sample_matches(bgra, width, px, py, card, CARD_TOLERANCE):
            return _unproven(
                "card_mismatch", theme=theme_name, border_state=border_state
            )

    value_region = _region_physical(
        bitmap,
        column_left + VALUE_OFFSET_X,
        field_top + VALUE_VERTICAL_INSET,
        column_left + VALUE_OFFSET_X + VALUE_WIDTH,
        field_bottom - VALUE_VERTICAL_INSET,
    )
    if value_region is None:
        return _unproven(
            "value_region_not_visible", theme=theme_name, border_state=border_state
        )
    value = _classify_value(bitmap, theme, value_region)

    helper_region = _region_physical(
        bitmap,
        column_left + 4.0,
        field_bottom + HELPER_GAP,
        column_right - 4.0,
        field_bottom + HELPER_GAP + HELPER_HEIGHT,
    )
    if helper_region is None:
        return _unproven(
            "helper_region_not_visible",
            theme=theme_name,
            border_state=border_state,
            value_pattern=value["pattern"],
            metrics=value["metrics"],
        )
    helper = _helper_metrics(bitmap, theme, helper_region)
    metrics = dict(value["metrics"])
    metrics["helper_ink_pixels"] = helper["ink"]
    metrics["helper_coverage"] = round(helper["coverage"], 4)
    metrics["helper_column_clusters"] = helper["column_clusters"]
    metrics["helper_max_cluster_width_logical"] = round(helper["max_cluster_width"], 2)
    metrics["helper_max_horizontal_run_logical"] = round(
        helper["max_horizontal_run"], 2
    )
    metrics["helper_vertical_span_logical"] = round(helper["vertical_span"], 2)
    metrics["helper_row_bands"] = helper["row_bands"]
    metrics["helper_max_row_fraction"] = round(helper["max_row_fraction"], 3)
    metrics["field_height_logical"] = round(field_height, 2)
    metrics["background_samples_total"] = total

    ink_floor = HELPER_MIN_INK_PER_AREA * scale * scale
    if helper["ink"] < ink_floor:
        return _unproven(
            "helper_missing",
            theme=theme_name,
            border_state=border_state,
            value_pattern=value["pattern"],
            metrics=metrics,
        )
    helper_failed: list[str] = []
    if helper["coverage"] > HELPER_MAX_COVERAGE:
        helper_failed.append("coverage")
    if helper["column_clusters"] < HELPER_MIN_COLUMN_CLUSTERS:
        helper_failed.append("column_clusters")
    if helper["max_cluster_width"] > HELPER_MAX_CLUSTER_WIDTH:
        helper_failed.append("cluster_width")
    if not (
        HELPER_MIN_VERTICAL_SPAN
        <= helper["vertical_span"]
        <= HELPER_MAX_VERTICAL_SPAN
    ):
        helper_failed.append("vertical_span")
    if helper["row_bands"] > HELPER_MAX_ROW_BANDS:
        helper_failed.append("row_bands")
    if helper["max_row_fraction"] > HELPER_MAX_ROW_FRACTION:
        helper_failed.append("max_row_fraction")
    if helper["max_horizontal_run"] > HELPER_MAX_HORIZONTAL_RUN:
        helper_failed.append("horizontal_run")
    if helper_failed:
        return _unproven(
            "helper_obstructed",
            theme=theme_name,
            border_state=border_state,
            value_pattern=value["pattern"],
            helper_failed_checks=helper_failed,
            metrics=metrics,
        )

    if border_state == "loaded" and value["pattern"] == "masked_key":
        return {
            "schema": SCHEMA,
            "verdict": "loaded",
            "reason": "loaded_masked_key",
            "theme": theme_name,
            "border_state": border_state,
            "value_pattern": value["pattern"],
            "helper_failed_checks": [],
            "metrics": metrics,
        }
    if border_state == "blank" and value["pattern"] == "placeholder":
        return {
            "schema": SCHEMA,
            "verdict": "blank",
            "reason": "blank_placeholder",
            "theme": theme_name,
            "border_state": border_state,
            "value_pattern": value["pattern"],
            "helper_failed_checks": [],
            "metrics": metrics,
        }
    return {
        "schema": SCHEMA,
        "verdict": "unproven",
        "reason": f"state_mismatch:border={border_state},value={value['pattern']}",
        "theme": theme_name,
        "border_state": border_state,
        "value_pattern": value["pattern"],
        "helper_failed_checks": [],
        "metrics": metrics,
    }
