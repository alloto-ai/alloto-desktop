#!/usr/bin/env python3
"""Offline tests for the narrow in-memory pixel witness.

Synthetic bitmaps only: no Windows API, no app launch, no file or PNG.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_visual as visual  # noqa: E402

WIDTH = 1080.0
HEIGHT = 700.0
FIELD_TOP = 270.0
# 40 px buttons + py 11 * 2 + 1 px border top/bottom, as in the ordinary app.
FIELD_HEIGHT = 64.0


def _put(bgra: bytearray, width: int, x: int, y: int, color: tuple[int, int, int]) -> None:
    offset = (y * width + x) * 4
    bgra[offset] = color[2]
    bgra[offset + 1] = color[1]
    bgra[offset + 2] = color[0]
    bgra[offset + 3] = 255


def make_client(
    theme: str = "light",
    *,
    scale: float = 1.0,
    field_state: str = "loaded",
    value: str = "mask",
    helper: bool = True,
    helper_words: tuple[float, ...] | None = None,
    helper_bar: float = 0.0,
    helper_bar_height: float = 10.0,
    foreground: bool = True,
    covered: bool = False,
    visible: tuple[float, float, float, float] | None = None,
    override_bg: tuple[int, int, int] | None = None,
    placeholder_clusters: int = 6,
    tall_mask: bool = False,
    fringes: bool = False,
    fractional_border: bool = False,
    logical_width: float = WIDTH,
) -> dict:
    """Render a narrow synthetic Key-screen client in memory."""
    if visible is None:
        origin_x, origin_y = 0.0, 0.0
        logical_w, logical_h = logical_width, HEIGHT
    else:
        origin_x, origin_y, logical_w, logical_h = visible
    width = int(round(logical_w * scale))
    height = int(round(logical_h * scale))
    colors = visual.THEMES[theme]
    background = override_bg or colors["app_bg"]
    bgra = bytearray(width * height * 4)
    row = bytes((background[2], background[1], background[0], 255)) * width
    for y in range(height):
        bgra[y * width * 4 : (y + 1) * width * 4] = row

    def fill_rect(x0: float, y0: float, x1: float, y1: float, color: tuple[int, int, int]) -> None:
        px0 = max(0, int(round((x0 - origin_x) * scale)))
        px1 = min(width, int(round((x1 - origin_x) * scale)))
        py0 = max(0, int(round((y0 - origin_y) * scale)))
        py1 = min(height, int(round((y1 - origin_y) * scale)))
        if px1 <= px0 or py1 <= py0:
            return
        span = bytes((color[2], color[1], color[0], 255)) * (px1 - px0)
        for yy in range(py0, py1):
            base = (yy * width + px0) * 4
            bgra[base : base + (px1 - px0) * 4] = span

    def draw_dot(cx: float, cy: float, radius: float, color: tuple[int, int, int]) -> None:
        px0 = int(round((cx - radius - origin_x) * scale)) - 1
        px1 = int(round((cx + radius - origin_x) * scale)) + 1
        py0 = int(round((cy - radius - origin_y) * scale)) - 1
        py1 = int(round((cy + radius - origin_y) * scale)) + 1
        r2 = (radius * scale) ** 2
        for yy in range(max(0, py0), min(height, py1 + 1)):
            for xx in range(max(0, px0), min(width, px1 + 1)):
                dx = xx + 0.5 - (cx - origin_x) * scale
                dy = yy + 0.5 - (cy - origin_y) * scale
                if dx * dx + dy * dy <= r2:
                    _put(bgra, width, xx, yy, color)

    # Sidebar background on the left; content area stays app_bg.
    fill_rect(0.0, 0.0, visual.SIDEBAR_WIDTH, HEIGHT, colors["sidebar_bg"])
    layout = visual.logical_column(logical_width)
    left = layout["column_left"]
    right = layout["column_right"]
    card = colors["card"]
    border = colors["success"] if field_state == "loaded" else colors["input_line"]
    fill_rect(left, FIELD_TOP, right, FIELD_TOP + FIELD_HEIGHT, card)
    if fractional_border and scale == 1.0:
        def blend(fg: tuple[int, int, int], bg: tuple[int, int, int], coverage: float) -> tuple[int, int, int]:
            return tuple(round(coverage * fg[i] + (1.0 - coverage) * bg[i]) for i in range(3))  # type: ignore[return-value]

        # Simulate a 1 px border landing between two physical rows.
        fill_rect(left, FIELD_TOP - 1.0, right, FIELD_TOP, blend(border, colors["app_bg"], 0.5))
        fill_rect(left, FIELD_TOP, right, FIELD_TOP + 1.0, blend(border, card, 0.5))
        fill_rect(left, FIELD_TOP + FIELD_HEIGHT - 1.0, right, FIELD_TOP + FIELD_HEIGHT, blend(border, card, 0.5))
        fill_rect(left, FIELD_TOP + FIELD_HEIGHT, right, FIELD_TOP + FIELD_HEIGHT + 1.0, blend(border, colors["app_bg"], 0.5))
    else:
        fill_rect(left, FIELD_TOP, right, FIELD_TOP + 1.0, border)
        fill_rect(left, FIELD_TOP + FIELD_HEIGHT - 1.0, right, FIELD_TOP + FIELD_HEIGHT, border)
    fill_rect(left, FIELD_TOP, left + 1.0, FIELD_TOP + FIELD_HEIGHT, border)
    fill_rect(right - 1.0, FIELD_TOP, right, FIELD_TOP + FIELD_HEIGHT, border)

    value_left = left + visual.VALUE_OFFSET_X + 4.0
    middle = FIELD_TOP + FIELD_HEIGHT / 2.0
    if value == "mask":
        height_radius = 5.5 if tall_mask else 2.3
        for index in range(8):
            center_x = value_left + 3.5 + index * 7.7
            if fringes:
                # Simulate per-channel ClearType coverage on a filled dot.
                draw_dot(center_x, middle, 2.3, (160, 190, 170))
                draw_dot(center_x, middle, 1.7, colors["text"])
            else:
                draw_dot(center_x, middle, height_radius, colors["text"])
    elif value == "placeholder":
        widths = [5.0, 5.0, 3.5, 4.5, 4.5, 3.5]
        gaps = [2.0, 2.0, 2.0, 6.0, 2.0, 2.0]
        cursor = value_left
        for index in range(placeholder_clusters):
            width_i = widths[index % len(widths)]
            color = colors["muted"]
            if fringes and index % 2 == 0:
                color = (min(255, color[0] + 12), max(0, color[1] - 8), min(255, color[2] + 10))
            fill_rect(cursor, middle - 5.0, cursor + width_i, middle + 5.0, color)
            cursor += width_i + gaps[index % len(gaps)]

    if helper:
        helper_color = colors["success"] if field_state == "loaded" else colors["muted"]
        top = FIELD_TOP + FIELD_HEIGHT + visual.HELPER_GAP + 4.0
        # Real 12 px prose can have word-wide ink clusters once ClearType-like
        # fringes bridge glyph gaps, but each row still contains only short
        # glyph strokes. Model both properties instead of thin isolated bars.
        words = helper_words or (
            18.0,
            34.0,
            18.0,
            22.0,
            18.0,
            24.0,
            38.0,
            20.0,
            30.0,
            18.0,
        )
        cursor = left + 8.0
        for word_width in words:
            offset = 0.0
            while offset < word_width:
                stroke_width = min(2.0, word_width - offset)
                fill_rect(
                    cursor + offset,
                    top,
                    cursor + offset + stroke_width,
                    top + 9.0,
                    helper_color,
                )
                offset += 3.0
            offset = 2.0
            row = 0
            while offset < word_width:
                fill_rect(
                    cursor + offset,
                    top + float(row % 8),
                    cursor + offset + 1.0,
                    top + float(row % 8) + 1.0,
                    helper_color,
                )
                offset += 3.0
                row += 1
            # A short glyph-like crossbar keeps the fixture's longest ink run
            # well above a single bridge pixel but still far below a solid bar.
            fill_rect(
                cursor + 2.0,
                top + 4.0,
                cursor + min(word_width - 2.0, 14.0),
                top + 5.0,
                helper_color,
            )
            cursor += word_width + 4.0
    if helper_bar > 0.0:
        top = FIELD_TOP + FIELD_HEIGHT + visual.HELPER_GAP + 4.0
        bar_left = left + 8.0
        fill_rect(bar_left, top, bar_left + helper_bar, top + helper_bar_height, colors["text"])

    return {
        "width": width,
        "height": height,
        "scale": scale,
        "logical_origin": (origin_x, origin_y),
        "logical_size": (logical_width, HEIGHT),
        "bgra": bytes(bgra),
        "foreground": foreground,
        "covered": covered,
    }


class ClassifierTests(unittest.TestCase):
    def test_loaded_masked_key_light(self) -> None:
        result = visual.classify_client(make_client("light"))
        self.assertEqual(result["verdict"], "loaded", result)
        self.assertEqual(result["reason"], "loaded_masked_key")
        self.assertEqual(result["theme"], "light")
        self.assertEqual(result["border_state"], "loaded")
        self.assertEqual(result["value_pattern"], "masked_key")
        self.assertEqual(result["metrics"]["value_cluster_count"], 8)
        self.assertGreaterEqual(result["metrics"]["helper_ink_pixels"], 12)
        self.assertGreaterEqual(
            result["metrics"]["helper_max_cluster_width_logical"], 30.0
        )
        self.assertLessEqual(
            result["metrics"]["helper_max_horizontal_run_logical"],
            visual.HELPER_MAX_HORIZONTAL_RUN,
        )
        self.assertEqual(result["helper_failed_checks"], [])

    def test_loaded_masked_key_dark(self) -> None:
        result = visual.classify_client(make_client("dark"))
        self.assertEqual(result["verdict"], "loaded", result)
        self.assertEqual(result["theme"], "dark")

    def test_blank_placeholder_light(self) -> None:
        result = visual.classify_client(
            make_client("light", field_state="blank", value="placeholder")
        )
        self.assertEqual(result["verdict"], "blank", result)
        self.assertEqual(result["reason"], "blank_placeholder")
        self.assertEqual(result["border_state"], "blank")
        self.assertEqual(result["value_pattern"], "placeholder")

    def test_blank_placeholder_dark(self) -> None:
        result = visual.classify_client(
            make_client("dark", field_state="blank", value="placeholder")
        )
        self.assertEqual(result["verdict"], "blank", result)
        self.assertEqual(result["theme"], "dark")

    def test_loaded_and_blank_at_125_percent_scale(self) -> None:
        loaded = visual.classify_client(make_client("light", scale=1.25))
        self.assertEqual(loaded["verdict"], "loaded", loaded)
        blank = visual.classify_client(
            make_client("light", scale=1.25, field_state="blank", value="placeholder")
        )
        self.assertEqual(blank["verdict"], "blank", blank)

    def test_partially_offscreen_window_classifies_visible_column(self) -> None:
        result = visual.classify_client(
            make_client("light", visible=(20.0, 0.0, 1044.0, 700.0))
        )
        self.assertEqual(result["verdict"], "loaded", result)

    def test_1024_wide_work_area_window_classifies(self) -> None:
        # Bounds::centered clips the requested 1080x700 window to the runner's
        # 1024-wide work area; the committed layout is then 1024x700.
        loaded = visual.classify_client(make_client("light", logical_width=1024.0))
        self.assertEqual(loaded["verdict"], "loaded", loaded)
        blank = visual.classify_client(
            make_client(
                "dark", logical_width=1024.0, field_state="blank", value="placeholder"
            )
        )
        self.assertEqual(blank["verdict"], "blank", blank)

    def test_cleartype_like_fringes_do_not_change_the_verdict(self) -> None:
        loaded = visual.classify_client(make_client("light", fringes=True))
        self.assertEqual(loaded["verdict"], "loaded", loaded)
        blank = visual.classify_client(
            make_client("light", field_state="blank", value="placeholder", fringes=True)
        )
        self.assertEqual(blank["verdict"], "blank", blank)

    def test_fractional_antialiased_border_rows_still_classify(self) -> None:
        loaded = visual.classify_client(
            make_client("light", fractional_border=True)
        )
        self.assertEqual(loaded["verdict"], "loaded", loaded)
        blank = visual.classify_client(
            make_client(
                "dark",
                field_state="blank",
                value="placeholder",
                fractional_border=True,
            )
        )
        self.assertEqual(blank["verdict"], "blank", blank)

    def test_black_or_occluded_image_is_unproven(self) -> None:
        result = visual.classify_client(
            make_client("light", override_bg=(0, 0, 0))
        )
        self.assertEqual(result["verdict"], "unproven")
        self.assertEqual(result["reason"], "background_mismatch")

    def test_privacy_page_like_image_is_unproven(self) -> None:
        result = visual.classify_client(
            make_client("light", override_bg=(0x2B, 0x57, 0x9A))
        )
        self.assertEqual(result["verdict"], "unproven")
        self.assertEqual(result["reason"], "background_mismatch")

    def test_mismatched_state_and_value_is_unproven(self) -> None:
        loaded_border_placeholder = visual.classify_client(
            make_client("light", field_state="loaded", value="placeholder")
        )
        self.assertEqual(loaded_border_placeholder["verdict"], "unproven")
        self.assertIn("state_mismatch", loaded_border_placeholder["reason"])
        blank_border_mask = visual.classify_client(
            make_client("light", field_state="blank", value="mask")
        )
        self.assertEqual(blank_border_mask["verdict"], "unproven")

    def test_solid_bar_or_empty_value_slot_is_unproven(self) -> None:
        empty = make_client("light")
        # Remove the dots by repainting the value slot with the card color.
        result_empty = visual.classify_client(
            make_client("light", value="none")
        )
        self.assertEqual(result_empty["verdict"], "unproven")
        self.assertEqual(result_empty["value_pattern"], "empty")
        self.assertIsInstance(empty, dict)

        bar = make_client("light", field_state="blank", value="placeholder")
        # A full-width solid block is not placeholder text.
        colors = visual.THEMES["light"]
        width = bar["width"]
        bgra = bytearray(bar["bgra"])
        layout = visual.logical_column(WIDTH)
        left = int(layout["column_left"] + visual.VALUE_OFFSET_X)
        for yy in range(286, 300):
            for xx in range(left, left + 100):
                _put(bgra, width, xx, yy, colors["text"])
        bar["bgra"] = bytes(bgra)
        result_bar = visual.classify_client(bar)
        self.assertEqual(result_bar["verdict"], "unproven")

    def test_non_foreground_or_covered_capture_is_unproven(self) -> None:
        for kwargs, reason in (
            ({"foreground": False}, "window_not_foreground"),
            ({"covered": True}, "window_occluded"),
        ):
            with self.subTest(kwargs=kwargs):
                result = visual.classify_client(make_client("light", **kwargs))
                self.assertEqual(result["verdict"], "unproven", result)
                self.assertEqual(result["reason"], reason)
        for field in ("foreground", "covered"):
            with self.subTest(missing=field):
                bitmap = make_client("light")
                del bitmap[field]
                result = visual.classify_client(bitmap)
                self.assertEqual(result["verdict"], "unproven", result)

    def test_word_wide_helper_clusters_are_accepted(self) -> None:
        # The pinned English copy's longest words ("available", "checked;") are
        # under 50 logical px at 12 px; a word can be one contiguous cluster.
        words = (12.0, 28.0, 48.0, 16.0, 32.0, 18.0, 26.0, 14.0, 22.0)
        for field_state, value, expected in (
            ("loaded", "mask", "loaded"),
            ("blank", "placeholder", "blank"),
        ):
            with self.subTest(field_state=field_state):
                result = visual.classify_client(
                    make_client(
                        "light",
                        field_state=field_state,
                        value=value,
                        helper_words=words,
                    )
                )
                self.assertEqual(result["verdict"], expected, result)
                self.assertEqual(result["helper_failed_checks"], [])
                self.assertGreaterEqual(
                    result["metrics"]["helper_max_cluster_width_logical"], 45.0
                )
                self.assertGreaterEqual(
                    result["metrics"]["helper_max_horizontal_run_logical"], 10.0
                )
                self.assertLessEqual(
                    result["metrics"]["helper_max_horizontal_run_logical"],
                    visual.HELPER_MAX_HORIZONTAL_RUN,
                )

    def test_solid_bar_or_block_in_helper_region_is_unproven(self) -> None:
        full_bar = visual.classify_client(make_client("light", helper_bar=WIDTH))
        self.assertEqual(full_bar["verdict"], "unproven", full_bar)
        self.assertEqual(full_bar["reason"], "helper_obstructed")
        self.assertIn("horizontal_run", full_bar["helper_failed_checks"])
        for width, height in (
            (120.0, 10.0),
            (40.0, 10.0),
            (30.0, 10.0),
            (10.0, 20.0),
        ):
            with self.subTest(width=width, height=height):
                block = visual.classify_client(
                    make_client("light", helper_bar=width, helper_bar_height=height)
                )
                self.assertEqual(block["verdict"], "unproven", block)
                self.assertEqual(block["reason"], "helper_obstructed")
                if (
                    height <= visual.HELPER_MAX_VERTICAL_SPAN
                    and width > visual.HELPER_MAX_HORIZONTAL_RUN
                ):
                    self.assertIn("horizontal_run", block["helper_failed_checks"])
                if height > visual.HELPER_MAX_VERTICAL_SPAN:
                    self.assertIn("vertical_span", block["helper_failed_checks"])

    def test_missing_helper_line_is_unproven(self) -> None:
        result = visual.classify_client(
            make_client("light", helper=False)
        )
        self.assertEqual(result["verdict"], "unproven")
        self.assertEqual(result["reason"], "helper_missing")

    def test_clipped_value_region_is_unproven(self) -> None:
        # Only the sidebar side is visible; the content column is clipped away.
        result = visual.classify_client(
            make_client("light", visible=(0.0, 0.0, 300.0, 700.0))
        )
        self.assertEqual(result["verdict"], "unproven")
        self.assertIn(
            result["reason"],
            ("background_mismatch", "field_not_found", "value_region_not_visible"),
        )

    def test_narrow_client_is_unproven(self) -> None:
        result = visual.classify_client(make_client("light", logical_width=800.0))
        self.assertEqual(result["verdict"], "unproven")
        self.assertEqual(result["reason"], "client_too_narrow")

    def test_eight_tall_clusters_are_not_a_mask_or_placeholder(self) -> None:
        result = visual.classify_client(
            make_client("light", field_state="loaded", value="mask", tall_mask=True)
        )
        self.assertEqual(result["verdict"], "unproven", result)

    def test_invalid_bitmap_is_unproven(self) -> None:
        for bad in (
            None,
            {},
            {"width": 10, "height": 10, "scale": 1.0, "logical_origin": (0, 0), "bgra": b""},
            {"width": 10, "height": 10, "scale": 0.1, "logical_origin": (0, 0), "bgra": b"x" * 400},
        ):
            with self.subTest(bad=bad):
                self.assertEqual(visual.classify_client(bad)["verdict"], "unproven")

    def test_verdicts_never_contain_pixel_data(self) -> None:
        result = visual.classify_client(make_client("light"))
        text = repr(result)
        self.assertNotIn("bgra", text.lower())
        self.assertNotIn("png", text.lower())


if __name__ == "__main__":
    unittest.main()
