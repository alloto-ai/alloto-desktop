//! Small, deliberately boring color tokens for the D2 trial.

use gpui::{FontWeight, Rgba, rgb};

pub const APP_BG: u32 = 0x0b1220;
pub const SIDEBAR_BG: u32 = 0x0f172a;
pub const SURFACE: u32 = 0x111c2f;
pub const SURFACE_ALT: u32 = 0x0e1828;
pub const BORDER: u32 = 0x26364f;
pub const BORDER_SOFT: u32 = 0x1c2a40;
pub const TEXT: u32 = 0xf1f5f9;
pub const MUTED: u32 = 0x9aa9bf;
pub const FAINT: u32 = 0x68788f;
pub const ACCENT: u32 = 0x38bdf8;
pub const ACCENT_DEEP: u32 = 0x0ea5e9;
pub const ACCENT_WASH: u32 = 0x0b2a3d;
pub const SUCCESS: u32 = 0x34d399;
pub const WARN: u32 = 0xfbbf24;
pub const WARN_WASH: u32 = 0x3a2c10;
pub const DANGER: u32 = 0xf87171;
pub const DANGER_WASH: u32 = 0x3a171b;
pub const INFO: u32 = 0x93c5fd;
pub const CHIP: u32 = 0x1b2940;

pub fn color(value: u32) -> Rgba {
    rgb(value)
}

pub const WEIGHT_REGULAR: FontWeight = FontWeight(400.0);
pub const WEIGHT_MEDIUM: FontWeight = FontWeight(500.0);
pub const WEIGHT_SEMIBOLD: FontWeight = FontWeight(600.0);
pub const WEIGHT_BOLD: FontWeight = FontWeight(700.0);
