//! Motion: one curve, one spring and the durations every transition uses.
//!
//! Enter transitions run on a short ease-out. Anything a person can reverse
//! half way (hover, switches, the selected row, a disclosure) runs on a
//! critically damped spring, which turns around smoothly and never overshoots.
//! GPUI drops both when [`gpui::App::reduce_motion`] is set, and
//! [`follow_system`] keeps that flag equal to the operating system setting.

use gpui::{App, SpringConfig};

/// A page, the sidebar or a notice coming in.
pub const PAGE_MS: u64 = 180;
/// How far a page rises while it fades in.
pub const PAGE_RISE: f32 = 6.0;
/// A pill or button label changing.
pub const SWAP_MS: u64 = 160;
/// Rows of one result appear one after another by this much.
pub const ROW_STAGGER_MS: u64 = 40;
/// One turn of the refresh arrow.
pub const TURN_MS: u64 = 500;
/// How long "Copied" stays on a copy button.
pub const COPIED_MS: u64 = 1_200;

/// Critically damped (`damping = 2 * sqrt(stiffness)`): settled in about a
/// quarter of a second.
pub const SPRING: SpringConfig = SpringConfig::new(900.0, 60.0, 1.0);
/// The same shape at twice the speed, for hover fills that must keep up with
/// the pointer.
pub const HOVER_SPRING: SpringConfig = SpringConfig::new(3_600.0, 120.0, 1.0);

/// Quint ease-out: quick start, no overshoot.
pub fn ease_out(delta: f32) -> f32 {
    1.0 - (1.0 - delta).powi(5)
}

/// Hold the first `wait` milliseconds of a `total` millisecond animation, so
/// staggered rows share one duration.
pub fn delayed(wait: u64, total: u64) -> impl Fn(f32) -> f32 {
    let start = wait as f32 / total as f32;
    move |delta| ease_out(((delta - start) / (1.0 - start)).clamp(0.0, 1.0))
}

/// Copy the system's "reduce motion" setting into GPUI.
pub fn follow_system(cx: &mut App) {
    if let Some(reduce) = system_reduces_motion() {
        cx.set_reduce_motion(reduce);
    }
}

#[cfg(all(target_os = "macos", not(test)))]
fn system_reduces_motion() -> Option<bool> {
    Some(objc2_app_kit::NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion())
}

#[cfg(all(target_os = "windows", not(test)))]
fn system_reduces_motion() -> Option<bool> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
    };
    let mut animations: i32 = 1;
    // SAFETY: this action writes one BOOL to the given pointer and keeps none.
    let read = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&raw mut animations).cast(),
            0,
        )
    };
    (read != 0).then_some(animations == 0)
}

/// Tests set the flag themselves and never read the host's setting.
#[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
fn system_reduces_motion() -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::SpringState;

    #[test]
    fn ease_out_decelerates_without_reversing_or_overshooting() {
        assert_eq!((ease_out(0.0), ease_out(1.0)), (0.0, 1.0));
        let mut previous = 0.0;
        for step in 0..=20 {
            let value = ease_out(step as f32 / 20.0);
            assert!((previous..=1.0).contains(&value));
            previous = value;
        }
    }

    #[test]
    fn a_staggered_row_waits_and_still_finishes() {
        let row = delayed(2 * ROW_STAGGER_MS, PAGE_MS + 2 * ROW_STAGGER_MS);
        assert_eq!(row(0.0), 0.0);
        assert_eq!(row(0.2), 0.0);
        assert!(row(0.5) > 0.0);
        assert_eq!(row(1.0), 1.0);
    }

    #[test]
    fn the_spring_settles_quickly_and_never_overshoots() {
        let mut state = SpringState {
            position: 0.0,
            velocity: 0.0,
        };
        for _ in 0..30 {
            state = SPRING.step(state, 1.0, 1.0 / 100.0);
            assert!(state.position <= 1.0001, "overshoot: {}", state.position);
        }
        assert!(state.position > 0.99, "settled at {}", state.position);
    }
}
