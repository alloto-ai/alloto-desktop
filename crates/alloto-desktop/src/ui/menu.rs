//! Application menu, its keyboard shortcuts, and the matching actions.
//!
//! macOS gives a window no Quit, Close, or Paste shortcut by itself: the
//! application has to provide the menu. Windows draws no menu bar here and
//! handles its own window shortcuts, so only Paste is bound there.

use gpui::{App, KeyBinding, Menu, MenuItem, OsAction, actions};

use super::copy::Copy;

actions!(
    alloto_ui,
    [
        FocusNext,
        FocusPrevious,
        Paste,
        OpenSettings,
        MinimizeWindow,
        CloseWindow,
        Hide,
        HideOthers,
        ShowAll,
        Quit
    ]
);

#[cfg(target_os = "macos")]
const PASTE_SHORTCUT: &str = "cmd-v";
#[cfg(not(target_os = "macos"))]
const PASTE_SHORTCUT: &str = "ctrl-v";

/// Register the application-wide actions and every shortcut once per window.
/// Actions that need the window or the session are handled by the view root.
pub(crate) fn install(cx: &mut App) {
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    cx.bind_keys([
        KeyBinding::new("tab", FocusNext, None),
        KeyBinding::new("shift-tab", FocusPrevious, None),
        KeyBinding::new(PASTE_SHORTCUT, Paste, None),
    ]);
    #[cfg(target_os = "macos")]
    cx.bind_keys([
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("cmd-m", MinimizeWindow, None),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("alt-cmd-h", HideOthers, None),
        KeyBinding::new("cmd-,", OpenSettings, None),
    ]);
}

/// The macOS menu bar in the UI language. The system shows the application's
/// own name in place of the first title.
pub(crate) fn menus(copy: Copy) -> Vec<Menu> {
    vec![
        Menu::new("Alloto").items([
            MenuItem::action(copy.label("desktop-menu-settings"), OpenSettings),
            MenuItem::separator(),
            MenuItem::action(copy.label("desktop-menu-hide"), Hide),
            MenuItem::action(copy.label("desktop-menu-hide-others"), HideOthers),
            MenuItem::action(copy.label("desktop-menu-show-all"), ShowAll),
            MenuItem::separator(),
            MenuItem::action(copy.label("desktop-menu-quit"), Quit),
        ]),
        Menu::new(copy.label("desktop-menu-edit")).items([MenuItem::os_action(
            copy.label("desktop-menu-paste"),
            Paste,
            OsAction::Paste,
        )]),
        Menu::new(copy.label("desktop-menu-window")).items([
            MenuItem::action(copy.label("desktop-menu-minimize"), MinimizeWindow),
            MenuItem::action(copy.label("desktop-menu-close"), CloseWindow),
        ]),
    ]
}
