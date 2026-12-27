//! Controls shared by the pages.
//!
//! Every control that can be pressed starts from a [`Tap`], which carries its
//! focus handle, its hover state and its keyboard ring, so pages only describe
//! what a control looks like and does.

use super::*;

/// Language and palette of the current frame.
#[derive(Clone, Copy)]
pub(super) struct Look {
    pub copy: Copy,
    pub theme: Theme,
}

impl Look {
    pub fn label(self, label: ButtonLabel) -> &'static str {
        label.text(self.copy.language)
    }

    /// The color of a line of text with this meaning.
    pub fn tone(self, tone: Tone) -> u32 {
        match tone {
            Tone::Quiet => self.theme.muted,
            Tone::Good => self.theme.success,
            Tone::Warn => self.theme.warn,
            Tone::Bad => self.theme.danger,
        }
    }
}

pub(super) fn mix(from: u32, to: u32, amount: f32) -> Rgba {
    let amount = amount.clamp(0.0, 1.0);
    let (from, to) = (color(from), color(to));
    let channel = |from: f32, to: f32| from + (to - from) * amount;
    Rgba {
        r: channel(from.r, to.r),
        g: channel(from.g, to.g),
        b: channel(from.b, to.b),
        a: channel(from.a, to.a),
    }
}

fn named(name: impl Into<SharedString>) -> ElementId {
    ElementId::Name(name.into())
}

pub(super) fn spring<T: gpui::SpringTarget>(target: T) -> gpui::SpringAnimation<T> {
    gpui::SpringAnimation::new(motion::SPRING).to(target)
}

// Prefer local glyph variants for unified Han characters. Include each
// script in the fallback list so the picker can always show native names.
pub(crate) fn sans(language: Language) -> Font {
    let mut font = gpui::font(assets::SANS_FAMILY);
    let mut names = Vec::new();
    let scripts = [
        (
            "zh-Hans",
            "PingFang SC",
            "Microsoft YaHei UI",
            "Noto Sans CJK SC",
        ),
        (
            "zh-Hant",
            "PingFang TC",
            "Microsoft JhengHei UI",
            "Noto Sans CJK TC",
        ),
        ("ja", "Hiragino Sans", "Yu Gothic UI", "Noto Sans CJK JP"),
        (
            "ko",
            "Apple SD Gothic Neo",
            "Malgun Gothic",
            "Noto Sans CJK KR",
        ),
    ];
    for preferred in [true, false] {
        for (tag, mac, windows, linux) in scripts {
            if (tag == language.tag()) == preferred {
                names.extend([mac, windows, linux].map(str::to_owned));
            }
        }
    }
    font.fallbacks = Some(FontFallbacks::from_fonts(names));
    font
}

pub(super) fn mono() -> Font {
    let mut font = gpui::font(assets::MONO_FAMILY);
    font.fallbacks = Some(FontFallbacks::from_fonts(vec![
        "Menlo".to_owned(),
        "Consolas".to_owned(),
        "PingFang SC".to_owned(),
        "Microsoft YaHei UI".to_owned(),
        "PingFang TC".to_owned(),
        "Microsoft JhengHei UI".to_owned(),
        "Hiragino Sans".to_owned(),
        "Yu Gothic UI".to_owned(),
        "Apple SD Gothic Neo".to_owned(),
        "Malgun Gothic".to_owned(),
    ]));
    font
}

pub(super) fn icon(path: &'static str, size: f32, tone: impl Into<gpui::Hsla>) -> gpui::Svg {
    svg()
        .path(path)
        .size(px(size))
        .flex_none()
        .text_color(tone.into())
}

pub(super) fn spinner(size: f32, tone: impl Into<gpui::Hsla>) -> AnyElement {
    icon(assets::ICON_SPINNER, size, tone)
        .with_timed_transformation(TimedTransformation::rotation(
            Duration::from_millis(900),
            Transformation::default(),
        ))
        .into_any_element()
}

/// The Alloto mark. GPUI tints a whole SVG, so its three shapes are stacked.
pub(super) fn brand_mark(size: f32, theme: Theme) -> AnyElement {
    let layer = |path, tone| icon(path, size, color(tone)).absolute().top_0().left_0();
    div()
        .flex_none()
        .size(px(size))
        .child(layer(assets::BRAND_RING, theme.brand_ring))
        .child(layer(assets::BRAND_SAIL, theme.brand_sail))
        .child(layer(assets::BRAND_SAIL_SMALL, theme.brand_sail_small))
        .into_any_element()
}

/// Fade an element in, rising a few points. Runs again when `id` changes.
pub(super) fn enter<E: Styled + IntoElement + 'static>(
    element: E,
    id: impl Into<SharedString>,
    milliseconds: u64,
    rise: f32,
) -> AnyElement {
    enter_after(0, element, id, milliseconds, rise)
}

/// [`enter`] after waiting, so rows can follow one another.
fn enter_after<E: Styled + IntoElement + 'static>(
    wait: u64,
    element: E,
    id: impl Into<SharedString>,
    milliseconds: u64,
    rise: f32,
) -> AnyElement {
    let total = wait + milliseconds;
    element
        .with_animation(
            named(id),
            Animation::new(Duration::from_millis(total)).with_easing(motion::delayed(wait, total)),
            move |element, delta| {
                element
                    .opacity(delta)
                    .relative()
                    .top(px(rise * (1.0 - delta)))
            },
        )
        .into_any_element()
}

/// The ring around the control that has the keyboard, two points away from it.
/// It is a stroke: a shadow is a filled shape and shows through every control
/// that has no background of its own.
fn focus_ring(focus: FocusHandle, theme: Theme, radius: f32) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, _, window, _| {
            if focus.is_focused(window) && window.last_input_was_keyboard() {
                window.paint_quad(gpui::quad(
                    bounds.dilate(px(4.)),
                    px(radius + 4.),
                    gpui::transparent_black(),
                    px(2.),
                    color(theme.accent),
                    gpui::BorderStyle::Solid,
                ));
            }
        },
    )
    .absolute()
    .inset_0()
}

/// The accent halo around the focused key field.
pub(super) fn field_halo(theme: Theme, amount: f32) -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: theme
            .focus_halo()
            .opacity(theme.focus_halo().a * amount)
            .into(),
        offset: point(px(0.), px(0.)),
        blur_radius: px(0.),
        spread_radius: px(3. * amount),
        inset: false,
    }]
}

type HoverHandler = Box<dyn Fn(&bool, &mut Window, &mut App)>;

/// What a pressable control needs from the view.
pub(super) struct Tap {
    id: SharedString,
    focus: FocusHandle,
    probe: AnyElement,
    hovered: bool,
    on_hover: HoverHandler,
}

impl Tap {
    /// The control's box: pointer, focus ring, press feedback, and a layer
    /// that fades in while the pointer is over it. Content goes on top.
    pub fn surface(
        self,
        theme: Theme,
        radius: f32,
        hover_fill: Option<u32>,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Stateful<Div> {
        let ring = focus_ring(self.focus.clone(), theme, radius);
        let selector = self.id.to_string();
        div()
            .id(self.id)
            .debug_selector(move || selector)
            // A press here must not also reach what is behind, such as the
            // strip that moves the window.
            .block_mouse_except_scroll()
            .rounded(px(radius))
            .cursor_pointer()
            .track_focus(&self.focus)
            .tab_stop(true)
            .active(|style| style.opacity(0.85))
            .on_hover(self.on_hover)
            .on_click(on_click)
            .child(self.probe)
            .child(ring)
            .children(hover_fill.map(|fill| {
                div()
                    .absolute()
                    .inset_0()
                    .rounded(px(radius))
                    .bg(color(fill))
                    .with_spring(
                        "hover",
                        gpui::SpringAnimation::new(motion::HOVER_SPRING).to(self.hovered),
                        |layer, shown| layer.opacity(shown.0.clamp(0.0, 1.0)),
                    )
            }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonKind {
    Primary,
    Outline,
    Quiet,
}

/// A labelled button. It keeps one identity while it turns unavailable or
/// busy, so its colors move between those states.
pub(super) struct Button {
    id: SharedString,
    label: SharedString,
    kind: ButtonKind,
    icon: Option<&'static str>,
    icon_last: bool,
    enabled: bool,
    busy: bool,
    wide: bool,
    large: bool,
}

impl Button {
    fn new(kind: ButtonKind, id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            kind,
            icon: None,
            icon_last: false,
            enabled: true,
            busy: false,
            wide: false,
            large: false,
        }
    }

    pub fn primary(id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self::new(ButtonKind::Primary, id, label)
    }

    pub fn outline(id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self::new(ButtonKind::Outline, id, label)
    }

    /// Text and icon only.
    pub fn quiet(id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self::new(ButtonKind::Quiet, id, label)
    }

    pub fn icon(mut self, path: &'static str) -> Self {
        self.icon = Some(path);
        self
    }

    /// An icon after the label, for a button that leaves the app.
    pub fn icon_after(mut self, path: &'static str) -> Self {
        self.icon_last = true;
        self.icon(path)
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Show a spinner and accept no press.
    pub fn busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }

    /// Fill the row, at the height of an input.
    pub fn wide(mut self) -> Self {
        self.wide = true;
        self
    }

    /// An outlined button standing where a primary one would.
    pub fn large(mut self) -> Self {
        self.large = true;
        self
    }
}

/// The name of a control that shows only an icon.
struct Tooltip {
    label: ButtonLabel,
    look: Look,
}

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let theme = self.look.theme;
        // The pointer would otherwise cover the text.
        div().pt(px(12.)).pl(px(6.)).child(
            div()
                .rounded(px(6.))
                .border_1()
                .border_color(color(theme.line))
                .bg(color(theme.card))
                .px(px(8.))
                .py(px(4.))
                .font(sans(self.look.copy.language))
                .text_size(px(12.))
                .line_height(px(18.))
                .text_color(color(theme.text))
                .child(self.look.label(self.label)),
        )
    }
}

impl AllotoApp {
    /// Register a pressable control for this frame.
    pub(super) fn tap(&self, id: impl Into<SharedString>, cx: &mut Context<Self>) -> Tap {
        let id = id.into();
        let key = id.clone();
        Tap {
            focus: self.focus_for(&id, cx),
            probe: self.focus_probe(&id),
            hovered: self.hovered.borrow().contains(&id),
            on_hover: Box::new(cx.listener(move |this, hovered: &bool, _, cx| {
                let changed = if *hovered {
                    this.hovered.get_mut().insert(key.clone())
                } else {
                    this.hovered.get_mut().remove(&key)
                };
                if changed {
                    cx.notify();
                }
            })),
            id,
        }
    }

    pub(super) fn button(
        &self,
        button: Button,
        look: Look,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> AnyElement {
        let theme = look.theme;
        let Button {
            id,
            label,
            kind,
            icon: path,
            icon_last,
            enabled,
            busy,
            wide,
            large,
        } = button;
        let (height, padding, size, radius) = match kind {
            ButtonKind::Primary if wide => (42., 14., 14., 8.),
            ButtonKind::Primary => (36., 14., 14., 8.),
            ButtonKind::Outline if large => (36., 14., 14., 8.),
            ButtonKind::Outline => (30., 10., 12., 8.),
            ButtonKind::Quiet => (30., 10., 13., 6.),
        };
        let live = enabled && !busy;
        let element = if live {
            let hover_fill = match kind {
                ButtonKind::Primary => theme.accent_hover,
                ButtonKind::Outline | ButtonKind::Quiet => theme.active_bg,
            };
            self.tap(id.clone(), cx).surface(
                theme,
                radius,
                Some(hover_fill),
                cx.listener(move |this, _: &ClickEvent, window, cx| action(this, window, cx)),
            )
        } else {
            let selector = format!("{id}-{}", if busy { "loading" } else { "disabled" });
            div()
                .id(id.clone())
                .debug_selector(move || selector)
                .rounded(px(radius))
                .cursor_default()
        };
        // The content fades when the label changes, such as Continue turning
        // into Connecting, or Copy into Copied.
        let content = move |ink: Rgba| {
            let mark = if busy {
                Some(spinner(size + 2., ink))
            } else {
                path.map(|path| icon(path, size + 2., ink).into_any_element())
            };
            enter(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(if kind == ButtonKind::Primary { 8. } else { 6. }))
                    .when(icon_last, |this| this.flex_row_reverse())
                    .whitespace_nowrap()
                    .text_color(ink)
                    .children(mark)
                    .child(label.clone()),
                label.clone(),
                motion::SWAP_MS,
                0.,
            )
        };
        element
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .h(px(height))
            .px(px(padding))
            .when(wide, |this| this.w_full())
            .text_size(px(size))
            .font_weight(match kind {
                ButtonKind::Primary => WEIGHT_SEMIBOLD,
                ButtonKind::Outline => WEIGHT_MEDIUM,
                ButtonKind::Quiet => WEIGHT_REGULAR,
            })
            .when(kind == ButtonKind::Outline, |this| this.border_1())
            .with_spring(
                named(format!("{id}-tone")),
                spring(live),
                move |this, on| {
                    let on = on.0;
                    match kind {
                        ButtonKind::Primary => this
                            .bg(mix(theme.track, theme.accent, on))
                            .child(content(mix(theme.muted, theme.accent_ink, on))),
                        ButtonKind::Outline => this
                            .border_color(mix(theme.line, theme.input_line, on))
                            .child(content(mix(theme.muted, theme.soft, on))),
                        ButtonKind::Quiet => this.child(content(color(theme.muted))),
                    }
                },
            )
            .into_any_element()
    }

    /// A square button with an icon only.
    pub(super) fn icon_button(
        &self,
        id: &'static str,
        label: ButtonLabel,
        content: AnyElement,
        look: Look,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> AnyElement {
        self.tap(id, cx)
            .surface(
                look.theme,
                6.,
                Some(look.theme.active_bg),
                cx.listener(move |this, _: &ClickEvent, window, cx| action(this, window, cx)),
            )
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(px(30.))
            .child(content)
            .tooltip(move |_, cx| cx.new(|_| Tooltip { label, look }).into())
            .into_any_element()
    }

    /// A segmented control with equal parts and a thumb that slides to the
    /// selected one.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn segments<T: std::marker::Copy + PartialEq + 'static>(
        &self,
        id: &'static str,
        items: &[(&'static str, &'static str, T)],
        selected: Option<T>,
        width: f32,
        look: Look,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, T, &mut Context<Self>) + Clone + 'static,
    ) -> AnyElement {
        let widths = vec![width; items.len()];
        self.segments_sized(id, items, &widths, selected, look, cx, action)
    }

    /// A segmented control whose parts may have different widths, such as
    /// labels that each get the same horizontal padding. The thumb moves to
    /// and takes the size of the selected part.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn segments_sized<T: std::marker::Copy + PartialEq + 'static>(
        &self,
        id: &'static str,
        items: &[(&'static str, &'static str, T)],
        widths: &[f32],
        selected: Option<T>,
        look: Look,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, T, &mut Context<Self>) + Clone + 'static,
    ) -> AnyElement {
        let theme = look.theme;
        debug_assert_eq!(items.len(), widths.len());
        let at = items
            .iter()
            .position(|(_, _, value)| Some(*value) == selected);
        let thumb_width = at.map_or(0., |at| widths[at]);
        let thumb_left = at.map_or(2., |at| 2. + widths[..at].iter().sum::<f32>());
        let mut control = div()
            .flex_none()
            .flex()
            .p(px(2.))
            .rounded(px(8.))
            .bg(color(theme.active_bg))
            .children(at.map(|_| {
                div()
                    .debug_selector(move || format!("{id}-thumb"))
                    .absolute()
                    .top(px(2.))
                    .h(px(26.))
                    .w(px(thumb_width))
                    .rounded(px(6.))
                    .bg(color(theme.thumb))
                    .when(!theme.dark, |this| {
                        this.border_1().border_color(color(theme.input_line))
                    })
                    .with_spring(
                        named(format!("{id}-thumb")),
                        spring(px(thumb_left)),
                        |this, left| this.left(left),
                    )
            }));
        for (&(name, label, value), width) in items.iter().zip(widths.iter().copied()) {
            let active = Some(value) == selected;
            let action = action.clone();
            control = control.child(
                self.tap(format!("{id}-{name}"), cx)
                    .surface(
                        theme,
                        6.,
                        // A fill would cover the thumb below it.
                        None,
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            action(this, value, cx);
                            cx.notify();
                        }),
                    )
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(width))
                    .h(px(26.))
                    .text_size(px(12.))
                    .with_spring(
                        named(format!("{id}-{name}-tone")),
                        spring(active),
                        move |this, on| {
                            this.child(
                                div()
                                    .relative()
                                    .text_color(mix(theme.muted, theme.text, on.0))
                                    .child(label),
                            )
                        },
                    ),
            );
        }
        control.into_any_element()
    }

    /// The small line button that opens a page of the website.
    pub(super) fn web_link(
        &self,
        id: &'static str,
        label: ButtonLabel,
        path: &'static str,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = look.theme;
        let url = website_url(look.copy.language, path);
        self.tap(id, cx)
            .surface(
                theme,
                6.,
                Some(theme.active_bg),
                cx.listener(move |_, _: &ClickEvent, _, cx| cx.open_url(&url)),
            )
            .flex()
            .flex_none()
            .items_center()
            .gap(px(4.))
            .h(px(24.))
            .px(px(6.))
            .mr(px(-6.))
            .text_size(px(13.))
            .text_color(color(theme.muted))
            .child(look.label(label))
            .child(icon(assets::ICON_EXTERNAL, 13., color(theme.muted)))
            .into_any_element()
    }
}

/// A page of alloto.ai in the app's language. English lives at the root.
pub(super) fn website_url(language: Language, path: &str) -> String {
    let prefix = language.web_prefix();
    format!("https://alloto.ai{prefix}/{path}")
}

/// The box of a check mark; `key` also names it for tests.
pub(super) fn checkbox(checked: bool, key: &str, theme: Theme) -> AnyElement {
    let selector = key.to_owned();
    div()
        .debug_selector(move || selector)
        .size(px(18.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(5.))
        .border_1()
        .with_spring(
            named(format!("{key}-fill")),
            spring(checked),
            move |this, on| {
                let on = on.0.clamp(0.0, 1.0);
                let scale = 0.6 + 0.4 * on;
                this.border_color(mix(theme.input_line, theme.accent, on))
                    .bg(color(theme.accent).opacity(on))
                    .child(
                        icon(assets::ICON_CHECK, 12., color(theme.accent_ink))
                            .opacity(on)
                            .with_transformation(Transformation::scale(size(scale, scale))),
                    )
            },
        )
        .into_any_element()
}

/// The moving parts of a switch, placed inside its [`Tap`].
pub(super) fn switch_face(face: Stateful<Div>, id: &str, value: bool, theme: Theme) -> AnyElement {
    face.flex_none()
        .w(px(36.))
        .h(px(20.))
        .with_spring(
            named(format!("{id}-value")),
            spring(value),
            move |this, on| {
                this.bg(mix(theme.track, theme.accent, on.0)).child(
                    div()
                        .absolute()
                        .top(px(2.))
                        .left(px(2. + 16. * on.0.clamp(0.0, 1.0)))
                        .size(px(16.))
                        .rounded_full()
                        .bg(mix(theme.muted, theme.accent_ink, on.0)),
                )
            },
        )
        .into_any_element()
}

/// A small pill. It fades in again, after `wait` milliseconds, whenever its
/// id changes. Without a tone it is plain text.
pub(super) fn chip(
    label: impl Into<SharedString>,
    tone: Option<Tone>,
    id: impl Into<SharedString>,
    mark: Option<AnyElement>,
    wait: u64,
    look: Look,
) -> AnyElement {
    let theme = look.theme;
    let (ink, fill) = match tone {
        None => (theme.muted, None),
        Some(Tone::Quiet) => (theme.soft, Some(theme.track)),
        Some(Tone::Good) => (theme.success, Some(theme.success_bg)),
        Some(Tone::Warn) => (theme.warn, Some(theme.warn_bg)),
        Some(Tone::Bad) => (theme.danger, Some(theme.danger_bg)),
    };
    enter_after(
        wait,
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(6.))
            .py(px(2.))
            .when_some(fill, |this, fill| this.px(px(8.)).bg(color(fill)))
            .rounded_full()
            .text_size(px(12.))
            .line_height(px(18.))
            .text_color(color(ink))
            .whitespace_nowrap()
            .children(mark)
            .child(label.into()),
        id,
        motion::SWAP_MS,
        0.,
    )
}

/// The bordered surface that holds rows.
pub(super) fn card(theme: Theme) -> Div {
    div()
        .flex()
        .flex_col()
        .rounded(px(12.))
        .border_1()
        .border_color(color(theme.line))
        .bg(color(theme.card))
        .overflow_hidden()
}

/// One row of a card. Every row but the first draws the line above it.
pub(super) fn row(theme: Theme, first: bool, min_height: f32) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(14.))
        .min_h(px(min_height))
        .min_w(px(0.))
        .px(px(18.))
        .py(px(10.))
        .when(!first, |this| {
            this.border_t_1().border_color(color(theme.line))
        })
}

/// The column every page is.
pub(super) fn page_column() -> Div {
    div().w_full().flex().flex_col().gap(px(18.))
}

/// The first line of a page; actions are added after the title.
pub(super) fn page_header(title: impl Into<SharedString>) -> Div {
    let title = title.into();
    div()
        .flex()
        .items_center()
        .gap(px(10.))
        .min_h(px(36.))
        .when(!title.is_empty(), |this| this.child(page_title(title)))
}

pub(super) fn page_title(title: impl Into<SharedString>) -> Div {
    div()
        .min_w(px(0.))
        .truncate()
        .text_size(px(22.))
        .line_height(px(28.))
        .font_weight(WEIGHT_SEMIBOLD)
        .child(title.into())
}

/// The width a single line of text takes in the app's sans font, so a row can
/// give each label the same padding and drop a title only when it will not fit.
pub(super) fn text_width(
    window: &Window,
    language: Language,
    text: &str,
    size: f32,
    weight: gpui::FontWeight,
) -> f32 {
    let mut font = sans(language);
    font.weight = weight;
    let run = gpui::TextRun {
        len: text.len(),
        font,
        color: gpui::transparent_black(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    window
        .text_system()
        .layout_line(text, px(size), &[run], None)
        .width
        .into()
}

/// The heading of a card that lists `count` things.
pub(super) fn card_header(title: &'static str, count: usize, look: Look) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(10.))
        .min_h(px(48.))
        .px(px(18.))
        .border_b_1()
        .border_color(color(look.theme.line))
        .child(div().font_weight(WEIGHT_SEMIBOLD).child(title))
        .child(chip(
            count.to_string(),
            Some(Tone::Quiet),
            format!("{title}-count-{count}"),
            None,
            0,
            look,
        ))
}

/// The name of a row and what is worth knowing about it.
pub(super) fn row_text(title: &'static str, note: Option<&str>, theme: Theme) -> Div {
    div()
        .flex_1()
        .min_w(px(0.))
        .flex()
        .flex_col()
        .child(div().font_weight(WEIGHT_MEDIUM).child(title))
        .children(note.map(|note| hint(note.to_owned(), theme)))
}

/// The part of the window that moves it where the system draws no title bar.
/// It stays clear of every control, so it never takes a click from one.
pub(super) fn window_drag_strip(height: f32) -> Div {
    div()
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h(px(height))
        .when(TRANSPARENT_TITLE_BAR, |this| {
            this.on_mouse_down(gpui::MouseButton::Left, |event, window, _| {
                if event.click_count == 2 {
                    window.titlebar_double_click();
                } else {
                    window.start_window_move();
                }
            })
        })
}

/// A one-line message above the content it is about.
pub(super) fn notice_bar(
    tone: Tone,
    text: impl Into<SharedString>,
    selector: &'static str,
    look: Look,
) -> AnyElement {
    notice_with(tone, text, selector, look, Vec::new())
}

/// A notice with buttons at its end.
pub(super) fn notice_with(
    tone: Tone,
    text: impl Into<SharedString>,
    selector: &'static str,
    look: Look,
    actions: Vec<AnyElement>,
) -> AnyElement {
    let text = text.into();
    let plain = actions.is_empty();
    let (path, ink) = match tone {
        // News one can act on stands out from a plain remark.
        Tone::Quiet if !plain => (assets::ICON_INFO, look.theme.accent_text),
        Tone::Quiet => (assets::ICON_INFO, look.tone(tone)),
        Tone::Good => (assets::ICON_CHECK_CIRCLE, look.tone(tone)),
        Tone::Warn => (assets::ICON_WARNING, look.tone(tone)),
        Tone::Bad => (assets::ICON_X_CIRCLE, look.tone(tone)),
    };
    enter(
        div()
            .debug_selector(move || selector.to_owned())
            .flex()
            .gap(px(9.))
            .rounded(px(10.))
            .border_1()
            .border_color(color(look.theme.line))
            .bg(color(look.theme.card))
            .pl(px(16.))
            .map(|this| {
                if plain {
                    this.items_start().pr(px(16.)).py(px(11.))
                } else {
                    this.items_center().pr(px(10.)).py(px(6.))
                }
            })
            .text_size(px(13.))
            .line_height(px(20.))
            .text_color(color(look.theme.soft))
            .child(
                div()
                    .flex_none()
                    .when(plain, |this| this.pt(px(2.)))
                    .child(icon(path, 16., color(ink))),
            )
            .child(div().flex_1().min_w(px(0.)).child(text.clone()))
            .children(actions),
        format!("{selector}: {text}"),
        motion::PAGE_MS,
        motion::PAGE_RISE,
    )
}

/// Small print under a card.
pub(super) fn hint(text: impl Into<SharedString>, theme: Theme) -> Div {
    div()
        .text_size(px(12.))
        .line_height(px(18.))
        .text_color(color(theme.muted))
        .child(text.into())
}

/// DeepSeek Harness' blue whale, the same in both appearances.
pub(super) const DSH_BRAND: u32 = 0x4D6BFE;

/// A client's mark in one color.
pub(super) fn client_mark(client: ClientId, size: f32, theme: Theme) -> Option<gpui::Svg> {
    let id = client.as_str();
    let tone = if id == crate::ui::model::DSH_CLIENT_ID {
        DSH_BRAND
    } else if id.starts_with("claude") {
        theme.claude
    } else {
        theme.text
    };
    assets::logo_path(id).map(|path| icon(path, size, color(tone)))
}

/// A client's mark in a tile, or two letters for a client without one. Codex
/// has the ChatGPT mark, and its own in color where it is `codex_alone`.
pub(super) fn logo(client: ClientId, codex_alone: bool, theme: Theme) -> AnyElement {
    logo_tile(client, codex_alone, 32., 8., 17., theme)
}

/// [`logo`] for the narrow list of menus.
pub(super) fn small_logo(client: ClientId, codex_alone: bool, theme: Theme) -> AnyElement {
    logo_tile(client, codex_alone, 28., 7., 16., theme)
}

fn logo_tile(
    client: ClientId,
    codex_alone: bool,
    tile: f32,
    radius: f32,
    mark: f32,
    theme: Theme,
) -> AnyElement {
    let mark = match client_mark(client, mark, theme) {
        _ if codex_alone => img(assets::LOGO_CODEX)
            .size(px(mark + 1.))
            .flex_none()
            .into_any_element(),
        Some(mark) => mark.into_any_element(),
        None => div()
            .text_size(px(12.))
            .font_weight(WEIGHT_SEMIBOLD)
            .text_color(color(theme.soft))
            .child(client.display_name().chars().take(2).collect::<String>())
            .into_any_element(),
    };
    div()
        .size(px(tile))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(radius))
        .border_1()
        .border_color(color(theme.line))
        .bg(color(theme.app_bg))
        .child(mark)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsh_mark_keeps_its_brand_blue_in_both_appearances() {
        assert_eq!(DSH_BRAND, 0x4D6BFE);
        let dsh = ClientId::from_static(crate::ui::model::DSH_CLIENT_ID);
        for theme in [Theme::dark(), Theme::light()] {
            assert!(client_mark(dsh, 17., theme).is_some());
        }
    }
}
