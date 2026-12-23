//! The colors both apps are drawn with. The desktop reads the palettes; Android gets them, and the map, from `json`.
use crate::map;

/// One theme's colors, as 0xRRGGBB.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    /// The window's background, and the circle behind the ferret.
    pub ground: u32,
    pub hole: u32,
    /// Cards, the tab bar and the window buttons.
    pub surface: u32,
    /// Open menus, and the Cancel and Disconnect button.
    pub menu: u32,
    pub text: u32,
    pub muted: u32,
    /// A switch that is off, and choices that cannot be picked.
    pub off: u32,
    /// Filled controls, text on them, and accent-colored text.
    pub accent: u32,
    pub ink: u32,
    pub accent_text: u32,
    /// The ferret while disconnected and while connecting.
    pub idle: u32,
    pub busy: u32,
    /// The map's land.
    pub dots: u32,
    /// The burrows behind everything: the near tunnels, the deep ones, and their lit lower edge.
    pub near: u32,
    pub deep: u32,
    pub lip: u32,
}

const DARK: Palette = Palette { ground: 0x161b18, hole: 0x0a0d0b, surface: 0x202723, menu: 0x303b35, text: 0xf0f4f1, muted: 0xa3afa8,
    off: 0x5f6e66, accent: 0x9ecfb0, ink: 0x15271e, accent_text: 0x9ecfb0, idle: 0x7d8882, busy: 0xf3dda3, dots: 0x4b5b52,
    near: 0x0e1210, deep: 0x131815, lip: 0x1f2622 };
const LIGHT: Palette = Palette { ground: 0xeff3f0, hole: 0xdfe6e1, surface: 0xffffff, menu: 0xdde5df, text: 0x19211c, muted: 0x54615a,
    off: 0xa9b5ae, accent: 0x9ecfb0, ink: 0x15271e, accent_text: 0x28704a, idle: 0x8b9790, busy: 0xb98a1e, dots: 0xb3c0b8,
    near: 0xe2e9e4, deep: 0xe9eeea, lip: 0xfafcfb };

/// The theme's colors. Connected, the whole app turns green.
pub fn palette(dark: bool, connected: bool) -> Palette {
    match (dark, connected) {
        (true, false) => DARK,
        (true, true) => Palette { ground: 0x15261d, hole: 0x0b1610, surface: 0x1f3529, menu: 0x2d4a3a, dots: 0x48705a,
            near: 0x0e1b15, deep: 0x122219, lip: 0x1d3427, ..DARK },
        (false, false) => LIGHT,
        (false, true) => Palette { ground: 0xd9ecdf, hole: 0xc3dfcd, surface: 0xf4fbf6, menu: 0xc3dfcd, dots: 0x9cc0aa,
            near: 0xc9e0d1, deep: 0xd1e6d8, lip: 0xe8f6ec, ..LIGHT },
    }
}

/// `{"ok":true,"dark":{...},"dark_on":{...},"light":{...},"light_on":{...},"map":{"width":,"height":,"dot":,"dots":[x,y,...]},
/// "flags":"ad ae ..."}`,
/// each palette with the fields of `Palette` as numbers.
#[allow(dead_code)]
pub fn json() -> String {
    let colors = |dark, connected| {
        let p = palette(dark, connected);
        crate::object(&[("ground", p.ground), ("hole", p.hole), ("surface", p.surface), ("menu", p.menu), ("text", p.text),
            ("muted", p.muted), ("off", p.off), ("accent", p.accent), ("ink", p.ink), ("accent_text", p.accent_text),
            ("idle", p.idle), ("busy", p.busy), ("dots", p.dots),
            ("near", p.near), ("deep", p.deep), ("lip", p.lip)].map(|(name, color)| (name, color.to_string())))
    };
    let dots: Vec<String> = map::dots().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
    let map = crate::object(&[("width", map::SIZE.0.to_string()), ("height", map::SIZE.1.to_string()), ("dot", map::DOT.to_string()),
        ("dots", format!("[{}]", dots.join(",")))]);
    crate::object(&[("ok", "true".into()), ("dark", colors(true, false)), ("dark_on", colors(true, true)),
        ("light", colors(false, false)), ("light_on", colors(false, true)), ("map", map),
        ("flags", crate::quote(&map::flags().collect::<Vec<_>>().join(" ")))])
}
