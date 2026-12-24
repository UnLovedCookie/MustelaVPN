//! The colors both apps are drawn with. The desktop reads the palettes; Android gets them, and the map, from `json`.
use crate::map;

macro_rules! palette {
    ($($(#[$about:meta])* $color:ident,)*) => {
        /// One theme's colors: 0xRRGGBB here, the desktop's own type there. A color added to the list below is
        /// in both apps' palettes; Android names it in Theme.kt.
        #[derive(Clone, Copy, Debug, PartialEq)]
        pub struct Palette<C = u32> { $($(#[$about])* pub $color: C,)* }

        impl Palette {
            /// Each color of this palette and of `other`, made into one by `mix`.
            #[allow(dead_code)] // Android mixes them itself, in Theme.kt.
            pub fn with<C>(&self, other: &Self, mix: impl Fn(u32, u32) -> C) -> Palette<C> {
                Palette { $($color: mix(self.$color, other.$color),)* }
            }
            fn json(&self) -> String { crate::object(&[$((stringify!($color), self.$color.to_string()),)*]) }
        }
    };
}
palette! {
    /// The window's background, and the circle behind the ferret.
    ground,
    hole,
    /// Cards, the tab bar and the window buttons.
    surface,
    /// Open menus, and the Cancel and Disconnect button.
    menu,
    text,
    muted,
    /// A switch that is off, and choices that cannot be picked.
    off,
    /// Filled controls, text on them, and accent-colored text.
    accent,
    ink,
    accent_text,
    /// The ferret while disconnected and while connecting.
    idle,
    busy,
    /// The map's land.
    dots,
    /// The burrows behind everything: the near tunnels, the deep ones, and their lit lower edge.
    near,
    deep,
    lip,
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
pub fn json() -> String {
    let colors = |dark, connected| palette(dark, connected).json();
    let dots: Vec<String> = map::dots().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
    let map = crate::object(&[("width", map::SIZE.0.to_string()), ("height", map::SIZE.1.to_string()), ("dot", map::DOT.to_string()),
        ("dots", format!("[{}]", dots.join(",")))]);
    crate::object(&[("ok", "true".into()), ("dark", colors(true, false)), ("dark_on", colors(true, true)),
        ("light", colors(false, false)), ("light_on", colors(false, true)), ("map", map),
        ("flags", crate::quote(&map::flags().collect::<Vec<_>>().join(" ")))])
}
