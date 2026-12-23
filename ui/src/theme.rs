//! Colors, fonts, brand images and drawn icons. The colors come from the core's `design`, which Android shares.
use eframe::egui::{self, Color32, FontFamily, FontId, Pos2, Rect, Shape, Stroke, Vec2};
use mustela_core::design;

/// The system's light or dark theme, greener the more `connected` (0 to 1) the VPN is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub ground: Color32,
    pub hole: Color32,
    pub surface: Color32,
    pub menu: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub off: Color32,
    pub accent: Color32,
    pub ink: Color32,
    pub accent_text: Color32,
    pub idle: Color32,
    pub busy: Color32,
    pub dots: Color32,
    pub near: Color32,
    pub deep: Color32,
    pub lip: Color32,
}

impl Palette {
    pub fn new(dark: bool, connected: f32) -> Self {
        let (off, on) = (design::palette(dark, false), design::palette(dark, true));
        let color = |field: fn(&design::Palette) -> u32| mix(rgb(field(&off)), rgb(field(&on)), connected);
        Self { ground: color(|p| p.ground), hole: color(|p| p.hole), surface: color(|p| p.surface), menu: color(|p| p.menu),
            text: color(|p| p.text), muted: color(|p| p.muted), off: color(|p| p.off), accent: color(|p| p.accent), ink: color(|p| p.ink),
            accent_text: color(|p| p.accent_text), idle: color(|p| p.idle), busy: color(|p| p.busy), dots: color(|p| p.dots),
            near: color(|p| p.near), deep: color(|p| p.deep), lip: color(|p| p.lip) }
    }
    /// Behind the chosen row of a list.
    pub fn pick(&self) -> Color32 { self.accent_text.gamma_multiply(0.11) }
    /// Behind the row under the pointer.
    pub fn hover(&self) -> Color32 { self.muted.gamma_multiply(0.13) }
}

fn rgb(color: u32) -> Color32 { let [_, r, g, b] = color.to_be_bytes(); Color32::from_rgb(r, g, b) }

/// From `a` to `b` as `t` goes from 0 to 1.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 { a.lerp_to_gamma(b, t.clamp(0.0, 1.0)) }

pub const REGULAR: f32 = 14.0;

pub fn regular(size: f32) -> FontId { FontId::new(size, FontFamily::Proportional) }
pub fn bold(size: f32) -> FontId { FontId::new(size, FontFamily::Name("bold".into())) }
pub fn semibold(size: f32) -> FontId { FontId::new(size, FontFamily::Name("semibold".into())) }

fn read_first(paths: &[&str]) -> Option<Vec<u8>> { paths.iter().find_map(|p| std::fs::read(p).ok()) }

/// Uses the system's UI font where a known one is installed, so text looks
/// like the rest of the desktop; egui's bundled fonts cover the rest.
pub fn install_fonts(ctx: &egui::Context) {
    #[cfg(windows)]
    let (regular, semibold, bold) = {
        let fonts = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()) + r"\Fonts\";
        let at = |name: &str| fonts.clone() + name;
        (read_first(&[&at("segoeui.ttf")]), read_first(&[&at("seguisb.ttf"), &at("segoeuib.ttf")]),
         read_first(&[&at("segoeuib.ttf")]))
    };
    #[cfg(not(windows))]
    let (regular, semibold, bold) = {
        let regular = read_first(&[
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/cantarell/Cantarell-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"]);
        let semibold = read_first(&[
            "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf", "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
            "/usr/share/fonts/google-noto/NotoSans-SemiBold.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
            "/usr/share/fonts/noto/NotoSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf"]);
        let bold = read_first(&[
            "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf", "/usr/share/fonts/noto/NotoSans-Bold.ttf",
            "/usr/share/fonts/google-noto/NotoSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf"]);
        (regular, semibold, bold)
    };
    let mut fonts = egui::FontDefinitions::default();
    let fallback: Vec<String> = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut family = |name: &str, data: Option<Vec<u8>>, family: FontFamily, inherit: Option<&str>| {
        let mut list = Vec::new();
        if let Some(data) = data {
            fonts.font_data.insert(name.into(), egui::FontData::from_owned(data).into());
            list.push(name.to_owned());
        } else if let Some(inherit) = inherit {
            list.push(inherit.to_owned());
        }
        list.extend(fallback.iter().cloned());
        fonts.families.insert(family, list);
    };
    let has_regular = regular.is_some();
    family("system", regular, FontFamily::Proportional, None);
    let base = has_regular.then_some("system");
    family("system-semibold", semibold, FontFamily::Name("semibold".into()), base);
    family("system-bold", bold, FontFamily::Name("bold".into()), base);
    ctx.set_fonts(fonts);
}

pub struct Images {
    /// The ferret's outline, white so that it can be tinted.
    pub ferret: egui::TextureHandle,
    pub riseup: egui::TextureHandle,
    pub warp: egui::TextureHandle,
    pub proton: egui::TextureHandle,
    pub windscribe: egui::TextureHandle,
    pub vpngate: egui::TextureHandle,
    pub quad9: egui::TextureHandle,
    pub adguard: egui::TextureHandle,
    pub controld: egui::TextureHandle,
    pub cloudflare: egui::TextureHandle,
    flags: egui::TextureHandle,
}

/// A flag's size.
pub const FLAG: Vec2 = Vec2::new(20.0, 14.0);

pub const LOGO: &[u8] = include_bytes!("../assets/mustela.png");

pub fn decode(bytes: &[u8]) -> image::RgbaImage {
    image::load_from_memory_with_format(bytes, image::ImageFormat::Png).map(|i| i.to_rgba8())
        .unwrap_or_else(|_| image::RgbaImage::new(1, 1))
}

impl Images {
    /// A provider's logo. Automatic and VPN Default have none.
    pub fn logo(&self, id: &str) -> Option<&egui::TextureHandle> {
        Some(match id {
            "riseup" => &self.riseup, "warp" => &self.warp, "proton" => &self.proton, "windscribe" => &self.windscribe,
            "vpngate" => &self.vpngate, "quad9" => &self.quad9, "adguard" => &self.adguard, "controld" => &self.controld,
            "cloudflare" => &self.cloudflare, _ => return None,
        })
    }
    /// Draws a country's flag (`mustela_core::map::flag`) with the middle of its left edge at `left`.
    pub fn paint_flag(&self, painter: &egui::Painter, flag: usize, left: Pos2, opacity: f32) {
        let cell = Pos2::new((flag % 16) as f32 * 64.0 + 2.0, (flag / 16) as f32 * 46.0 + 2.0);
        let part = Rect::from_min_size(cell, Vec2::new(60.0, 42.0));
        let sheet = self.flags.resolution_vec2();
        let uv = Rect::from_min_max((part.min.to_vec2() / sheet).to_pos2(), (part.max.to_vec2() / sheet).to_pos2());
        painter.image(self.flags.id(), Rect::from_min_size(left - Vec2::new(0.0, FLAG.y / 2.0), FLAG), uv, Color32::WHITE.gamma_multiply(opacity));
    }
    pub fn load(ctx: &egui::Context) -> Self {
        let options = egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear));
        let load = |name: &str, image: image::RgbaImage| {
            let size = [image.width() as usize, image.height() as usize];
            ctx.load_texture(name, egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw()), options)
        };
        let texture = |name: &str, bytes: &[u8]| load(name, decode(bytes));
        let mut ferret = decode(LOGO);
        for pixel in ferret.pixels_mut() { pixel.0[..3].fill(255); }
        Self {
            ferret: load("ferret", ferret),
            riseup: texture("riseup", include_bytes!("../assets/riseup.png")),
            warp: texture("warp", include_bytes!("../assets/warp.png")),
            proton: texture("proton", include_bytes!("../assets/proton.png")),
            windscribe: texture("windscribe", include_bytes!("../assets/windscribe.png")),
            vpngate: texture("vpngate", include_bytes!("../assets/vpngate.png")),
            quad9: texture("quad9", include_bytes!("../assets/quad9.png")),
            adguard: texture("adguard", include_bytes!("../assets/adguard.png")),
            controld: texture("controld", include_bytes!("../assets/controld.png")),
            cloudflare: texture("cloudflare", include_bytes!("../assets/cloudflare.png")),
            flags: texture("flags", include_bytes!("../assets/flags.png")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon { Bolt, Shield, Pin, Globe, Check, Right, Down, Back, Minimize, Close }

/// Draws a line icon, designed on a 24 by 24 grid, in a square of `size` around `center`.
pub fn paint_icon(painter: &egui::Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    let lines: &[&[(f32, f32)]] = match icon {
        Icon::Bolt => &[&[(13.0, 3.0), (5.0, 13.5), (11.0, 13.5), (10.0, 21.0), (18.0, 10.5), (12.0, 10.5), (13.0, 3.0)]],
        Icon::Shield => &[&[(12.0, 3.0), (19.5, 6.0), (19.5, 11.5), (18.9, 14.7), (17.4, 17.4), (15.0, 19.5), (12.0, 21.0),
            (9.0, 19.5), (6.6, 17.4), (5.1, 14.7), (4.5, 11.5), (4.5, 6.0), (12.0, 3.0)]],
        Icon::Pin => &[&[(12.0, 21.0), (9.2, 18.1), (7.0, 15.3), (5.5, 12.6), (5.0, 10.0), (5.3, 7.8), (6.3, 5.9), (7.9, 4.3),
            (9.8, 3.3), (12.0, 3.0), (14.2, 3.3), (16.1, 4.3), (17.7, 5.9), (18.7, 7.8), (19.0, 10.0), (18.5, 12.6),
            (17.0, 15.3), (14.8, 18.1), (12.0, 21.0)],
            &[(14.5, 10.0), (14.0, 11.5), (12.8, 12.4), (11.2, 12.4), (10.0, 11.5), (9.5, 10.0), (10.0, 8.5), (11.2, 7.6),
            (12.8, 7.6), (14.0, 8.5), (14.5, 10.0)]],
        Icon::Globe => &[&[(21.0, 12.0), (20.6, 14.8), (19.3, 17.3), (17.3, 19.3), (14.8, 20.6), (12.0, 21.0), (9.2, 20.6), (6.7, 19.3),
            (4.7, 17.3), (3.4, 14.8), (3.0, 12.0), (3.4, 9.2), (4.7, 6.7), (6.7, 4.7), (9.2, 3.4), (12.0, 3.0),
            (14.8, 3.4), (17.3, 4.7), (19.3, 6.7), (20.6, 9.2), (21.0, 12.0)],
            &[(3.0, 12.0), (21.0, 12.0)],
            &[(12.0, 3.0), (13.7, 5.6), (14.7, 8.7), (15.0, 12.0), (14.7, 15.3), (13.7, 18.4), (12.0, 21.0)],
            &[(12.0, 3.0), (10.3, 5.6), (9.3, 8.7), (9.0, 12.0), (9.3, 15.3), (10.3, 18.4), (12.0, 21.0)]],
        Icon::Check => &[&[(5.0, 12.5), (9.5, 17.0), (19.0, 7.5)]],
        Icon::Right => &[&[(9.0, 6.0), (15.0, 12.0), (9.0, 18.0)]],
        Icon::Down => &[&[(6.0, 9.0), (12.0, 15.0), (18.0, 9.0)]],
        Icon::Back => &[&[(15.0, 5.0), (8.0, 12.0), (15.0, 19.0)]],
        Icon::Minimize => &[&[(6.0, 12.0), (18.0, 12.0)]],
        Icon::Close => &[&[(6.0, 6.0), (18.0, 18.0)], &[(18.0, 6.0), (6.0, 18.0)]],
    };
    let scale = size / 24.0;
    let stroke = Stroke::new(1.8 * scale, color);
    let area = Rect::from_center_size(center, Vec2::splat(size));
    for line in lines {
        let points: Vec<Pos2> = line.iter().map(|(x, y)| area.min + Vec2::new(*x, *y) * scale).collect();
        painter.add(if line.first() == line.last() { Shape::closed_line(points[1..].to_vec(), stroke) } else { Shape::line(points, stroke) });
    }
}
