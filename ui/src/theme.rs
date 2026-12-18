//! Colors, fonts, brand images and drawn icons. The palette follows the
//! system's light or dark theme, with the app's mint accent on top.
use eframe::egui::{self, epaint::CubicBezierShape, pos2, Color32, FontFamily, FontId, Pos2, Rect, Shape, Stroke, Vec2};

pub const ACCENT: Color32 = Color32::from_rgb(0x9e, 0xcf, 0xb0);
pub const ACCENT_INK: Color32 = Color32::from_rgb(0x15, 0x27, 0x1e);
pub const NOTICE_BORDER: Color32 = Color32::from_rgb(0xa3, 0x66, 0x79);
pub const PROFILE_NOTICE: Color32 = Color32::from_rgb(0xdf, 0x75, 0x88);
pub const MISSING: Color32 = Color32::from_rgb(0x9b, 0x3e, 0x51);
pub const MISSING_HOVER: Color32 = Color32::from_rgb(0xb1, 0x48, 0x5d);
pub const MISSING_BORDER: Color32 = Color32::from_rgb(0xe4, 0x91, 0xa0);
pub const CONNECTING: Color32 = Color32::from_rgb(0xf3, 0xdd, 0xa3);
pub const CONNECTING_HOVER: Color32 = Color32::from_rgb(0xf9, 0xe8, 0xbc);
pub const CONNECTING_INK: Color32 = Color32::from_rgb(0x51, 0x43, 0x29);
pub const MISSING_INK: Color32 = Color32::from_rgb(0xff, 0xe7, 0xeb);
pub const KNOB_ON: Color32 = Color32::from_rgb(0x14, 0x28, 0x22);

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub window: Color32,
    pub text: Color32,
    pub base: Color32,
    pub alternate: Color32,
    pub button: Color32,
    pub button_text: Color32,
    pub mid: Color32,
    pub card_border: Color32,
    pub muted: Color32,
    pub link: Color32,
}

fn blend(foreground: Color32, background: Color32, weight: u32) -> Color32 {
    let mix = |a: u8, b: u8| ((a as u32 * weight + b as u32 * (100 - weight)) / 100) as u8;
    Color32::from_rgb(mix(foreground.r(), background.r()), mix(foreground.g(), background.g()), mix(foreground.b(), background.b()))
}

/// Qt's QColor::lighter: scales the HSV value by factor/100.
pub fn lighter(color: Color32, factor: u32) -> Color32 {
    let [r, g, b, a] = color.to_array();
    let max = r.max(g).max(b) as f32;
    if max == 0.0 { let v = (255 * (factor - 100) / 100).min(255) as u8; return Color32::from_rgba_unmultiplied(v, v, v, a); }
    let scale = factor as f32 / 100.0;
    let target = (max * scale).min(255.0);
    let ratio = target / max;
    // Past full value Qt lowers saturation instead; mixing toward white approximates that.
    let over = (max * scale - 255.0).max(0.0) / 255.0;
    let channel = |c: u8| {
        let v = c as f32 * ratio;
        (v + (255.0 - v) * over.min(1.0)).round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(channel(r), channel(g), channel(b), a)
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        let (window, text, base, alternate, button, mid, link) = if dark {
            (Color32::from_rgb(0x20, 0x23, 0x26), Color32::from_rgb(0xfc, 0xfc, 0xfc), Color32::from_rgb(0x14, 0x16, 0x18),
             Color32::from_rgb(0x29, 0x2c, 0x30), Color32::from_rgb(0x29, 0x2c, 0x30), Color32::from_rgb(0x5f, 0x63, 0x68),
             Color32::from_rgb(0x1d, 0x99, 0xf3))
        } else {
            (Color32::from_rgb(0xef, 0xf0, 0xf1), Color32::from_rgb(0x23, 0x26, 0x29), Color32::from_rgb(0xff, 0xff, 0xff),
             Color32::from_rgb(0xf7, 0xf7, 0xf7), Color32::from_rgb(0xfc, 0xfc, 0xfc), Color32::from_rgb(0xa8, 0xab, 0xb0),
             Color32::from_rgb(0x29, 0x80, 0xb9))
        };
        Self { window, text, base, alternate, button, button_text: text, mid,
            card_border: blend(text, window, 27), muted: blend(text, window, 65), link }
    }
}

pub const REGULAR: f32 = 13.0;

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
    pub mustela: egui::TextureHandle,
    pub riseup: egui::TextureHandle,
    pub warp: egui::TextureHandle,
    pub proton: egui::TextureHandle,
    pub windscribe: egui::TextureHandle,
    pub vpngate: egui::TextureHandle,
    pub quad9: egui::TextureHandle,
    pub adguard: egui::TextureHandle,
    pub controld: egui::TextureHandle,
    pub cloudflare: egui::TextureHandle,
}

pub const LOGO: &[u8] = include_bytes!("../assets/mustela.png");

pub fn decode(bytes: &[u8]) -> image::RgbaImage {
    image::load_from_memory_with_format(bytes, image::ImageFormat::Png).map(|i| i.to_rgba8())
        .unwrap_or_else(|_| image::RgbaImage::new(1, 1))
}

impl Images {
    pub fn load(ctx: &egui::Context) -> Self {
        let options = egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear));
        let texture = |name: &str, bytes: &[u8]| {
            let image = decode(bytes);
            let size = [image.width() as usize, image.height() as usize];
            ctx.load_texture(name, egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw()), options)
        };
        Self {
            mustela: texture("mustela", LOGO),
            riseup: texture("riseup", include_bytes!("../assets/riseup.png")),
            warp: texture("warp", include_bytes!("../assets/warp.png")),
            proton: texture("proton", include_bytes!("../assets/proton.png")),
            windscribe: texture("windscribe", include_bytes!("../assets/windscribe.png")),
            vpngate: texture("vpngate", include_bytes!("../assets/vpngate.png")),
            quad9: texture("quad9", include_bytes!("../assets/quad9.png")),
            adguard: texture("adguard", include_bytes!("../assets/adguard.png")),
            controld: texture("controld", include_bytes!("../assets/controld.png")),
            cloudflare: texture("cloudflare", include_bytes!("../assets/cloudflare.png")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glyph { Shield, Power }

/// Draws a 24-unit line icon into `rect`.
pub fn paint_glyph(painter: &egui::Painter, glyph: Glyph, rect: Rect, color: Color32) {
    let scale = rect.width() / 24.0;
    let at = |x: f32, y: f32| rect.min + Vec2::new(x, y) * scale;
    let stroke = Stroke::new(1.7 * scale, color);
    match glyph {
        Glyph::Shield => {
            let mut points = vec![at(12.0, 3.5), at(19.5, 6.0), at(19.5, 10.75)];
            let curve = |from: Pos2, c1: Pos2, c2: Pos2, to: Pos2| CubicBezierShape::from_points_stroke(
                [from, c1, c2, to], false, Color32::TRANSPARENT, stroke).flatten(Some(0.1));
            points.extend(curve(at(19.5, 10.75), at(19.5, 15.5), at(16.0, 18.75), at(12.0, 20.5)).into_iter().skip(1));
            points.extend(curve(at(12.0, 20.5), at(8.0, 18.75), at(4.5, 15.5), at(4.5, 10.75)).into_iter().skip(1));
            points.push(at(4.5, 6.0));
            painter.add(Shape::closed_line(points, stroke));
            painter.line_segment([at(8.5, 12.0), at(11.0, 14.5)], stroke);
            painter.line_segment([at(11.0, 14.5), at(16.0, 9.5)], stroke);
        }
        Glyph::Power => {
            // A 270° arc open at the top, from 135° to 45° counterclockwise, and a stem.
            let center = at(12.0, 12.0);
            let radius = 8.0 * scale;
            let points: Vec<Pos2> = (0..=54).map(|i| {
                let degrees = 135.0 + 270.0 * i as f32 / 54.0;
                let angle = degrees.to_radians();
                pos2(center.x + radius * angle.cos(), center.y - radius * angle.sin())
            }).collect();
            painter.add(Shape::line(points, stroke));
            painter.line_segment([at(12.0, 2.0), at(12.0, 11.0)], stroke);
        }
    }
}
