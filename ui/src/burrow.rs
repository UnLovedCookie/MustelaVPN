//! The faint ferret burrows behind the whole app, and the pulses that run through them from the ferret.
//!
//! `burrow.bin`, little-endian: the columns and rows of the grids, then for the near layer and the deep one its
//! outlines (how many, then each one's point count and points in 1/16 points), the triangles that fill them (how many,
//! then three point indices each), and a grid of how far each 6-point cell is from the ferret along the tunnels, in
//! steps of 9 points. 255 is no tunnel. The strip is five pages wide: Home at 0, and the Tailscale page after Settings.
use crate::theme::Palette;
use crate::widgets;
use eframe::egui::{self, epaint::Vertex, pos2, vec2, Color32, Mesh, Pos2, Rect, Vec2};

const FILE: &[u8] = include_bytes!("../assets/burrow.bin");
/// A grid cell's size, and how far the grid reaches above the page.
const CELL: f32 = 6.0;
const OVER: f32 = 48.0;
const STEP: f32 = 9.0;
/// The middle of the ferret's den, where the tunnels meet.
pub const DEN: Vec2 = vec2(200.0, 142.0);
/// How fast a pulse runs, in points per second, how long it is, and how often one comes while connecting.
const SPEED: f32 = 800.0;
const LENGTH: f32 = 700.0;
const EVERY: f64 = 1.8;

/// What the pulses show: nothing, one wave after another, or a single brighter one.
#[derive(Clone, Copy, PartialEq)]
pub enum Pulse { Off, Connecting, Connected }

/// The pulses' kind, how strongly they show, and their color.
pub struct Glow { pub pulse: Pulse, pub loud: f32, pub color: Color32 }

struct Layer {
    /// The outlines' points, each with the way out of the tunnel.
    points: Vec<(Pos2, Vec2)>,
    /// Along the outlines, for a soft edge: pairs of neighbouring points.
    edges: Vec<[u16; 2]>,
    /// The inside, from left to right, each triangle from its leftmost point, and the width of the widest.
    triangles: Vec<[u16; 3]>,
    widest: f32,
    far: &'static [u8],
    glow: egui::TextureHandle,
}

struct Wave { start: f64, peak: f32 }

pub struct Burrow {
    /// The near tunnels, then the deep ones.
    layers: [Layer; 2],
    grid: [usize; 2],
    waves: Vec<Wave>,
    pulse: Option<Pulse>,
    gain: f32,
}

/// Takes `count` bytes off the front of `file`.
fn take(file: &mut &'static [u8], count: usize) -> &'static [u8] {
    let (taken, rest) = file.split_at(count);
    *file = rest;
    taken
}
fn numbers<const N: usize>(file: &mut &'static [u8], count: usize) -> impl Iterator<Item = [u16; N]> {
    take(file, count * N * 2).chunks_exact(N * 2).map(|group| std::array::from_fn(|i| u16::from_le_bytes([group[2 * i], group[2 * i + 1]])))
}
fn number(file: &mut &'static [u8]) -> usize { numbers::<1>(file, 1).next().map_or(0, |[n]| n as usize) }

impl Layer {
    fn read(file: &mut &'static [u8], cells: usize, ctx: &egui::Context) -> Self {
        let (mut points, mut edges) = (Vec::new(), Vec::new());
        for _ in 0..number(file) {
            let count = number(file);
            let ring: Vec<Pos2> = numbers(file, count).map(|[x, y]| pos2(x as i16 as f32, y as i16 as f32) / 16.0).collect();
            let first = points.len();
            for (index, point) in ring.iter().enumerate() {
                let along = (ring[(index + 1) % count] - ring[(index + count - 1) % count]).normalized();
                points.push((*point, -along.rot90()));
                edges.push([(first + index) as u16, (first + (index + 1) % count) as u16]);
            }
        }
        let count = number(file);
        let mut triangles: Vec<[u16; 3]> = numbers(file, count).collect();
        let x = |index: u16| points[index as usize].0.x;
        for triangle in &mut triangles { triangle.sort_by(|a, b| x(*a).total_cmp(&x(*b))); }
        triangles.sort_by(|a, b| x(a[0]).total_cmp(&x(b[0])));
        let widest = triangles.iter().map(|triangle| x(triangle[2]) - x(triangle[0])).fold(0.0, f32::max);
        let glow = ctx.load_texture("burrow", egui::ColorImage::filled([1, 1], Color32::TRANSPARENT), egui::TextureOptions::LINEAR);
        Self { points, edges, triangles, widest, far: take(file, cells), glow }
    }

    /// Adds the part of the tunnels inside `cut` to `mesh`, moved by `at`, with edges `soft` points wide.
    fn fill(&self, mesh: &mut Mesh, cut: &Cut, at: Vec2, soft: f32, color: Color32, uv: impl Fn(Pos2) -> Pos2) {
        let vertex = |index: u16, out: f32, color: Color32| {
            let (point, way) = self.points[index as usize];
            Vertex { pos: point + way * out + at, uv: uv(point), color }
        };
        let (left, right) = (cut.window.min.x - at.x, cut.window.max.x - at.x);
        let before = |x: f32| self.triangles.partition_point(|triangle| self.points[triangle[0] as usize].0.x < x);
        for triangle in &self.triangles[before(left - self.widest - 1.0)..before(right + 1.0)] {
            cut.add(mesh, triangle.map(|index| vertex(index, 0.0, color)));
        }
        for [a, b] in &self.edges {
            let x = self.points[*a as usize].0.x;
            if x < left - 20.0 || x > right + 20.0 { continue; }
            let [inner, outer] = [(0.0, color), (soft, Color32::TRANSPARENT)].map(|(out, color)| [vertex(*a, out, color), vertex(*b, out, color)]);
            cut.add(mesh, [inner[0], outer[0], outer[1]]);
            cut.add(mesh, [inner[0], outer[1], inner[1]]);
        }
    }
}

/// Cuts triangles off at the window's round corners.
pub struct Cut { pub window: Rect, pub radius: f32 }

impl Cut {
    pub fn add(&self, mesh: &mut Mesh, triangle: [Vertex; 3]) {
        let window = self.window;
        let bounds = Rect::from_points(&triangle.map(|vertex| vertex.pos));
        if !bounds.intersects(window) { return; }
        let inner = window.shrink(self.radius);
        let mut shape = triangle.to_vec();
        for (corner, way) in [(inner.left_top(), vec2(-1.0, -1.0)), (inner.right_top(), vec2(1.0, -1.0)),
            (inner.right_bottom(), vec2(1.0, 1.0)), (inner.left_bottom(), vec2(-1.0, 1.0))] {
            let square = Rect::from_two_pos(corner, corner + way * self.radius);
            if self.radius == 0.0 || !bounds.intersects(square) { continue; }
            // Straight cuts along the round corner, a hair inside it so that its own soft edge stays.
            for step in 0..6 {
                let normal = Vec2::angled((step as f32 + 0.5) / 6.0 * std::f32::consts::FRAC_PI_2) * way;
                shape = keep(&shape, |pos| self.radius - 0.4 - normal.dot(pos - corner));
            }
        }
        let first = mesh.vertices.len() as u32;
        for index in 2..shape.len() as u32 { mesh.add_triangle(first, first + index - 1, first + index); }
        mesh.vertices.extend(shape);
    }
}

/// The part of a convex shape where `inside` is above 0.
fn keep(shape: &[Vertex], inside: impl Fn(Pos2) -> f32) -> Vec<Vertex> {
    let mut kept = Vec::with_capacity(shape.len() + 1);
    for (index, a) in shape.iter().enumerate() {
        let b = &shape[(index + 1) % shape.len()];
        let (at_a, at_b) = (inside(a.pos), inside(b.pos));
        if at_a >= 0.0 { kept.push(*a); }
        if (at_a >= 0.0) != (at_b >= 0.0) {
            let t = at_a / (at_a - at_b);
            kept.push(Vertex { pos: a.pos.lerp(b.pos, t), uv: a.uv.lerp(b.uv, t), color: a.color.lerp_to_gamma(b.color, t) });
        }
    }
    kept
}

/// How bright a wave of `peak` is at its `u`: it swells quickly and dies away slowly between 0 and 1.
fn swell(peak: f32, u: f32) -> f32 {
    if (0.0..=1.0).contains(&u) { peak * (std::f32::consts::PI * u.powf(0.7)).sin().powi(2) } else { 0.0 }
}

impl Burrow {
    pub fn load(ctx: &egui::Context) -> Self {
        let mut file = FILE;
        let grid = [number(&mut file), number(&mut file)];
        let layers = std::array::from_fn(|_| Layer::read(&mut file, grid[0] * grid[1], ctx));
        Self { layers, grid, waves: Vec::new(), pulse: None, gain: 0.0 }
    }

    /// Draws both layers, each moved by its own `at`.
    pub fn draw(&mut self, ui: &egui::Ui, cut: &Cut, at: [Vec2; 2], glow: Glow, palette: &Palette) {
        let shades = self.shades(ui, glow.pulse, glow.loud);
        let soft = 1.0 / ui.ctx().pixels_per_point();
        let size = vec2(self.grid[0] as f32, self.grid[1] as f32) * CELL;
        for (layer, (at, tunnel)) in self.layers.iter_mut().zip([(at[0], palette.near), (at[1], palette.deep)]).rev() {
            let at = cut.window.min.to_vec2() + at;
            let mut mesh = Mesh::default();
            let plain = |_| egui::epaint::WHITE_UV;
            // The edge below catches a little light.
            layer.fill(&mut mesh, cut, at + vec2(0.0, 1.5), soft, palette.lip, plain);
            layer.fill(&mut mesh, cut, at, soft, tunnel, plain);
            ui.painter().add(mesh);
            let Some(shades) = &shades else { continue };
            let pixels = layer.far.iter().map(|far| Color32::from_white_alpha(shades[*far as usize])).collect();
            layer.glow.set(egui::ColorImage::new(self.grid, pixels), egui::TextureOptions::LINEAR);
            let mut mesh = Mesh::with_texture(layer.glow.id());
            layer.fill(&mut mesh, cut, at, soft, glow.color, |point| ((point.to_vec2() + vec2(0.0, OVER)) / size).to_pos2());
            ui.painter().add(mesh);
        }
    }

    /// How bright the pulses are at each distance now, or None between them.
    fn shades(&mut self, ui: &egui::Ui, pulse: Pulse, loud: f32) -> Option<[u8; 256]> {
        let (now, passed) = ui.input(|i| (i.time, i.stable_dt.min(0.1)));
        // Already connected when the app opened: nothing to celebrate.
        let began = self.pulse.is_some_and(|was| was != pulse && !(was == Pulse::Off && pulse == Pulse::Connected));
        let due = self.waves.last().is_none_or(|wave| now - wave.start > EVERY);
        self.pulse = Some(pulse);
        if !widgets::ANIMATE.load(std::sync::atomic::Ordering::Relaxed) { return None; }
        match pulse {
            Pulse::Connected if began => self.waves.push(Wave { start: now, peak: 0.24 }),
            Pulse::Connecting if due => self.waves.push(Wave { start: now, peak: 0.11 }),
            _ => {}
        }
        self.waves.retain(|wave| (now - wave.start) as f32 * SPEED < 254.0 * STEP + LENGTH);
        if self.waves.is_empty() { return None; }
        ui.ctx().request_repaint();
        let target = if pulse == Pulse::Off { 0.0 } else { loud };
        self.gain += (target - self.gain) * (1.0 - 0.92_f32.powf(passed * 60.0));
        let mut shades = std::array::from_fn(|far| {
            let bright: f32 = self.waves.iter().map(|wave| swell(wave.peak, ((now - wave.start) as f32 * SPEED - far as f32 * STEP) / LENGTH)).sum();
            (255.0 * (bright * self.gain).min(0.7)) as u8
        });
        shades[255] = 0;
        Some(shades)
    }
}
