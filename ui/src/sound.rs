//! The short "ding" played when the VPN connects.
//! Synthesized once at first use (no asset, no audio crate) and handed to the
//! system player: PipeWire/PulseAudio/ALSA on Linux, PlaySound on Windows.
use std::f32::consts::TAU;
use std::sync::OnceLock;

const RATE: u32 = 22_050;

/// A two-note chime, F3 then D3, ~0.6 s, 16-bit mono WAV (~26 KB): a soft
/// short pickup note, then the main note peaking at 0.15 s and fading out.
fn wav() -> &'static [u8] {
    static WAV: OnceLock<Vec<u8>> = OnceLock::new();
    WAV.get_or_init(|| {
        // (start s, frequency Hz, level, decay per s)
        const NOTES: [(f32, f32, f32, f32); 2] = [(0.0, 174.6, 0.4, 14.0), (0.15, 146.8, 1.0, 5.5)];
        let samples = (RATE as f32 * 0.6) as usize;
        let mut pcm = Vec::with_capacity(samples * 2);
        for i in 0..samples {
            let now = i as f32 / RATE as f32;
            let mut value = 0.0;
            for (start, frequency, level, decay) in NOTES {
                let t = now - start;
                if t < 0.0 { continue; }
                let attack = (t / 0.006).min(1.0);
                // Low notes need strong overtones to be heard on laptop
                // speakers; higher ones fade sooner, like a struck bell.
                let tone = (TAU * frequency * t).sin() * (-t * decay).exp()
                    + 0.6 * (TAU * frequency * 2.0 * t).sin() * (-t * decay * 1.3).exp()
                    + 0.3 * (TAU * frequency * 3.0 * t).sin() * (-t * decay * 1.8).exp()
                    + 0.12 * (TAU * frequency * 5.4 * t).sin() * (-t * decay * 3.0).exp();
                value += level * attack * tone;
            }
            let fade = ((0.6 - now) / 0.05).clamp(0.0, 1.0);
            pcm.extend_from_slice(&(((value * fade * 0.36).clamp(-1.0, 1.0) * i16::MAX as f32) as i16).to_le_bytes());
        }
        let mut out = Vec::with_capacity(44 + pcm.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(36 + pcm.len() as u32).to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // PCM
        out.extend_from_slice(&1u16.to_le_bytes()); // mono
        out.extend_from_slice(&RATE.to_le_bytes());
        out.extend_from_slice(&(RATE * 2).to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        out.extend_from_slice(&pcm);
        out
    })
}

/// Plays the ding without blocking. Missing players are ignored.
pub fn ding() {
    #[cfg(unix)]
    std::thread::spawn(|| {
        use std::process::{Command, Stdio};
        let dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let path = dir.join("mustela-ding.wav");
        if std::fs::read(&path).map(|b| b != wav()).unwrap_or(true) && std::fs::write(&path, wav()).is_err() { return; }
        for (player, args) in [("pw-play", &[][..]), ("paplay", &[][..]), ("aplay", &["-q"][..])] {
            let child = Command::new(player).args(args).arg(&path)
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            if let Ok(mut child) = child {
                if child.wait().is_ok_and(|s| s.success()) { return; }
            }
        }
    });
    #[cfg(windows)]
    {
        use windows_sys::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_MEMORY, SND_NODEFAULT};
        // SAFETY: the WAV is a static, so it outlives the async playback.
        unsafe { PlaySoundW(wav().as_ptr().cast(), std::ptr::null_mut(), SND_MEMORY | SND_ASYNC | SND_NODEFAULT); }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wav_header_matches_data() {
        let wav = super::wav();
        assert_eq!(&wav[..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(wav[4..8].try_into().unwrap()) as usize, wav.len() - 8);
        assert_eq!(&wav[8..16], b"WAVEfmt ");
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize, wav.len() - 44);
    }
}
