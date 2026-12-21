//! Sound alert for blocked access.
//!
//! A short warning WAV (~0.69 s, 48 kHz stereo PCM) is embedded into the GUI
//! binary and played asynchronously via `winmm!PlaySoundW` whenever a new red
//! "Доступ запрещён" notification card appears. Ask-mode prompts ("Запрос
//! доступа", amber cards) stay silent: only blocked access is alerted.
//!
//! `PlaySound` cannot reliably play from memory asynchronously, so the
//! embedded bytes are materialised once into `%TEMP%` and then re-used.

use std::ffi::c_void;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const ALERT_WAV: &[u8] = include_bytes!("../assets/alert.wav");

const SND_ASYNC: u32 = 0x0001;
const SND_NODEFAULT: u32 = 0x0002;
const SND_NOSTOP: u32 = 0x0010;
const SND_FILENAME: u32 = 0x0002_0000;

/// Minimum gap between two alerts; the WAV is about 0.69 s long.
const MIN_INTERVAL: Duration = Duration::from_millis(1200);

#[link(name = "winmm")]
extern "system" {
    fn PlaySoundW(psz_sound: *const u16, hmod: *mut c_void, fdw_sound: u32) -> i32;
}

struct SoundState {
    path: Option<PathBuf>,
    last_play: Option<Instant>,
}

static SOUND: OnceLock<Mutex<SoundState>> = OnceLock::new();

fn ensure_wav_file() -> Option<PathBuf> {
    let path = std::env::temp_dir().join("fileguard-block-alert.wav");
    let up_to_date = match std::fs::read(&path) {
        Ok(existing) => existing == ALERT_WAV,
        Err(_) => false,
    };
    if !up_to_date {
        std::fs::write(&path, ALERT_WAV).ok()?;
    }
    Some(path)
}

fn debug_log(enabled: bool, msg: &str) {
    if !enabled {
        return;
    }
    let path = std::env::temp_dir().join("fileguard-gui-sound.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

/// Plays the block alert asynchronously. Rate-limited so a burst of blocked
/// events (or several cards in one snapshot) produces a single short warning.
pub fn play_block_alert() {
    let debug = std::env::var_os("FILEGUARD_SOUND_DEBUG").is_some();
    let state = SOUND.get_or_init(|| {
        Mutex::new(SoundState {
            path: None,
            last_play: None,
        })
    });
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if let Some(prev) = st.last_play {
        if now.saturating_duration_since(prev) < MIN_INTERVAL {
            debug_log(debug, "skip: cooldown");
            return;
        }
    }
    if st.path.is_none() {
        st.path = ensure_wav_file();
    }
    let Some(path) = st.path.clone() else {
        debug_log(debug, "skip: cannot materialise alert wav");
        return;
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        PlaySoundW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            SND_FILENAME | SND_ASYNC | SND_NODEFAULT | SND_NOSTOP,
        )
    } != 0;
    st.last_play = Some(now);
    debug_log(debug, &format!("play path={} ok={}", path.display(), ok));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_alert_is_pcm_wav() {
        assert!(ALERT_WAV.len() > 44, "wav is too small");
        assert_eq!(&ALERT_WAV[0..4], b"RIFF");
        assert_eq!(&ALERT_WAV[8..12], b"WAVE");
        assert_eq!(&ALERT_WAV[12..16], b"fmt ");
        // PCM, 2 channels, 48000 Hz, 16 bit (standard WAVE fmt chunk offsets).
        assert_eq!(u16::from_le_bytes([ALERT_WAV[20], ALERT_WAV[21]]), 1);
        assert_eq!(u16::from_le_bytes([ALERT_WAV[22], ALERT_WAV[23]]), 2);
        assert_eq!(
            u32::from_le_bytes([ALERT_WAV[24], ALERT_WAV[25], ALERT_WAV[26], ALERT_WAV[27]]),
            48_000
        );
        assert_eq!(u16::from_le_bytes([ALERT_WAV[34], ALERT_WAV[35]]), 16);
    }

    #[test]
    fn alert_file_materialised_in_temp() {
        let path = ensure_wav_file().expect("alert wav should be written to temp");
        assert_eq!(std::fs::read(&path).unwrap(), ALERT_WAV);
    }
}
