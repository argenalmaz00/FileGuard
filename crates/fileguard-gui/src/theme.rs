//! Colour theme of the FileGuard GUI — Impeccable "Paper and Instruments".
//!
//! The light palette is the "Paper Ledger" design: warm-neutral paper,
//! ink-black type, gold for the primary action, patina (teal) for success and
//! vermilion for denials. The dark palette is its exact structural mirror for
//! Windows dark mode: near-black paper, light ink, the same gold / patina /
//! vermilion accents lifted for contrast on dark surfaces.
//!
//! The active theme always follows the Windows setting
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`
//! (`0` = dark app mode). There is no in-app theme switch: `prefers_dark()`
//! is re-read periodically by the app, so changing the Windows setting while
//! FileGuard is running re-themes the window on the fly.

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::Color32;

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

static DARK: AtomicBool = AtomicBool::new(false);

/// Sets the palette used by every `col_*()` accessor.
pub fn set_dark(dark: bool) {
    DARK.store(dark, Ordering::Relaxed);
}

/// True while the dark palette is active.
pub fn is_dark() -> bool {
    DARK.load(Ordering::Relaxed)
}

#[derive(Clone, Copy)]
pub struct Palette {
    // surfaces
    pub bg: Color32,
    pub panel: Color32,
    pub deep: Color32,
    pub card: Color32,
    pub input: Color32,
    pub hover: Color32,
    pub active: Color32,
    pub bar_track: Color32,
    // hairlines
    pub border: Color32,
    pub border_strong: Color32,
    pub edge: Color32,
    // type
    pub ink: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    // gold: primary action, active markers
    pub gold: Color32,
    pub gold_vivid: Color32,
    pub gold_deep: Color32,
    pub gold_pale: Color32,
    pub on_gold: Color32,
    // amber: warnings, "ask user" prompts
    pub amber: Color32,
    pub amber_deep: Color32,
    pub amber_pale: Color32,
    // patina: success, connected, allowed
    pub patina: Color32,
    pub patina_bright: Color32,
    pub patina_deep: Color32,
    pub patina_pale: Color32,
    pub patina_solid: Color32,
    pub on_patina: Color32,
    // vermilion: denials only
    pub vermilion: Color32,
    pub vermilion_deep: Color32,
    pub vermilion_pale: Color32,
    pub on_vermilion: Color32,
    // neutral chip (trusted-only mode, disks, "off" states)
    pub neutral: Color32,
    pub neutral_bg: Color32,
    // window chrome
    pub titlebar_bg: Color32,
    pub titlebar_line: Color32,
    pub close_hover: Color32,
    pub close_pressed: Color32,
    // text selection
    pub selection_bg: Color32,
    pub selection_stroke: Color32,
}

/// Light "Paper Ledger" palette (values computed from the OKLCH tokens of
/// the design: paper 97.8%, gold oklch(84% .19 80.46), patina oklch(70% .12
/// 188), vermilion oklch(52% .16 35)).
const LIGHT: Palette = Palette {
    bg: rgb(248, 248, 248),
    panel: rgb(253, 253, 253),
    deep: rgb(238, 238, 238),
    card: rgb(253, 253, 253),
    input: rgb(253, 253, 253),
    hover: rgb(232, 232, 232),
    active: rgb(222, 222, 222),
    bar_track: rgb(228, 228, 228),
    border: rgb(229, 229, 229),
    border_strong: rgb(209, 209, 209),
    edge: rgb(140, 140, 140),
    ink: rgb(7, 7, 7),
    text: rgb(27, 27, 27),
    muted: rgb(88, 88, 88),
    faint: rgb(116, 116, 116),
    gold: rgb(255, 186, 0),
    gold_vivid: rgb(255, 199, 0),
    gold_deep: rgb(159, 125, 69),
    gold_pale: rgb(250, 239, 211),
    on_gold: rgb(11, 9, 3),
    amber: rgb(137, 103, 36),
    amber_deep: rgb(159, 125, 69),
    amber_pale: rgb(249, 236, 205),
    patina: rgb(0, 128, 120),
    patina_bright: rgb(15, 182, 172),
    patina_deep: rgb(0, 102, 96),
    patina_pale: rgb(220, 240, 239),
    patina_solid: rgb(0, 102, 96),
    on_patina: rgb(255, 255, 255),
    vermilion: rgb(178, 59, 29),
    vermilion_deep: rgb(137, 35, 18),
    vermilion_pale: rgb(244, 228, 223),
    on_vermilion: rgb(255, 250, 248),
    neutral: rgb(82, 82, 86),
    neutral_bg: rgb(232, 232, 234),
    titlebar_bg: rgb(253, 253, 253),
    titlebar_line: rgb(229, 229, 229),
    close_hover: rgb(196, 43, 28),
    close_pressed: rgb(160, 32, 24),
    selection_bg: rgb(255, 214, 102),
    selection_stroke: rgb(159, 125, 69),
};

/// Dark counterpart of the paper palette, tuned for readability on
/// near-black surfaces (the same accents, lifted where they carry text).
const DARK_PALETTE: Palette = Palette {
    bg: rgb(11, 12, 15),
    panel: rgb(19, 21, 24),
    deep: rgb(16, 17, 20),
    card: rgb(26, 28, 31),
    input: rgb(22, 24, 27),
    hover: rgb(33, 35, 39),
    active: rgb(44, 46, 51),
    bar_track: rgb(40, 42, 46),
    border: rgb(35, 36, 39),
    border_strong: rgb(54, 55, 59),
    edge: rgb(96, 98, 101),
    ink: rgb(238, 238, 238),
    text: rgb(211, 212, 214),
    muted: rgb(142, 143, 146),
    faint: rgb(103, 105, 107),
    gold: rgb(255, 186, 0),
    gold_vivid: rgb(255, 199, 0),
    gold_deep: rgb(207, 163, 84),
    gold_pale: rgb(50, 40, 13),
    on_gold: rgb(11, 9, 3),
    amber: rgb(225, 175, 74),
    amber_deep: rgb(207, 163, 84),
    amber_pale: rgb(46, 37, 16),
    patina: rgb(45, 195, 185),
    patina_bright: rgb(45, 195, 185),
    patina_deep: rgb(133, 213, 206),
    patina_pale: rgb(18, 44, 43),
    patina_solid: rgb(45, 195, 185),
    on_patina: rgb(6, 14, 13),
    vermilion: rgb(231, 100, 68),
    vermilion_deep: rgb(243, 148, 127),
    vermilion_pale: rgb(56, 26, 20),
    on_vermilion: rgb(16, 8, 6),
    neutral: rgb(151, 159, 171),
    neutral_bg: rgb(36, 38, 42),
    titlebar_bg: rgb(19, 21, 24),
    titlebar_line: rgb(35, 36, 39),
    close_hover: rgb(196, 43, 28),
    close_pressed: rgb(160, 32, 24),
    selection_bg: rgb(96, 73, 10),
    selection_stroke: rgb(255, 186, 0),
};

fn p() -> &'static Palette {
    if is_dark() {
        &DARK_PALETTE
    } else {
        &LIGHT
    }
}

// --- surfaces -------------------------------------------------------------
pub fn col_bg() -> Color32 {
    p().bg
}
pub fn col_panel() -> Color32 {
    p().panel
}
pub fn col_deep() -> Color32 {
    p().deep
}
pub fn col_card() -> Color32 {
    p().card
}
pub fn col_input() -> Color32 {
    p().input
}
pub fn col_hover() -> Color32 {
    p().hover
}
pub fn col_active() -> Color32 {
    p().active
}
pub fn col_bar_track() -> Color32 {
    p().bar_track
}

// --- hairlines ------------------------------------------------------------
pub fn col_border() -> Color32 {
    p().border
}
pub fn col_border_strong() -> Color32 {
    p().border_strong
}
pub fn col_edge() -> Color32 {
    p().edge
}

// --- type -----------------------------------------------------------------
pub fn col_ink() -> Color32 {
    p().ink
}
pub fn col_text() -> Color32 {
    p().text
}
pub fn col_muted() -> Color32 {
    p().muted
}
pub fn col_faint() -> Color32 {
    p().faint
}

// --- gold -----------------------------------------------------------------
pub fn col_gold() -> Color32 {
    p().gold
}
#[allow(dead_code)]
pub fn col_gold_vivid() -> Color32 {
    p().gold_vivid
}
pub fn col_gold_deep() -> Color32 {
    p().gold_deep
}
pub fn col_gold_pale() -> Color32 {
    p().gold_pale
}
pub fn col_on_gold() -> Color32 {
    p().on_gold
}

// --- amber ----------------------------------------------------------------
pub fn col_amber() -> Color32 {
    p().amber
}
#[allow(dead_code)]
pub fn col_amber_deep() -> Color32 {
    p().amber_deep
}
pub fn col_amber_pale() -> Color32 {
    p().amber_pale
}

// --- patina ---------------------------------------------------------------
pub fn col_patina() -> Color32 {
    p().patina
}
pub fn col_patina_bright() -> Color32 {
    p().patina_bright
}
pub fn col_patina_deep() -> Color32 {
    p().patina_deep
}
pub fn col_patina_pale() -> Color32 {
    p().patina_pale
}
pub fn col_patina_solid() -> Color32 {
    p().patina_solid
}
pub fn col_on_patina() -> Color32 {
    p().on_patina
}

// --- vermilion ------------------------------------------------------------
pub fn col_vermilion() -> Color32 {
    p().vermilion
}
pub fn col_vermilion_deep() -> Color32 {
    p().vermilion_deep
}
pub fn col_vermilion_pale() -> Color32 {
    p().vermilion_pale
}
pub fn col_on_vermilion() -> Color32 {
    p().on_vermilion
}

// --- neutral chip ---------------------------------------------------------
pub fn col_neutral() -> Color32 {
    p().neutral
}
pub fn col_neutral_bg() -> Color32 {
    p().neutral_bg
}

// --- window chrome --------------------------------------------------------
pub fn col_titlebar_bg() -> Color32 {
    p().titlebar_bg
}
pub fn col_titlebar_line() -> Color32 {
    p().titlebar_line
}
pub fn col_close_hover() -> Color32 {
    p().close_hover
}
pub fn col_close_pressed() -> Color32 {
    p().close_pressed
}

// --- selection ------------------------------------------------------------
pub fn col_selection_bg() -> Color32 {
    p().selection_bg
}
pub fn col_selection_stroke() -> Color32 {
    p().selection_stroke
}

/// Reads the Windows app-mode preference. Returns `None` when the value is
/// missing (very old Windows) or cannot be read.
fn registry_prefers_dark() -> Option<bool> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
        .encode_utf16()
        .collect();
    let value: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `subkey` and `value` are NUL-terminated UTF-16 strings, `data`
    // and `size` outlive the call; `RegGetValueW` only writes up to `size`
    // bytes into `data` and does not retain any pointer.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if rc == 0 {
        // AppsUseLightTheme: 0 = dark app mode, non-zero = light.
        Some(data == 0)
    } else {
        None
    }
}

/// True when Windows is configured to use the dark app theme.
pub fn prefers_dark() -> bool {
    registry_prefers_dark().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_and_dark_palettes_are_distinct_and_readable() {
        set_dark(false);
        let light_bg = col_bg();
        let light_text = col_text();
        set_dark(true);
        let dark_bg = col_bg();
        let dark_text = col_text();
        set_dark(false);
        assert_ne!(light_bg, dark_bg);
        assert!(light_text.r() < 60, "light theme text must be dark");
        assert!(dark_text.r() > 180, "dark theme text must be light");
        assert_ne!(col_gold(), col_on_gold());
    }

    #[test]
    fn palettes_are_mirrored() {
        set_dark(true);
        let dark = p();
        set_dark(false);
        let light = p();
        // every accent exists in both palettes and the gold stays vivid
        assert!(dark.gold.r() > 200 && light.gold.r() > 200);
        assert!(light.bg.r() > 240 && dark.bg.r() < 40);
        assert!(light.patina_solid != dark.patina_solid);
    }

    #[test]
    fn prefers_dark_does_not_panic() {
        let _ = prefers_dark();
    }
}
