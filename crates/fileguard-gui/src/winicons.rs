//! Win32 helpers for the FileGuard notification window:
//!  * extracting the real icon of an executable (`PrivateExtractIconsW` +
//!    GDI bitmap decoding) for the "program logo" in notifications;
//!  * the primary monitor work area (screen minus taskbar) for anchoring the
//!    notification at the bottom-right corner of the screen.

use std::ffi::c_void;
use std::mem::size_of;

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC,
    SelectObject, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows_sys::Win32::UI::Shell::{
    SHGetFileInfoW, SHGetStockIconInfo, SHFILEINFOW, SHGSI_ICON, SHGSI_LARGEICON, SHGFI_ICON,
    SHGFI_LARGEICON, SHSTOCKICONINFO, SIID_SHIELD,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, DrawIconEx, GetIconInfo, PrivateExtractIconsW, SystemParametersInfoW, DI_NORMAL, HICON,
    ICONINFO, SPI_GETWORKAREA,
};

/// Decoded RGBA icon image (straight, non-premultiplied alpha).
pub struct ExtractedIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Extracts the first icon of `path` at the requested size (e.g. 64 px).
/// Returns `None` if the file has no icon or cannot be read.
pub fn extract_exe_icon(path: &str, size: u32) -> Option<ExtractedIcon> {
    let path = path.trim().trim_matches('"');
    if path.is_empty() {
        return None;
    }
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hicon: HICON = std::ptr::null_mut();
    let mut icon_id: u32 = 0;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; output pointers
    // are valid for one requested icon.
    let count = unsafe {
        PrivateExtractIconsW(
            wide.as_ptr(),
            0,
            size as i32,
            size as i32,
            &mut hicon,
            &mut icon_id,
            1,
            0,
        )
    };
    if count == 0 || hicon.is_null() {
        // Fallback: shell icon (32x32 large icon).
        let mut sfi = SHFILEINFOW::default();
        // SAFETY: valid string and structure.
        let ok = unsafe {
            SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut sfi,
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            )
        };
        if ok == 0 || sfi.hIcon.is_null() {
            return None;
        }
        // SAFETY: sfi.hIcon is an icon handle owned by us.
        let res = unsafe { icon_to_image(sfi.hIcon) };
        unsafe { DestroyIcon(sfi.hIcon) };
        return res;
    }
    // SAFETY: hicon is a valid icon handle owned by us.
    let res = unsafe { icon_to_image(hicon) };
    unsafe { DestroyIcon(hicon) };
    res
}

/// The Windows UAC shield ("high privileges required") as an RGBA image.
/// Windows exposes it through `SHGetStockIconInfo(SIID_SHIELD)`; using the
/// system icon keeps the notification window consistent with Windows itself
/// instead of drawing an imitation.
pub fn stock_shield_icon() -> Option<ExtractedIcon> {
    let mut sii = SHSTOCKICONINFO {
        cbSize: size_of::<SHSTOCKICONINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `sii` has the required `cbSize`; the returned icon is owned by
    // the caller and destroyed below.
    let hr = unsafe { SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | SHGSI_LARGEICON, &mut sii) };
    if hr < 0 || sii.hIcon.is_null() {
        return None;
    }
    // SAFETY: `sii.hIcon` is a valid icon handle owned by us.
    let res = unsafe { icon_to_image(sii.hIcon) };
    unsafe { DestroyIcon(sii.hIcon) };
    res
}

unsafe fn icon_to_image(hicon: HICON) -> Option<ExtractedIcon> {
    let mut info = ICONINFO::default();
    if GetIconInfo(hicon, &mut info) == 0 {
        return None;
    }
    let result = if !info.hbmColor.is_null() {
        bitmap_to_rgba(info.hbmColor)
    } else {
        // Monochrome icon: draw it on a temporary 32-bit bitmap through GDI.
        draw_icon_to_rgba(hicon)
    };
    if !info.hbmColor.is_null() {
        DeleteObject(info.hbmColor as HGDIOBJ);
    }
    if !info.hbmMask.is_null() {
        DeleteObject(info.hbmMask as HGDIOBJ);
    }
    result
}

/// Renders an icon into a 32-bit DIB through GDI and reads the pixels back.
/// Used for icons without a colour bitmap and as a general fallback path.
unsafe fn draw_icon_to_rgba(hicon: HICON) -> Option<ExtractedIcon> {
    const S: i32 = 64;
    let screen_dc: HDC = GetDC(std::ptr::null_mut());
    if screen_dc.is_null() {
        return None;
    }
    let mem_dc = CreateCompatibleDC(screen_dc);
    if mem_dc.is_null() {
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        return None;
    }
    let hbm: HBITMAP = CreateCompatibleBitmap(screen_dc, S, S);
    if hbm.is_null() {
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        return None;
    }
    let old = SelectObject(mem_dc, hbm as HGDIOBJ);
    let _ = DrawIconEx(mem_dc, 0, 0, hicon, S, S, 0, std::ptr::null_mut(), DI_NORMAL);
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = S;
    bmi.bmiHeader.biHeight = -S;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    let mut buf = vec![0u8; (S * S * 4) as usize];
    let lines = GetDIBits(mem_dc, hbm, 0, S as u32, buf.as_mut_ptr() as *mut c_void, &mut bmi, DIB_RGB_COLORS);
    SelectObject(mem_dc, old);
    DeleteObject(hbm as HGDIOBJ);
    DeleteDC(mem_dc);
    ReleaseDC(std::ptr::null_mut(), screen_dc);
    if lines == 0 {
        return None;
    }
    for px in buf.chunks_exact_mut(4) {
        px.swap(0, 2);
        px[3] = 255;
    }
    Some(ExtractedIcon { width: S as u32, height: S as u32, rgba: buf })
}

unsafe fn bitmap_to_rgba(hbm: HBITMAP) -> Option<ExtractedIcon> {
    let mut bmp = BITMAP::default();
    if GetObjectW(hbm as HGDIOBJ, size_of::<BITMAP>() as i32, &mut bmp as *mut BITMAP as *mut c_void) == 0 {
        return None;
    }
    let w = bmp.bmWidth;
    let h = bmp.bmHeight;
    if w <= 0 || h <= 0 || w > 512 || h > 512 {
        return None;
    }
    let hdc = GetDC(std::ptr::null_mut());
    if hdc.is_null() {
        return None;
    }
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
    let lines = GetDIBits(hdc, hbm, 0, h as u32, buf.as_mut_ptr() as *mut c_void, &mut bmi, DIB_RGB_COLORS);
    ReleaseDC(std::ptr::null_mut(), hdc);
    if lines == 0 {
        return None;
    }
    let mut any_alpha = false;
    for px in buf.chunks_exact_mut(4) {
        px.swap(0, 2); // BGRA -> RGBA
        if px[3] != 0 {
            any_alpha = true;
        }
    }
    if !any_alpha {
        // Icon without an alpha channel: treat every pixel as opaque.
        for px in buf.chunks_exact_mut(4) {
            px[3] = 255;
        }
    }
    Some(ExtractedIcon { width: w as u32, height: h as u32, rgba: buf })
}

/// Work area of the primary monitor in physical pixels: `(left, top, right,
/// bottom)`. Excludes the taskbar.
pub fn work_area_physical() -> Option<RECT> {
    let mut rc = RECT::default();
    // SAFETY: valid out-pointer, no user input involved.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut rc as *mut RECT as *mut c_void,
            0,
        )
    };
    if ok == 0 || rc.right <= rc.left || rc.bottom <= rc.top {
        return None;
    }
    Some(rc)
}
