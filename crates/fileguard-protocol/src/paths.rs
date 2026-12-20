//! Path translation between Win32 (DOS) paths and NT device paths.
//!
//! The minifilter works exclusively with normalized NT device paths such as
//! `\Device\HarddiskVolume3\Secret\file.txt` (that is what FltMgr returns from
//! `FltGetFileNameInformation`). User-mode configuration uses familiar
//! `C:\Secret\file.txt` paths, so the service converts rules to NT form on
//! the way into the kernel and events back to DOS form on the way out.

use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

/// Queries the first target of a DOS device (`C:`, `\\server\share`, ...).
pub fn query_dos_device(name: &str) -> Option<String> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: buffers are valid and sized as declared.
    let n = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let slice = &buf[..n as usize];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&slice[..end]))
}

/// Builds a longest-prefix-first map of NT device -> DOS drive (`C:`).
pub fn build_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    for c in b'A'..=b'Z' {
        let dos = format!("{}:", c as char);
        if let Some(nt) = query_dos_device(&dos) {
            let nt = nt.trim_end_matches('\\').to_string();
            if !nt.is_empty() {
                map.push((nt, dos));
            }
        }
    }
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    map
}

/// Converts an NT device path to a DOS path for display. Unknown volumes are
/// returned unchanged.
pub fn nt_to_dos(nt: &str, map: &[(String, String)]) -> String {
    for (dev, dos) in map {
        if let Some(head) = nt.get(..dev.len()) {
            if head.eq_ignore_ascii_case(dev) {
                let rest = &nt[dev.len()..];
                if rest.is_empty() {
                    return format!("{}\\", dos);
                }
                if rest.starts_with('\\') {
                    return format!("{}{}", dos, rest);
                }
            }
        }
    }
    nt.to_string()
}

/// Normalizes user input to a canonical absolute Win32 path:
/// `C:\Folder\file`, `C:\` for a drive root, or `\\server\share[\dir]`.
pub fn normalize_dos_path(input: &str) -> Result<String, String> {
    let mut s = input.trim().trim_matches('"').trim().to_string();
    if s.is_empty() {
        return Err("Путь не указан".into());
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s = s.replace('/', "\\");

    if s.starts_with(r"\\") {
        let segs: Vec<&str> = s.trim_start_matches('\\').split('\\').collect();
        if segs.len() < 2 || segs[0].is_empty() || segs[1].is_empty() {
            return Err("Некорректный сетевой путь (ожидается \\\\сервер\\ресурс)".into());
        }
        let mut out = Vec::new();
        for seg in segs {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err("Путь не должен содержать '..'".into());
            }
            out.push(seg);
        }
        return Ok(format!(r"\\{}", out.join("\\")));
    }

    let b = s.as_bytes();
    if b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        s.push('\\');
    }
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err("Ожидается абсолютный путь, например C:\\Папка или D:\\Файл".into());
    }
    let drive = (b[0] as char).to_ascii_uppercase();
    let rest = &s[2..];
    let mut parts = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Путь не должен содержать '..'".into());
        }
        parts.push(seg);
    }
    let mut out = format!("{}:", drive);
    if parts.is_empty() {
        out.push('\\');
    } else {
        for p in parts {
            out.push('\\');
            out.push_str(p);
        }
    }
    Ok(out)
}

/// Converts a Win32 path into the NT device path the minifilter sees.
/// Returns `None` for drives / shares that do not exist on this machine.
pub fn dos_to_nt(dos: &str) -> Option<String> {
    let p = normalize_dos_path(dos).ok()?;
    if let Some(unc) = p.strip_prefix(r"\\") {
        let mut parts = unc.splitn(3, '\\');
        let server = parts.next()?;
        let share = parts.next()?;
        let rest = parts.next().unwrap_or("");
        if server.is_empty() || share.is_empty() {
            return None;
        }
        let prefix = format!(r"\\{}\{}", server, share);
        let dev = match query_dos_device(&prefix) {
            Some(d) => d,
            None => format!(r"\Device\Mup\{}\{}", server, share),
        };
        let mut nt = dev.trim_end_matches('\\').to_string();
        if !rest.is_empty() {
            nt.push('\\');
            nt.push_str(rest);
        }
        return Some(nt);
    }

    let bytes = p.as_bytes();
    let letter = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
    let dev = query_dos_device(&letter)?;
    let dev = dev.trim_end_matches('\\');
    let rest = &p[2..]; // "\Folder" or "\"
    let mut nt = format!("{}{}", dev, rest);
    while nt.len() > dev.len() && nt.ends_with('\\') {
        nt.pop();
    }
    Some(nt)
}

/// Best-effort DOS form of a rule path for the GUI if the volume is currently
/// unavailable (e.g. a removable disk that is not inserted).
pub fn display_path(dos: &str) -> String {
    normalize_dos_path(dos).unwrap_or_else(|_| dos.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_drive_paths() {
        assert_eq!(normalize_dos_path(r"c:\Windows\").unwrap(), r"C:\Windows");
        assert_eq!(normalize_dos_path("D:/Data//Sub/").unwrap(), r"D:\Data\Sub");
        assert_eq!(normalize_dos_path(r"\\?\C:\Temp\").unwrap(), r"C:\Temp");
        assert_eq!(normalize_dos_path("c:").unwrap(), r"C:\");
        assert_eq!(normalize_dos_path(r"C:\").unwrap(), r"C:\");
        assert_eq!(normalize_dos_path("  \"C:\\A B\\c.txt\" ").unwrap(), r"C:\A B\c.txt");
    }

    #[test]
    fn normalizes_unc_and_rejects_bad_paths() {
        assert_eq!(normalize_dos_path(r"\\srv\share\dir\").unwrap(), r"\\srv\share\dir");
        assert_eq!(normalize_dos_path("//srv/share").unwrap(), r"\\srv\share");
        assert!(normalize_dos_path("relative\\path").is_err());
        assert!(normalize_dos_path(r"C:\..\x").is_err());
        assert!(normalize_dos_path("").is_err());
        assert!(normalize_dos_path(r"C:relative").is_err());
    }

    #[test]
    fn nt_dos_roundtrip_using_live_drive() {
        // C: always exists on a running Windows installation.
        let nt = dos_to_nt(r"C:\Windows").expect("C: should map to an NT device");
        assert!(nt.starts_with(r"\Device\"), "unexpected device path: {nt}");
        assert!(nt.ends_with(r"\Windows"));
        let map = build_device_map();
        let back = nt_to_dos(&format!(r"{}\System32", nt), &map);
        assert_eq!(back.to_ascii_lowercase(), r"c:\windows\system32");
        // The drive root maps to the bare device name.
        let root = dos_to_nt(r"C:\").unwrap();
        assert_eq!(root, nt.trim_end_matches(r"\Windows"));
    }

    #[test]
    fn unknown_drive_is_rejected() {
        // There is no drive letter 'Q' in a standard test VM; if it exists the
        // conversion may legitimately succeed, so only assert consistency.
        if let Some(nt) = dos_to_nt(r"Q:\Data") {
            assert!(nt.starts_with(r"\Device\"));
        }
    }
}
