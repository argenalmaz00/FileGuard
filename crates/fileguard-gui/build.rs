use std::path::PathBuf;
use std::process::Command;

/// Locates the Windows SDK resource compiler `rc.exe` (x64).
fn find_rc() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RC") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    // Windows Kits 10: pick the newest installed SDK version with x64 tools.
    for base in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        let Ok(rd) = std::fs::read_dir(base) else { continue };
        let mut versions: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join("x64").join("rc.exe").is_file())
            .collect();
        versions.sort();
        if let Some(v) = versions.pop() {
            return Some(v.join("x64").join("rc.exe"));
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/fileguard.rc");
    println!("cargo:rerun-if-changed=assets/fileguard.ico");

    // The GUI runs with the caller's normal token (`asInvoker`) and never
    // relaunches itself elevated: it is a pure client of the service. The
    // privilege split is enforced by the service (`ServiceInfo::can_manage`):
    // an elevated client or the installed GUI under an administrator account
    // may change policy; ordinary users get read-only monitoring and can
    // answer "ask user" prompts. The manifest is embedded by the MSVC linker.
    #[cfg(target_env = "msvc")]
    {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='asInvoker' uiAccess='false'");

        // Embed assets\fileguard.ico as icon resource id 1 so Explorer, the
        // taskbar and shortcuts show the FileGuard emblem and the tray code
        // can load it back with LoadImageW(MAKEINTRESOURCEW(1)).
        match find_rc() {
            Some(rc) => {
                let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
                let res = out_dir.join("fileguard_icon.res");
                match Command::new(&rc)
                    .arg("/nologo")
                    .arg("/fo")
                    .arg(&res)
                    .arg("assets\\fileguard.rc")
                    .status()
                {
                    Ok(st) if st.success() => {
                        println!("cargo:rustc-link-arg-bins={}", res.display());
                    }
                    Ok(st) => {
                        println!("cargo:warning=rc.exe failed ({st}); GUI exe icon not embedded");
                    }
                    Err(e) => {
                        println!("cargo:warning=cannot run rc.exe ({e}); GUI exe icon not embedded");
                    }
                }
            }
            None => {
                println!("cargo:warning=rc.exe not found; GUI exe icon not embedded");
            }
        }
    }
}
