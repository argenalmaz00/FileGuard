//! User-mode reference implementation of the decision logic that the
//! minifilter executes in the kernel (`driver/FileGuardFilter/policy.c`).
//!
//! It is used for unit tests and for rule simulation; the authoritative
//! enforcement happens in the driver.

use fileguard_protocol::*;

/// Minimal rule representation used for evaluation. Paths are NT device paths
/// (as sent to the driver) or any consistently used path form.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicyRule {
    pub id: u32,
    pub name: String,
    pub mode: u32,
    pub access_mask: u32,
    pub recursive: bool,
    pub enabled: bool,
    pub paths: Vec<String>,
    /// Allowed/denied process entries: full image path or bare image name.
    pub processes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub decision: u32,
    pub reason: u32,
    pub rule_id: u32,
    pub flags: u32,
}

/// Case-insensitive comparison mirroring the kernel's `RtlUpcaseUnicodeChar`
/// comparison (simple per-character upper-casing).
pub fn chars_upper_eq(a: &str, b: &str) -> bool {
    let mut ia = a.chars().flat_map(char::to_uppercase);
    let mut ib = b.chars().flat_map(char::to_uppercase);
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => continue,
            _ => return false,
        }
    }
}

/// Mirrors `FgPathMatches`: exact object, any alternate data stream of the
/// exact object (`<path>:stream`) and, for recursive rules, any descendant.
pub fn path_matches(target: &str, rule_path: &str, recursive: bool) -> bool {
    let t: Vec<char> = target.chars().flat_map(char::to_uppercase).collect();
    let r: Vec<char> = rule_path.chars().flat_map(char::to_uppercase).collect();
    if r.is_empty() || t.len() < r.len() {
        return false;
    }
    if t[..r.len()] != r[..] {
        return false;
    }
    if t.len() == r.len() {
        return true;
    }
    if t[r.len()] == ':' {
        return true;
    }
    if recursive && t[r.len()] == '\\' {
        return true;
    }
    false
}

/// Mirrors `FgIsProcessListedLocked`.
pub fn process_listed(entries: &[String], image: Option<&str>) -> bool {
    let Some(image) = image else { return false };
    if image.is_empty() {
        return false;
    }
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        if chars_upper_eq(entry, image) {
            return true;
        }
        let is_bare = !entry.contains('\\') && !entry.contains('/') && !entry.contains(':');
        if is_bare {
            let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
            if chars_upper_eq(entry, base) {
                return true;
            }
        }
    }
    false
}

/// Outcome of locating the rule that applies to an object.
struct Match<'a> {
    rule: &'a PolicyRule,
    matched_path_len: usize,
}

fn find_rule<'a>(rules: &'a [PolicyRule], target: &str, requested_mask: u32) -> Option<Match<'a>> {
    let mut best: Option<Match<'a>> = None;
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if rule.access_mask & requested_mask == 0 {
            continue;
        }
        for p in &rule.paths {
            if p.is_empty() {
                continue;
            }
            if path_matches(target, p, rule.recursive) {
                let len = p.chars().count();
                let better = match &best {
                    None => true,
                    Some(b) => len > b.matched_path_len,
                };
                if better {
                    best = Some(Match { rule, matched_path_len: len });
                }
            }
        }
    }
    best
}

/// Evaluates an access request. `image` is the requestor's process image path
/// (as the kernel reports it) or `None` when the process image is unavailable
/// (fail-closed for process-list modes).
pub fn evaluate(rules: &[PolicyRule], target: &str, requested_mask: u32, image: Option<&str>) -> Evaluation {
    let allow = Evaluation { decision: FG_DECISION_ALLOW, reason: FG_REASON_NONE, rule_id: 0, flags: 0 };
    if requested_mask == 0 || target.is_empty() {
        return allow;
    }
    let Some(m) = find_rule(rules, target, requested_mask) else {
        return allow;
    };
    let rule = m.rule;
    if rule.mode == FG_MODE_DENY_ALL {
        return Evaluation {
            decision: FG_DECISION_DENY,
            reason: FG_REASON_DENY_ALL,
            rule_id: rule.id,
            flags: 0,
        };
    }
    let listed = process_listed(&rule.processes, image);
    let have_image = image.is_some();
    let (deny, reason, flags) = match rule.mode {
        FG_MODE_ALLOW_LISTED => {
            if have_image && listed { (false, FG_REASON_NONE, 0) } else { (true, FG_REASON_NOT_LISTED, 0) }
        }
        FG_MODE_DENY_LISTED => {
            if !have_image {
                (true, FG_REASON_NOT_TRUSTED, 0)
            } else if listed {
                (true, FG_REASON_PROCESS_DENIED, 0)
            } else {
                (false, FG_REASON_NONE, 0)
            }
        }
        FG_MODE_ASK => {
            if have_image && listed {
                (false, FG_REASON_NONE, 0)
            } else {
                (true, FG_REASON_ASK, FG_EVENT_FLAG_NEEDS_CONFIRMATION)
            }
        }
        FG_MODE_TRUSTED_ONLY => {
            if have_image && listed { (false, FG_REASON_NONE, 0) } else { (true, FG_REASON_NOT_TRUSTED, 0) }
        }
        _ => (true, FG_REASON_DENY_ALL, 0),
    };
    Evaluation {
        decision: if deny { FG_DECISION_DENY } else { FG_DECISION_ALLOW },
        reason,
        rule_id: rule.id,
        flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::needs_confirmation;

    fn mk(id: u32, mode: u32, mask: u32, recursive: bool, paths: &[&str], procs: &[&str]) -> PolicyRule {
        PolicyRule {
            id,
            name: format!("rule-{id}"),
            mode,
            access_mask: mask,
            recursive,
            enabled: true,
            paths: paths.iter().map(|s| s.to_string()).collect(),
            processes: procs.iter().map(|s| s.to_string()).collect(),
        }
    }

    const SECRET: &str = r"\Device\HarddiskVolume3\Secret";
    const FILE: &str = r"\Device\HarddiskVolume3\Secret\file.txt";
    const DEEP: &str = r"\Device\HarddiskVolume3\Secret\sub\deep.txt";

    #[test]
    fn path_matching_rules() {
        assert!(path_matches(SECRET, SECRET, false), "exact object match");
        assert!(path_matches(SECRET, SECRET, true));
        assert!(path_matches(FILE, SECRET, true), "child of recursive folder");
        assert!(path_matches(DEEP, SECRET, true));
        assert!(!path_matches(FILE, SECRET, false));
        assert!(!path_matches(DEEP, SECRET, false));
        // ADS of the exact protected object is covered.
        assert!(path_matches(r"\Device\HarddiskVolume3\Secret:hidden", SECRET, false));
        assert!(path_matches(r"\Device\HarddiskVolume3\Secret\file.txt:hidden", FILE, false));
        assert!(!path_matches(r"\Device\HarddiskVolume3\Secret\file.txt2", FILE, false));
        // Sibling prefix must not match.
        assert!(!path_matches(r"\Device\HarddiskVolume3\Secret2", SECRET, true));
        assert!(!path_matches(r"\Device\HarddiskVolume3\Secret2\x", SECRET, true));
        // Case-insensitive, including Cyrillic.
        assert!(path_matches(r"\device\harddiskvolume3\SECRET\FILE.TXT", SECRET, true));
        assert!(path_matches(r"C:\Папка\файл.txt", r"c:\ПАПКА", true));
        assert!(!path_matches(r"C:\Папка1\файл.txt", r"C:\Папка", true));
    }

    #[test]
    fn deny_all_blocks_everyone_including_empty_image() {
        let rules = [mk(1, FG_MODE_DENY_ALL, FG_ACCESS_ALL, true, &[SECRET], &[])];
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Windows\System32\notepad.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.reason, FG_REASON_DENY_ALL);
        assert_eq!(ev.rule_id, 1);
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, None);
        assert_eq!(ev.decision, FG_DECISION_DENY);
        // Objects outside the rule are untouched.
        let ev = evaluate(&rules, r"\Device\HarddiskVolume3\Public\x.txt", FG_ACCESS_READ, Some("x"));
        assert_eq!(ev.decision, FG_DECISION_ALLOW);
        assert_eq!(ev.rule_id, 0);
    }

    #[test]
    fn allow_listed_mode() {
        let rules = [mk(1, FG_MODE_ALLOW_LISTED, FG_ACCESS_ALL, true, &[SECRET], &[r"C:\App\good.exe"])];
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\good.exe")).decision, FG_DECISION_ALLOW);
        // Case-insensitive full path.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"c:\app\GOOD.EXE")).decision, FG_DECISION_ALLOW);
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\bad.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.reason, FG_REASON_NOT_LISTED);
        // Same exe name from a different folder does not match a full-path entry.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Other\good.exe")).decision, FG_DECISION_DENY);
        // Missing image fails closed.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, None).decision, FG_DECISION_DENY);
    }

    #[test]
    fn deny_listed_mode() {
        let rules = [mk(1, FG_MODE_DENY_LISTED, FG_ACCESS_ALL, true, &[SECRET], &["bad.exe", r"C:\Tools\steal.exe"])];
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Temp\bad.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.reason, FG_REASON_PROCESS_DENIED);
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Tools\steal.exe")).decision, FG_DECISION_DENY);
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Tools\steal.exe.bak")).decision, FG_DECISION_ALLOW);
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\Windows\notepad.exe")).decision, FG_DECISION_ALLOW);
        // Missing image fails closed.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, None).decision, FG_DECISION_DENY);
    }

    #[test]
    fn ask_mode_flags_confirmation() {
        let rules = [mk(1, FG_MODE_ASK, FG_ACCESS_ALL, true, &[SECRET], &[r"C:\App\trusted.exe"])];
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\trusted.exe")).decision, FG_DECISION_ALLOW);
        let ev = evaluate(&rules, DEEP, FG_ACCESS_WRITE, Some(r"C:\App\new.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.reason, FG_REASON_ASK);
        assert!(needs_confirmation(ev.flags));
    }

    #[test]
    fn trusted_only_mode() {
        let rules = [mk(1, FG_MODE_TRUSTED_ONLY, FG_ACCESS_ALL, true, &[SECRET], &[r"C:\App\trusted.exe"])];
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\trusted.exe")).decision, FG_DECISION_ALLOW);
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\other.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.reason, FG_REASON_NOT_TRUSTED);
    }

    #[test]
    fn access_mask_limits_rule_scope() {
        let rules = [mk(1, FG_MODE_DENY_ALL, FG_ACCESS_READ, true, &[SECRET], &[])];
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some("a"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        // WRITE is not covered by a read-only rule.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_WRITE, Some("a")).decision, FG_DECISION_ALLOW);
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_DELETE, Some("a")).decision, FG_DECISION_ALLOW);
        // A combined request that includes READ is denied.
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ | FG_ACCESS_WRITE, Some("a")).decision, FG_DECISION_DENY);
    }

    #[test]
    fn longest_path_wins() {
        let rules = [
            mk(1, FG_MODE_DENY_ALL, FG_ACCESS_READ, true, &[SECRET], &[]),
            mk(2, FG_MODE_ALLOW_LISTED, FG_ACCESS_READ, true, &[r"\Device\HarddiskVolume3\Secret\sub"], &[r"C:\App\a.exe"]),
        ];
        // Inside the more specific rule: allowed for listed app.
        let ev = evaluate(&rules, DEEP, FG_ACCESS_READ, Some(r"C:\App\a.exe"));
        assert_eq!(ev.decision, FG_DECISION_ALLOW);
        assert_eq!(ev.rule_id, 2);
        // Inside the broader rule only.
        let ev = evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\a.exe"));
        assert_eq!(ev.decision, FG_DECISION_DENY);
        assert_eq!(ev.rule_id, 1);
        // Disabled rules are ignored.
        let mut rules = rules;
        rules[0].enabled = false;
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some(r"C:\App\a.exe")).decision, FG_DECISION_ALLOW);
    }

    #[test]
    fn recursive_off_protects_only_exact_object() {
        let rules = [mk(1, FG_MODE_DENY_ALL, FG_ACCESS_ALL, false, &[SECRET], &[])];
        assert_eq!(evaluate(&rules, SECRET, FG_ACCESS_READ, Some("a")).decision, FG_DECISION_DENY);
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_READ, Some("a")).decision, FG_DECISION_ALLOW);
        // ADS of the exact object is still covered.
        assert_eq!(evaluate(&rules, r"\Device\HarddiskVolume3\Secret:zone", FG_ACCESS_READ, Some("a")).decision, FG_DECISION_DENY);
    }

    #[test]
    fn multiple_paths_in_one_rule() {
        let rules = [mk(1, FG_MODE_DENY_ALL, FG_ACCESS_ALL, true, &[SECRET, r"D:\Other"], &[])];
        assert_eq!(evaluate(&rules, FILE, FG_ACCESS_DELETE, Some("a")).decision, FG_DECISION_DENY);
        assert_eq!(evaluate(&rules, r"D:\Other\b.txt", FG_ACCESS_DELETE, Some("a")).decision, FG_DECISION_DENY);
        assert_eq!(evaluate(&rules, r"D:\Other2\b.txt", FG_ACCESS_DELETE, Some("a")).decision, FG_DECISION_ALLOW);
    }

    #[test]
    fn chars_upper_eq_handles_unicode() {
        assert!(chars_upper_eq("Привет", "ПРИВЕТ"));
        assert!(!chars_upper_eq("Привет", "Привет!"));
    }
}
