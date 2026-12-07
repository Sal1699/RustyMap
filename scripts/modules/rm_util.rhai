// rm/util — pure helpers shared by scripts (no network). Import with:
//   import "rm/util" as util;
//   if util::contains_any(text, ["admin", "root"]) { ... }

// True if `text` contains any of the needle strings.
fn contains_any(text, needles) {
    for n in needles {
        if text.contains(n) { return true; }
    }
    false
}

// True if `text` contains every needle string.
fn contains_all(text, needles) {
    for n in needles {
        if !text.contains(n) { return false; }
    }
    true
}
