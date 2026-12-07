// rm/banner — pure banner helpers (no network). Import with:
//   import "rm/banner" as banner;
//   let b = banner::lc(p.service.banner);

// Lowercase a value, returning "" for a non-string (e.g. an absent banner ()).
// (to_lower returns a new string; replace/trim mutate in place in Rhai.)
fn lc(s) {
    if type_of(s) == "string" { s.to_lower() } else { "" }
}

// First line of a multi-line banner, with a trailing CR stripped.
fn first_line(s) {
    if type_of(s) != "string" { return ""; }
    for line in s.split("\n") {
        if line.ends_with("\r") { return line.sub_string(0, line.len() - 1); }
        return line;
    }
    ""
}
