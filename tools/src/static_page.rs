//! An application's static page: `presentation.static_page`, the HTML a
//! browser page shows before the graph draws and after it stops
//! (`docs/architecture/wasm_browser_host.md`, "The static page").
//!
//! A graph names it as a file beside itself, which may link stylesheets and
//! show pictures from beside it in turn. [`read`] folds them all into one
//! document, so whatever carries the graph carries the page: a package holds
//! it as `{ hex: "…" }` ([`embed`]), the page's document root as a frame in
//! `index.html` ([`frame`]). It runs no script: one is refused here, and the
//! frame it is shown in allows none.

use std::path::Path;

use serde_json::{json, Value};

/// Bytes of a folded page at most: it is part of every page load.
pub const MAX_BYTES: usize = 4 << 20;

/// Where a graph names its page.
const KEY: &str = "/presentation/static_page";

/// Where a page's `<html>` says which state it is in. The host moves it on;
/// a page is written in the first, since it shows before the host's script
/// has arrived.
const STATE: &str = "data-fluxor-state";

/// Whether `value` is a page as a graph writes one: a file's path, or the
/// bytes a package carries.
pub fn check(value: &Value) -> Result<(), String> {
    if value.as_str().is_some_and(|p| !p.is_empty()) || bytes(value).is_some() {
        return Ok(());
    }
    Err("presentation.static_page: name an HTML file beside the graph".to_string())
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    crate::hash::unhex(value.get("hex")?.as_str()?)
}

/// The page `presentation` names, folded into one document, its files read
/// from `dir`, the graph's directory. `None` for a graph without one.
pub fn of(presentation: &Value, dir: &Path) -> Result<Option<String>, String> {
    let Some(value) = presentation.get("static_page") else {
        return Ok(None);
    };
    check(value)?;
    if let Some(path) = value.as_str() {
        return read(&dir.join(path)).map(Some);
    }
    String::from_utf8(bytes(value).unwrap_or_default())
        .map(Some)
        .map_err(|_| "presentation.static_page: the bytes are not text".to_string())
}

/// Write the page graph `doc` names into it, so that what carries the graph
/// needs no file of the page's. `false` for a graph that names no file.
pub fn embed(doc: &mut Value, dir: &Path) -> Result<bool, String> {
    let Some(path) = doc.pointer(KEY).and_then(Value::as_str) else {
        return Ok(false);
    };
    let page = read(&dir.join(path))?;
    if let Some(value) = doc.pointer_mut(KEY) {
        *value = json!({ "hex": crate::hash::hex(page.as_bytes()) });
    }
    Ok(true)
}

/// The page at `path`, every file it shows folded in.
pub fn read(path: &Path) -> Result<String, String> {
    let at = |e: String| format!("static page {}: {e}", path.display());
    let text = std::fs::read_to_string(path).map_err(|e| at(e.to_string()))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let page = fold_html(&text, dir).map_err(at)?;
    if page.len() > MAX_BYTES {
        return Err(at(format!(
            "{} bytes with its pictures, over the {MAX_BYTES} a page takes",
            page.len()
        )));
    }
    Ok(page)
}

/// The frame `index.html` shows `page` in. It has the page's origin, so the
/// host can fill in the facts it marks, and runs no script. A link in it
/// may load the whole page again.
pub fn frame(page: &str) -> String {
    let page = page.replace('&', "&amp;").replace('"', "&quot;");
    format!(
        "<iframe id=\"static-page\" title=\"Status\" \
         sandbox=\"allow-same-origin allow-top-navigation-by-user-activation\" \
         srcdoc=\"{page}\"></iframe>"
    )
}

/// The media type of a file a page may show, by its name.
fn media_type(name: &str) -> Option<&'static str> {
    let (_, extension) = name.rsplit_once('.')?;
    Some(match extension.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "svg" => "image/svg+xml",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        _ => return None,
    })
}

/// What `url` names in a page: itself when it needs no file (a fragment, a
/// `data:` URL), else the file beside the page as a `data:` URL.
fn fold_url(url: &str, dir: &Path) -> Result<String, String> {
    let url = url.trim();
    if url.is_empty() || url.starts_with('#') || url.starts_with("data:") {
        return Ok(url.to_string());
    }
    let path = local(url)?;
    let kind = media_type(path).ok_or_else(|| {
        format!("`{url}`: a page shows png, jpeg, gif, webp, avif and svg pictures and web fonts")
    })?;
    let bytes = std::fs::read(dir.join(path)).map_err(|e| format!("`{url}`: {e}"))?;
    Ok(format!("data:{kind};base64,{}", base64(&bytes)))
}

/// `url` as the path of a file beside the page.
fn local(url: &str) -> Result<&str, String> {
    if url.starts_with('/') || url.contains(':') {
        return Err(format!(
            "`{url}`: name a file beside the page: it is shown whether or not anything can be \
             fetched"
        ));
    }
    Ok(url)
}

fn base64(bytes: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(SET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `css` with each file a `url(…)` names folded in.
fn fold_css(css: &str, dir: &Path) -> Result<String, String> {
    if find(css, 0, "@import").is_some() {
        return Err("`@import` in a stylesheet: link each sheet from the page".into());
    }
    let mut out = String::with_capacity(css.len());
    let mut at = 0;
    while let Some(open) = find(css, at, "url(") {
        let from = open + "url(".len();
        let to = css[from..]
            .find(')')
            .map(|n| from + n)
            .ok_or("a `url(` that does not end")?;
        let url = css[from..to].trim();
        // A `data:` URL may hold a `)` of its own only inside quotes.
        let quoted = url.chars().next().filter(|q| ['"', '\''].contains(q));
        let (url, to) = match quoted {
            None => (url, to),
            Some(q) => {
                let start = from + css[from..].find(q).unwrap_or(0) + 1;
                let end = css[start..]
                    .find(q)
                    .map(|n| start + n)
                    .ok_or("a quoted `url(` that does not end")?;
                let close = css[end..]
                    .find(')')
                    .map(|n| end + n)
                    .ok_or("a `url(` that does not end")?;
                (&css[start..end], close)
            }
        };
        out.push_str(&css[at..from]);
        out.push('"');
        out.push_str(&fold_url(url, dir)?.replace('"', "%22"));
        out.push('"');
        at = to;
    }
    out.push_str(&css[at..]);
    Ok(out)
}

/// Where `word` (lower-case ASCII) stands in `text` from `from` on, in either
/// case.
fn find(text: &str, from: usize, word: &str) -> Option<usize> {
    let (text, word) = (text.as_bytes(), word.as_bytes());
    (from..(text.len() + 1).saturating_sub(word.len()))
        .find(|&i| text[i..i + word.len()].eq_ignore_ascii_case(word))
}

/// An attribute of a start tag: its name in lower case, and its value.
type Attribute = (String, Option<String>);

/// A start tag: its name in lower case, its attributes, whether it closes
/// itself, and where it ends.
struct StartTag {
    name: String,
    attributes: Vec<Attribute>,
    closed: bool,
    end: usize,
}

/// The start tag at `text[at..]`, which begins with `<`.
fn start_tag(text: &str, at: usize) -> Result<StartTag, String> {
    let bytes = text.as_bytes();
    let word = |mut i: usize, stop: &[u8]| {
        let from = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !stop.contains(&bytes[i]) {
            i += 1;
        }
        (from, i)
    };
    let open = |name: &str| format!("a `<{name}` tag that does not end");
    let (from, mut i) = word(at + 1, b"/>");
    let name = text[from..i].to_ascii_lowercase();
    let mut attributes = Vec::new();
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        match bytes.get(i) {
            None => return Err(open(&name)),
            Some(b'>') => {
                return Ok(StartTag {
                    name,
                    attributes,
                    closed: bytes[i - 1] == b'/',
                    end: i + 1,
                })
            }
            Some(_) => {}
        }
        // At least one byte, so a stray `=` cannot hold the scan in place.
        let (from, to) = word(i + 1, b"=/>");
        let key = text
            .get(from - 1..to)
            .ok_or_else(|| open(&name))?
            .to_ascii_lowercase();
        i = to;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            attributes.push((key, None));
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = match bytes.get(i) {
            Some(q @ (b'"' | b'\'')) => {
                let from = i + 1;
                let to = text[from..]
                    .find(char::from(*q))
                    .map(|n| from + n)
                    .ok_or_else(|| open(&name))?;
                i = to + 1;
                &text[from..to]
            }
            _ => {
                let (from, to) = word(i, b">");
                i = to;
                &text[from..to]
            }
        };
        attributes.push((key, Some(value.to_string())));
    }
}

/// `text`, a page, with its stylesheets and pictures folded in.
fn fold_html(text: &str, dir: &Path) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(open) = text[at..].find('<').map(|n| at + n) {
        out.push_str(&text[at..open]);
        let rest = &text[open..];
        // Comments, declarations and end tags stand as they are.
        let plain = if rest.starts_with("<!--") {
            Some("-->")
        } else if rest.starts_with("<!") || rest.starts_with("</") {
            Some(">")
        } else if !rest[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            Some("<")
        } else {
            None
        };
        if let Some(end) = plain {
            at = rest.find(end).map_or(text.len(), |n| open + n + end.len());
            out.push_str(&text[open..at]);
            continue;
        }
        let StartTag {
            name,
            attributes,
            closed,
            end,
        } = start_tag(text, open)?;
        at = end;
        let value = |key: &str| {
            attributes
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_deref())
        };
        match name.as_str() {
            "script" | "iframe" | "frame" | "object" | "embed" | "base" => {
                return Err(format!(
                    "`<{name}>`: the page is HTML, CSS and pictures, and runs no script"
                ));
            }
            "link" => {
                let sheet = value("rel").is_some_and(|r| r.eq_ignore_ascii_case("stylesheet"));
                let (true, Some(href)) = (sheet, value("href")) else {
                    return Err(
                        "a `<link>` other than a stylesheet: the page has no use for it".into(),
                    );
                };
                let file = dir.join(local(href.trim())?);
                let css = std::fs::read_to_string(&file).map_err(|e| format!("`{href}`: {e}"))?;
                let media = value("media").map_or(String::new(), |m| {
                    format!(" media=\"{}\"", m.replace('"', "&quot;"))
                });
                let base = file.parent().unwrap_or(dir);
                if find(&css, 0, "</style").is_some() {
                    return Err(format!("`{href}`: a stylesheet that holds `</style`"));
                }
                out.push_str(&format!("<style{media}>{}</style>", fold_css(&css, base)?));
                continue;
            }
            _ => {}
        }
        out.push('<');
        out.push_str(&text[open + 1..open + 1 + name.len()]);
        if name == "html" {
            out.push_str(&format!(" {STATE}=\"loading\""));
        }
        for (key, value) in &attributes {
            if name == "html" && key == STATE {
                continue;
            }
            if key.starts_with("on") {
                return Err(format!(
                    "`<{name} {key}>`: the page is HTML, CSS and pictures, and runs no script"
                ));
            }
            if key == "srcset" {
                return Err(format!("`<{name} srcset>`: name one picture, with `src`"));
            }
            out.push(' ');
            out.push_str(key);
            let Some(value) = value else { continue };
            // An `<a href>` stays a link; elsewhere an `href` shows a file.
            let shows = matches!(key.as_str(), "src" | "poster" | "background")
                || (matches!(key.as_str(), "href" | "xlink:href") && name != "a" && name != "area");
            let value = if shows {
                fold_url(value, dir)?
            } else if key == "style" {
                fold_css(value, dir)?
            } else {
                value.clone()
            };
            out.push_str("=\"");
            out.push_str(&value.replace('"', "&quot;"));
            out.push('"');
        }
        // What closes itself in a drawing leaves the rest beside it, not in
        // it.
        out.push_str(if closed { "/>" } else { ">" });
        if name == "style" && !closed {
            let close = find(text, at, "</style").ok_or("a `<style>` that does not end")?;
            out.push_str(&fold_css(&text[at..close], dir)?);
            at = close;
        }
    }
    out.push_str(&text[at..]);
    Ok(out)
}
