//! SVG pictures from other people's servers (brand logos, site icons): checked to be plain
//! drawings, then drawn into a PNG here so the apps only ever show bitmaps.
//!
//! Drawing is resvg's, which runs no scripts. It is also given nothing to load: no files,
//! no images, no fonts (text in a logo is not drawn; BIMI logos have their text as shapes),
//! and only documents that already passed `is_plain` are drawn.
//!
//! resvg has no time limit of its own, so what could keep it busy is refused before
//! drawing: filters, masks, patterns, clip paths and markers (none of which SVG Tiny PS,
//! BIMI's profile, allows), more than `MAX_ELEMENTS` elements, and a document that grows
//! past `MAX_DRAWN` nodes once its `<use>` copies are made.

use resvg::{tiny_skia, usvg};

/// The most an SVG may be: BIMI's own limit for its logos.
pub const MAX_BYTES: usize = 32 * 1024;
/// The most `<use>` elements: each can copy a whole group, so a few nested ones multiply.
const MAX_USES: usize = 16;
const MAX_NODES: u32 = 20_000;
/// The most elements in the document as written.
const MAX_ELEMENTS: usize = 2000;
/// The most nodes drawn, once `<use>` copies and groups are made (`to_png`).
const MAX_DRAWN: usize = 4000;
/// Elements whose drawing costs grow with the picture's area many times over (each filter
/// primitive, a mask or pattern is an offscreen canvas of its own) or that copy shapes
/// along a path (markers). None is in SVG Tiny PS, BIMI's profile for its logos.
const COSTLY: [&str; 5] = ["filter", "mask", "pattern", "clippath", "marker"];
/// Attributes and CSS properties that apply those (a `filter` can also be a CSS function,
/// `blur(…)`, with no element behind it).
const COSTLY_STYLES: [&str; 7] = [
    "filter",
    "mask",
    "clip-path",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
];

/// Whether `bytes` is an SVG document small enough with nothing in it but drawing: no
/// scripts, embedded HTML, event handlers, entities or links to anything outside itself,
/// and nothing costly to draw (filters, masks, patterns, clip paths, markers, more than
/// `MAX_ELEMENTS` elements). A leading XML declaration, comments and a `<!DOCTYPE svg ...>`
/// without an internal subset are fine.
pub fn is_plain(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    if ["<!entity", "<!attlist", "<!element", "javascript:"]
        .iter()
        .any(|bad| lower.contains(bad))
        || lower.matches("<use").count() > MAX_USES
        || !prolog_then_svg(lower.trim_start_matches('\u{feff}'))
    {
        return false;
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        nodes_limit: MAX_NODES,
        ..Default::default()
    };
    let Ok(document) = roxmltree::Document::parse_with_options(text, options) else {
        return false;
    };
    let root = document.root_element();
    root.tag_name().name() == "svg"
        && root.descendants().filter(|n| n.is_element()).count() <= MAX_ELEMENTS
        && root.descendants().filter(|n| n.is_element()).all(|node| {
            let name = node.tag_name().name().to_ascii_lowercase();
            !matches!(
                name.as_str(),
                "script" | "foreignobject" | "iframe" | "object" | "embed" | "audio" | "video"
            ) && !COSTLY.contains(&name.as_str())
                && !name.starts_with("fe")
                && (name != "style" || !styles_costly(&text_of(node)))
                && node.attributes().all(|attribute| {
                    let name = attribute.name().to_ascii_lowercase();
                    !name.starts_with("on")
                        && !COSTLY_STYLES.contains(&name.as_str())
                        && (name != "style"
                            || !styles_costly(&attribute.value().to_ascii_lowercase()))
                        && (name != "href" || attribute.value().trim_start().starts_with('#'))
                })
        })
}

/// All the text in `node`, in lowercase: a comment can split a `<style>` in two.
fn text_of(node: roxmltree::Node) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Whether CSS (`css`, in lowercase) sets any of `COSTLY_STYLES`.
fn styles_costly(css: &str) -> bool {
    css.split([';', '{', '}']).any(|declaration| {
        declaration
            .split_once(':')
            .is_some_and(|(property, _)| COSTLY_STYLES.contains(&property.trim()))
    })
}

/// The nodes resvg would draw, its `<use>` copies made, and whatever they clip or mask.
fn drawn_nodes(group: &usvg::Group) -> usize {
    group
        .children()
        .iter()
        .map(|node| {
            let mut count = 1;
            if let usvg::Node::Group(group) = node {
                count += drawn_nodes(group);
            }
            node.subroots(|subroot| count += drawn_nodes(subroot));
            count
        })
        .sum()
}

/// After whitespace, any of an XML declaration, comments and a doctype without an internal
/// subset, then the `<svg` element (`text` in lowercase).
fn prolog_then_svg(mut text: &str) -> bool {
    loop {
        text = text.trim_start();
        if text.starts_with("<svg") {
            return true;
        }
        let end = if text.starts_with("<?xml") {
            text.find("?>").map(|end| end + 2)
        } else if text.starts_with("<!--") {
            text.find("-->").map(|end| end + 3)
        } else if text.starts_with("<!doctype svg") {
            text.find('>')
                .filter(|&end| !text[..end].contains('['))
                .map(|end| end + 1)
        } else {
            None
        };
        match end {
            Some(end) => text = &text[end..],
            None => return false,
        }
    }
}

/// Draws a plain SVG (`is_plain`) centred in a transparent square of `pixels`, as PNG.
/// `None` for anything that is not plain, does not parse, or draws nothing.
pub fn to_png(bytes: &[u8], pixels: u32) -> Option<Vec<u8>> {
    if !is_plain(bytes) || pixels == 0 || pixels > 1024 {
        return None;
    }
    // resvg is not expected to panic, but what it draws comes from strangers.
    std::panic::catch_unwind(|| {
        let options = usvg::Options {
            resources_dir: None,
            ..Default::default()
        };
        // An app whose own resvg has the `text` feature (GPUI's does) turns it on here too,
        // and with it `font`: no fonts then, from `Default`. Without it, there is nothing
        // left to fill.
        #[allow(clippy::needless_update)]
        let resolvers = usvg::Resolvers {
            image_href: usvg::ImageHrefResolver {
                resolve_data: Box::new(|_, _, _, _| None),
                resolve_string: Box::new(|_, _, _| None),
            },
            ..Default::default()
        };
        let tree = usvg::Tree::from_data(bytes, &options, &resolvers).ok()?;
        // `is_plain` already refused these as written; this is what usvg made of it.
        if !(tree.filters().is_empty()
            && tree.masks().is_empty()
            && tree.patterns().is_empty()
            && tree.clip_paths().is_empty())
            || drawn_nodes(tree.root()) > MAX_DRAWN
        {
            return None;
        }
        let size = tree.size();
        if !(size.width() > 0. && size.height() > 0.) {
            return None;
        }
        let side = pixels as f32;
        let scale = (side / size.width()).min(side / size.height());
        let transform = tiny_skia::Transform::from_scale(scale, scale).post_translate(
            (side - size.width() * scale) / 2.,
            (side - size.height() * scale) / 2.,
        );
        let mut pixmap = tiny_skia::Pixmap::new(pixels, pixels)?;
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        if pixmap.pixels().iter().all(|pixel| pixel.alpha() == 0) {
            return None;
        }
        pixmap.encode_png().ok()
    })
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 10 10"><title>X</title><rect width="10" height="10" fill="#f00"/></svg>"##;

    #[test]
    fn a_plain_logo_passes_with_or_without_a_prolog() {
        for prolog in [
            "",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "\u{feff}<?xml version=\"1.0\"?><!-- Generator: Adobe Illustrator -->\n",
            "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\n",
            "<?xml version=\"1.0\"?>\n<!-- a -->\n<!-- b -->\n<!DOCTYPE svg>\n",
        ] {
            let svg = format!("{prolog}{LOGO}");
            assert!(is_plain(svg.as_bytes()), "{prolog:?}");
        }
        assert!(is_plain(
            br##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><path id="p" d="M0 0h1v1z"/></defs><use xlink:href="#p"/></svg>"##
        ));
    }

    #[test]
    fn anything_but_drawing_is_refused() {
        for bad in [
            "<svg><script>alert(1)</script></svg>",
            "<svg><SCRIPT>alert(1)</SCRIPT></svg>",
            "<svg><foreignObject><div/></foreignObject></svg>",
            "<svg><a href=\"javascript:x()\"><rect/></a></svg>",
            "<svg onload=\"x()\"><rect/></svg>",
            "<svg><rect onClick=\"x()\"/></svg>",
            "<svg xmlns:xlink=\"http://www.w3.org/1999/xlink\"><image xlink:href=\"https://tracker.example/p.png\"/></svg>",
            "<svg><image href=\"file:///etc/passwd\"/></svg>",
            "<svg><image href=\"data:image/png;base64,AAAA\"/></svg>",
            "<svg><use href=\"https://example.com/x.svg#a\"/></svg>",
            "<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><svg>&x;</svg>",
            "<!DOCTYPE svg [<!ATTLIST svg onload CDATA \"x()\">]><svg/>",
            "<!DOCTYPE html><svg/>",
            "<!-- never closed <svg/>",
            "<html><body>not a logo</body></html>",
            "<svg><rect>",
            "text before <svg/>",
            "",
        ] {
            assert!(!is_plain(bad.as_bytes()), "{bad}");
        }
        assert!(!is_plain(&[0xff, 0xfe, b'<', b's']));
    }

    #[test]
    fn the_size_and_the_number_of_uses_are_capped() {
        let huge = format!("<svg>{}</svg>", " ".repeat(MAX_BYTES));
        assert!(!is_plain(huge.as_bytes()));
        let uses = format!(
            "<svg><g id=\"a\"/>{}</svg>",
            "<use href=\"#a\"/>".repeat(MAX_USES + 1)
        );
        assert!(!is_plain(uses.as_bytes()));
    }

    #[test]
    fn a_filter_that_would_keep_the_drawing_busy_is_refused() {
        let busy = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><filter id="f" x="-50%" y="-50%" width="200%" height="200%"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="10"/><feGaussianBlur stdDeviation="500"/></filter><rect width="10" height="10" filter="url(#f)"/></svg>"##;
        assert!(!is_plain(busy.as_bytes()));
        assert_eq!(to_png(busy.as_bytes(), 1024), None);
    }

    #[test]
    fn masks_patterns_clip_paths_markers_and_css_filters_are_refused() {
        for costly in [
            r##"<svg><mask id="m"><rect width="9" height="9"/></mask><rect mask="url(#m)"/></svg>"##,
            r##"<svg><pattern id="p" width="1" height="1"><rect/></pattern><rect fill="url(#p)"/></svg>"##,
            r##"<svg><clipPath id="c"><rect/></clipPath><rect clip-path="url(#c)"/></svg>"##,
            r##"<svg><marker id="k"><rect/></marker><path d="M0 0L9 9" marker-end="url(#k)"/></svg>"##,
            r##"<svg><feDropShadow/><rect/></svg>"##,
            r##"<svg><rect width="9" height="9" filter="blur(40)"/></svg>"##,
            r##"<svg><rect width="9" height="9" style="fill:red; Filter: blur(40)"/></svg>"##,
            r##"<svg><style>rect { filter: blur(40) }</style><rect width="9" height="9"/></svg>"##,
            r##"<svg><style>a{}<!-- -->rect { filter: blur(40) }</style><rect/></svg>"##,
        ] {
            assert!(!is_plain(costly.as_bytes()), "{costly}");
        }
        // A word in a style that only looks like one is fine.
        assert!(is_plain(
            br##"<svg><style>.filter-icon { fill: red }</style><rect class="filter-icon"/></svg>"##
        ));
    }

    #[test]
    fn too_many_elements_or_copies_of_them_are_not_drawn() {
        let many = format!("<svg>{}</svg>", "<rect/>".repeat(MAX_ELEMENTS));
        assert!(!is_plain(many.as_bytes()));
        // Few elements and uses, but each use copies the one before four times over.
        let rects = r#"<rect width="1" height="1"/>"#.repeat(300);
        let four = |id: &str, of: &str| {
            format!(
                "<g id=\"{id}\">{}</g>",
                format!("<use href=\"#{of}\"/>").repeat(4)
            )
        };
        let copies = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><defs><g id="a">{rects}</g>{}{}</defs><use href="#c"/></svg>"##,
            four("b", "a"),
            four("c", "b"),
        );
        assert!(is_plain(copies.as_bytes()));
        assert_eq!(to_png(copies.as_bytes(), 64), None);
    }

    #[test]
    fn a_logo_is_drawn_into_a_square_png_of_the_size_asked() {
        let png = to_png(LOGO.as_bytes(), 64).unwrap();
        assert_eq!(
            imagesize::blob_size(&png).unwrap(),
            imagesize::ImageSize {
                width: 64,
                height: 64
            }
        );
        // Wider than tall: centred, still square.
        let wide = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><rect width="20" height="10"/></svg>"#;
        let png = to_png(wide.as_bytes(), 32).unwrap();
        assert_eq!(imagesize::blob_size(&png).unwrap().width, 32);
    }

    #[test]
    fn nothing_is_drawn_for_what_is_not_a_plain_picture() {
        assert_eq!(to_png(b"<svg><script/></svg>", 64), None);
        assert_eq!(
            to_png(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>", 64),
            None
        );
        assert_eq!(to_png(LOGO.as_bytes(), 0), None);
        assert_eq!(to_png(LOGO.as_bytes(), 100_000), None);
        // Text needs fonts, which are not loaded: a logo of text alone draws nothing.
        let text = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><text y="9">A</text></svg>"#;
        assert_eq!(to_png(text.as_bytes(), 64), None);
    }
}
