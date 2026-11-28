//! Structural wiring for the web side of the Android server-selection entry.
//!
//! These are source-structure checks only, not runtime or pixel assertions:
//! they verify the entry sits in the existing settings/login controls,
//! stays hidden in normal browsers, and dispatches through the Capacitor
//! bridge. Visual appearance still needs on-device review.

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

const CHAT_HTML: &str = include_str!("../../../static/templates/chat.html");
const LOGIN_HTML: &str = include_str!("../../../static/templates/login.html");
const NATIVE_BRIDGE_JS: &str = include_str!("../../../static/native-bridge.js");
const LOGIN_JS: &str = include_str!("../../../static/login.js");
const CHAT_JS: &str = include_str!("../../../static/chat.js");

/// Fixed-size window around a marker; isolates the relevant element without
/// scanning the whole file (a global `contains` would match unrelated code).
fn window_around<'a>(hay: &'a str, needle: &str, before: usize, after: usize) -> &'a str {
    let pos = hay
        .find(needle)
        .unwrap_or_else(|| panic!("marker missing: {needle}"));
    let start = pos.saturating_sub(before);
    let end = (pos + needle.len() + after).min(hay.len());
    &hay[start..end]
}

/// Enclosing `<...>` tag for `id="..."`; verifies the element's own classes
/// and inline hiding rather than any same-string elsewhere.
fn element_tag_for_id<'a>(html: &'a str, id: &str) -> &'a str {
    let needle = format!("id=\"{id}\"");
    let pos = html
        .find(&needle)
        .unwrap_or_else(|| panic!("element missing: {id}"));
    let tag_start = html[..pos].rfind('<').expect("tag start");
    let rest = &html[pos..];
    let tag_end = rest.find('>').expect("tag end");
    &html[tag_start..pos + tag_end + 1]
}

/// Section between two markers (e.g. navbar or settings panel region).
fn section_between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let s = html.find(start).unwrap_or_else(|| panic!("section start: {start}"));
    let e = html[s..].find(end).unwrap_or_else(|| panic!("section end: {end}"));
    &html[s..s + e + end.len()]
}

fn assert_js_parses(name: &str, src: &str) {
    let allocator = Allocator::default();
    let source_type = SourceType::default().with_module(false).with_jsx(false);
    let ret = Parser::new(&allocator, src, source_type).parse();
    let errors: Vec<String> = ret.diagnostics.errors().map(ToString::to_string).collect();
    assert!(
        errors.is_empty(),
        "{name} must parse via the existing oxc harness:\n{}",
        errors.join("\n")
    );
}

#[test]
fn no_floating_gear_overlaps_web_content() {
    // Navbar keeps only its two existing controls; the brand stays absolute-
    // centered per style.css (321-352) with controls at z-index 10 above it.
    let nav = section_between(CHAT_HTML, "<nav", "</nav>");
    assert!(
        !nav.contains("native-server-settings"),
        "chat navbar must not gain a third icon; Server lives in the settings panel"
    );
    assert!(
        nav.contains("settings-toggle") && nav.contains("reload-ui"),
        "navbar keeps its existing gear + reload controls"
    );
    // Settings-panel card carries its own hiding; no floating positioning.
    let card_tag = element_tag_for_id(CHAT_HTML, "native-server-card");
    assert!(
        card_tag.contains("display: none") || card_tag.contains("display:none"),
        "settings Server card wires hidden-by-default in its own tag"
    );
    for snippet in [card_tag, element_tag_for_id(LOGIN_HTML, "native-server-settings-wrap")] {
        assert!(
            !snippet.contains("position: absolute") && !snippet.contains("position:fixed"),
            "Server entry wires in-flow layout, not a floating overlay"
        );
    }
}

#[test]
fn native_server_entry_lives_in_web_layout_and_stays_hidden_in_browsers() {
    assert_js_parses("static/native-bridge.js", NATIVE_BRIDGE_JS);
    assert_js_parses("static/login.js", LOGIN_JS);
    assert_js_parses("static/chat.js", CHAT_JS);

    // Chat entry sits inside the existing settings panel with the panel's
    // own card/button classes.
    let collapse = section_between(CHAT_HTML, "settingsCollapse", "chat-area");
    assert!(
        collapse.contains("native-server-card") && collapse.contains("native-server-settings"),
        "chat Server entry wires inside the existing settings panel"
    );
    let card_tag = element_tag_for_id(CHAT_HTML, "native-server-card");
    assert!(
        card_tag.contains("card"),
        "chat Server entry reuses the settings card container"
    );
    let chat_btn = element_tag_for_id(CHAT_HTML, "native-server-settings");
    assert!(
        chat_btn.contains("btn-outline-secondary"),
        "chat Server button wires the panel's outline-button class"
    );
    // Login entry stays in its card with a hidden wrapper (no extra spacing
    // in browsers).
    let login_wrap = element_tag_for_id(LOGIN_HTML, "native-server-settings-wrap");
    assert!(
        login_wrap.contains("display: none") || login_wrap.contains("display:none"),
        "login Server wrap wires hidden-by-default"
    );
    let login_btn = element_tag_for_id(LOGIN_HTML, "native-server-settings");
    assert!(
        login_btn.contains("btn-outline-secondary"),
        "login Server button wires the card's outline-button class"
    );

    // Reveal runs only on the native platform; dispatch goes through the
    // bridge's ServerSettings opener. Windows isolate each page's wiring.
    for (name, src) in [("login.js", LOGIN_JS), ("chat.js", CHAT_JS)] {
        let wiring = window_around(src, "native-server-settings", 600, 600);
        let gate = wiring.find("isNativePlatform").unwrap_or_else(|| {
            panic!("{name} wiring must gate the reveal on the native platform")
        });
        let reveal = wiring.find("style.display").unwrap_or_else(|| {
            panic!("{name} wiring must reveal the hidden entry")
        });
        assert!(
            gate < reveal,
            "{name} wiring must check the native platform before revealing"
        );
        assert!(
            wiring.contains("openServerSettings") && wiring.contains("ServerSettings"),
            "{name} wiring must dispatch through the ServerSettings bridge opener"
        );
        assert!(
            wiring.contains("addEventListener"),
            "{name} wiring must attach a click dispatch, not navigate"
        );
    }
    let bridge_wiring = window_around(NATIVE_BRIDGE_JS, "openServerSettings", 200, 200);
    assert!(
        bridge_wiring.contains("ServerSettings") && bridge_wiring.contains("open"),
        "bridge opener wires the ServerSettings open dispatch"
    );
}
