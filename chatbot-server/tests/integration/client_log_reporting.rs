//! Contract test for the JS error bridge that feeds Android client log
//! reporting.

/// JS global errors and unhandled rejections must reach the native reporter
/// (Android app only; the web build has no Logger plugin and stays silent).
#[test]
fn js_global_errors_bridge_to_native_reporter() {
    let chat_js = include_str!("../../../static/chat.js");

    assert!(
        chat_js.contains("window.addEventListener('error'")
            && chat_js.contains("window.addEventListener('unhandledrejection'"),
        "chat.js must hook global error and unhandledrejection events"
    );
    assert!(
        chat_js.contains("'Logger', 'report'"),
        "errors must be forwarded through the Logger.report bridge call"
    );
    assert!(
        chat_js.contains("window.Capacitor.nativePromise"),
        "the bridge call must be Capacitor-gated so desktop browsers never invoke it"
    );
}
