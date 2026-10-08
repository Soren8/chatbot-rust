use agent_runner::tools::files::{grep_files, list_dir, read_file, view_image};
use base64::Engine;
use image::GenericImageView;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn read_file_honors_offset_and_limit() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("lines.txt"), "one\ntwo\nthree\nfour\n").unwrap();
    let result = read_file(
        json!({"path":"lines.txt", "offset":2, "limit":2}),
        dir.path(),
        dir.path(),
    )
    .await;
    assert!(result.success);
    assert!(result.model.contains("2\ttwo"));
    assert!(result.model.contains("3\tthree"));
    assert!(!result.model.contains("4\tfour"));
}

#[tokio::test]
async fn binary_files_are_detected() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("binary.bin"), b"abc\0def").unwrap();
    let result = read_file(json!({"path":"binary.bin"}), dir.path(), dir.path()).await;
    assert!(result.model.contains("binary file"));
    assert!(result.model.contains("7 bytes"));
}

#[tokio::test]
async fn list_dir_respects_depth_and_skips_git() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join("a/b/c/file"), "x").unwrap();
    let result = list_dir(json!({"path":".", "depth":2}), dir.path(), dir.path()).await;
    assert!(result.success);
    assert!(result.model.contains("a"));
    assert!(!result.model.contains(".git"));
    assert!(!result.model.contains("file"));
}

#[tokio::test]
async fn grep_finds_matches() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("match.txt"), "alpha\nbeta needle\n").unwrap();
    let result = grep_files(json!({"pattern":"needle"}), dir.path(), dir.path()).await;
    assert!(result.success, "{}", result.model);
    assert!(
        result.model.contains("match.txt:2:beta needle"),
        "{}",
        result.model
    );
}

#[tokio::test]
async fn view_image_returns_png_data() {
    let dir = tempdir().unwrap();
    let image = image::RgbImage::from_pixel(1, 1, image::Rgb([1, 2, 3]));
    image
        .save(dir.path().join("pixel.png"))
        .expect("save generated image");
    let bytes = fs::read(dir.path().join("pixel.png")).unwrap();

    let result = view_image(json!({"path":"pixel.png"}), dir.path(), dir.path()).await;

    assert!(result.success, "{}", result.model);
    assert_eq!(result.item["mime"], "image/png");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(result.item["data"].as_str().unwrap())
            .unwrap(),
        bytes
    );
    assert_eq!(result.model, format!("image pixel.png (image/png, {} bytes)", bytes.len()));
}

#[tokio::test]
async fn view_image_rejects_text_files() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("text.txt"), "not an image").unwrap();
    let result = view_image(json!({"path":"text.txt"}), dir.path(), dir.path()).await;
    assert!(!result.success);
    assert!(result.model.contains("not a supported image (png, jpeg, gif, webp)"));
}

#[tokio::test]
async fn view_image_resizes_large_dimensions() {
    let dir = tempdir().unwrap();
    let image = image::RgbImage::from_pixel(3000, 1500, image::Rgb([12, 34, 56]));
    image
        .save(dir.path().join("large.png"))
        .expect("save generated image");

    let result = view_image(json!({"path":"large.png"}), dir.path(), dir.path()).await;

    assert!(result.success, "{}", result.model);
    assert_eq!(result.item["resized"], true);
    assert_eq!(result.item["width"], 3000);
    assert_eq!(result.item["height"], 1500);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(result.item["data"].as_str().unwrap())
        .unwrap();
    let resized = image::load_from_memory(&bytes).unwrap();
    assert_eq!(resized.dimensions(), (2048, 1024));
}

#[tokio::test]
async fn view_image_rejects_input_over_20_mib() {
    let dir = tempdir().unwrap();
    let bytes = vec![0; 20 * 1024 * 1024 + 1];
    fs::write(dir.path().join("large.png"), bytes).unwrap();
    let result = view_image(json!({"path":"large.png"}), dir.path(), dir.path()).await;
    assert!(!result.success);
    assert!(result.model.contains("20 MiB"));
}

#[tokio::test]
async fn view_image_rejects_paths_outside_workspace() {
    let dir = tempdir().unwrap();
    let result = view_image(json!({"path":"../outside.png"}), dir.path(), dir.path()).await;
    assert!(!result.success);
    assert!(result.model.contains("path outside workspace"));
}

#[tokio::test]
async fn path_escape_is_rejected() {
    let dir = tempdir().unwrap();
    let result = read_file(json!({"path":"../outside"}), dir.path(), dir.path()).await;
    assert!(!result.success);
    assert!(result.model.contains("path outside workspace"));
}
