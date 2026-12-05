//! Pictures for a builder whose model can see (`vision`): read from the project and sent in a
//! form every API that takes pictures accepts (PNG or JPEG, within a size every one allows).

use crate::model::{Block, Msg, image_media_type};
use base64::Engine as _;
use craft_anything_evidence::ToolError;
use std::io::Cursor;
use std::path::{Component, Path};

/// The largest picture sent to a model: 5 MB once in base64, the Claude API's limit.
pub const MAX_PICTURE_BYTES: u64 = 3_750_000;
/// The largest file read to make a picture from.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// The most memory one decode may take.
const MAX_DECODE_BYTES: u64 = 512 * 1024 * 1024;
/// Longer sides tried, largest first, when a picture must be made smaller to fit.
const SIDES: [u32; 5] = [2048, 1568, 1024, 768, 512];

/// `bytes` as a picture any API takes: PNG and JPEG within the limit unchanged; GIF and WebP
/// (some servers take only PNG or JPEG) and anything over the limit decoded and written again,
/// scaled down as far as it must be. `Err` says why it can't be shown.
pub fn sendable(bytes: &[u8]) -> Result<(&'static str, Vec<u8>), String> {
    let kind = image_media_type(bytes).ok_or("isn't a PNG, JPEG, GIF or WebP picture inside")?;
    // Decoded even when it's sent as it is: a PNG whose header promised 420x312 pixels and whose
    // data held none (a builder's own zoom script wrote it) was sent, the server refused the request
    // with "invalid PNG image", and as it stayed in the conversation, every request after it.
    let mut reader = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| format!("couldn't be read as a picture: {e}"))?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    reader.limits(limits);
    let picture = reader.decode().map_err(|e| format!("couldn't be read as a picture: {e}"))?;
    if matches!(kind, "image/png" | "image/jpeg") && bytes.len() as u64 <= MAX_PICTURE_BYTES {
        return Ok((kind, bytes.to_vec()));
    }
    for side in SIDES {
        let scaled =
            if picture.width().max(picture.height()) > side { picture.resize(side, side, image::imageops::FilterType::Triangle) } else { picture.clone() };
        let mut png = Vec::new();
        if scaled.write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png).is_ok() && png.len() as u64 <= MAX_PICTURE_BYTES {
            return Ok(("image/png", png));
        }
        // A photo or noisy screenshot is far smaller as a JPEG (its transparency is lost).
        let mut jpeg = Vec::new();
        if image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 85).encode_image(&scaled.to_rgb8()).is_ok() && jpeg.len() as u64 <= MAX_PICTURE_BYTES {
            return Ok(("image/jpeg", jpeg));
        }
    }
    Err("is too large to send even scaled down".into())
}

/// The picture at `rel` in the project folder `root`, for a model to look at.
pub fn read(root: &Path, rel: &str) -> Result<Block, ToolError> {
    let outside = || {
        ToolError::invalid(format!("{rel} is outside the project."))
            .with_remediation("Use a path relative to the project folder, like reference/picture-1.png.")
    };
    let relative = Path::new(rel);
    if relative.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
        return Err(outside());
    }
    let path = root.join(relative);
    let inside = match (std::fs::canonicalize(root), std::fs::canonicalize(&path)) {
        (Ok(r), Ok(p)) => p.starts_with(r),
        (_, Err(e)) => return Err(ToolError::io(path.display(), e)),
        (Err(e), _) => return Err(ToolError::io(root.display(), e)),
    };
    if !inside {
        return Err(outside());
    }
    let size = std::fs::metadata(&path).map_err(|e| ToolError::io(path.display(), e))?.len();
    if size > MAX_FILE_BYTES {
        return Err(ToolError::invalid(format!("{rel} is {:.0} MB, too large to open as a picture.", size as f64 / 1e6))
            .with_remediation("Make a smaller copy with build_command_run and read that."));
    }
    let bytes = std::fs::read(&path).map_err(|e| ToolError::io(path.display(), e))?;
    let (media_type, bytes) = sendable(&bytes)
        .map_err(|why| ToolError::invalid(format!("{rel} {why}.")).with_remediation("Convert it to PNG with build_command_run and read that."))?;
    Ok(Block::Image { name: rel.replace('\\', "/"), media_type: media_type.into(), data: base64::engine::general_purpose::STANDARD.encode(bytes) })
}

/// Make every picture in a kept conversation sendable (one saved before pictures were converted
/// would be refused with every request); one that can't be becomes a line saying so. Returns how
/// many changed.
pub fn make_sendable(history: &mut [Msg]) -> usize {
    let mut changed = 0;
    for b in history.iter_mut().flat_map(|m| m.blocks.iter_mut()) {
        let Block::Image { name: path, media_type, data } = b else { continue };
        // Every picture is decoded, a PNG within the limit too: one that can't be is refused by
        // the server with every request it stays in.
        let fixed = base64::engine::general_purpose::STANDARD.decode(data.as_bytes()).map_err(|e| e.to_string()).and_then(|bytes| sendable(&bytes));
        *b = match fixed {
            Ok((kind, bytes)) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                if kind == media_type.as_str() && encoded == *data {
                    continue;
                }
                Block::Image { name: path.clone(), media_type: kind.into(), data: encoded }
            }
            Err(why) => Block::Text { text: format!("[The picture {path} {why}, so it isn't shown.]") },
        };
        changed += 1;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Speaker;

    fn encoded(picture: &image::DynamicImage, format: image::ImageFormat) -> Vec<u8> {
        let mut out = Vec::new();
        picture.write_to(&mut Cursor::new(&mut out), format).unwrap();
        out
    }

    /// A server behind LiteLLM refused a WebP ("image data URL must use base64 PNG or JPEG"): GIF
    /// and WebP are sent as PNG, PNG and JPEG unchanged.
    #[test]
    fn webp_and_gif_are_sent_as_png_and_png_and_jpeg_as_they_are() {
        let picture = image::DynamicImage::ImageRgba8(image::RgbaImage::from_fn(32, 16, |x, y| image::Rgba([x as u8 * 8, y as u8 * 16, 90, 255])));
        for format in [image::ImageFormat::WebP, image::ImageFormat::Gif] {
            let (kind, bytes) = sendable(&encoded(&picture, format)).unwrap();
            assert_eq!(kind, "image/png", "{format:?}");
            let back = image::load_from_memory(&bytes).unwrap();
            assert_eq!((back.width(), back.height()), (32, 16));
        }
        for (format, kind) in [(image::ImageFormat::Png, "image/png"), (image::ImageFormat::Jpeg, "image/jpeg")] {
            let original = encoded(&image::DynamicImage::ImageRgb8(picture.to_rgb8()), format);
            assert_eq!(sendable(&original).unwrap(), (kind, original.clone()), "{format:?} unchanged");
        }
        assert!(sendable(b"plain text").unwrap_err().contains("isn't a PNG"));
        assert!(sendable(b"\x89PNG\r\n\x1a\nbroken").is_err(), "a PNG that doesn't decode isn't sent: the server refuses the whole request");
    }

    /// A picture over the limit is scaled down until it fits, not refused.
    #[test]
    fn a_picture_over_the_limit_is_scaled_down_to_fit() {
        let mut seed = 7u32;
        let noise = image::RgbImage::from_fn(2600, 2600, |_, _| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let [a, b, c, _] = seed.to_le_bytes();
            image::Rgb([a, b, c])
        });
        let big = encoded(&image::DynamicImage::ImageRgb8(noise), image::ImageFormat::Png);
        assert!(big.len() as u64 > MAX_PICTURE_BYTES);
        let (_, bytes) = sendable(&big).unwrap();
        assert!(bytes.len() as u64 <= MAX_PICTURE_BYTES);
        let back = image::load_from_memory(&bytes).unwrap();
        assert!(back.width() <= 2048 && back.height() <= 2048, "{}×{}", back.width(), back.height());
    }

    /// A conversation kept with a WebP in it would fail every request; loading it converts it.
    #[test]
    fn a_kept_conversations_pictures_are_made_sendable() {
        let picture = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(8, 8, image::Rgba([1, 2, 3, 255])));
        let webp = base64::engine::general_purpose::STANDARD.encode(encoded(&picture, image::ImageFormat::WebP));
        let png = base64::engine::general_purpose::STANDARD.encode(encoded(&picture, image::ImageFormat::Png));
        let image = |path: &str, media_type: &str, data: &str| Block::Image { name: path.into(), media_type: media_type.into(), data: data.into() };
        let mut history = vec![Msg {
            role: Speaker::User,
            blocks: vec![image("a.webp", "image/webp", &webp), image("b.png", "image/png", &png), image("c.webp", "image/webp", "not base64!")],
        }];
        assert_eq!(make_sendable(&mut history), 2);
        assert!(matches!(&history[0].blocks[0], Block::Image { name: path, media_type, .. } if path == "a.webp" && media_type == "image/png"));
        assert_eq!(history[0].blocks[1], image("b.png", "image/png", &png));
        assert!(matches!(&history[0].blocks[2], Block::Text { text } if text.contains("c.webp")));
        assert_eq!(make_sendable(&mut history), 0);
    }

    /// The System 6 builder's zoom script wrote a 65-byte PNG whose header said 420x312 and whose
    /// data held nothing; it was sent as it was, the server refused the request ("invalid PNG
    /// image"), and the run stopped. A PNG that doesn't decode is refused when it's read, with a
    /// way forward, and one already kept in a conversation becomes a line saying so when it loads.
    #[test]
    fn a_png_whose_data_doesnt_decode_is_never_sent() {
        let mut broken = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\xa4\0\0\x01\x38\x08\x02\0\0\0".to_vec();
        broken.extend_from_slice(&crc32fast_free_crc(&broken[12..29]));
        broken.extend_from_slice(b"\0\0\0\x08IDATx\x9c\x03\0\0\0\0\x01\x48\x06\x89\xd2\0\0\0\0IEND\xaeB`\x82");
        assert!(sendable(&broken).unwrap_err().contains("couldn't be read as a picture"));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("z9.png"), &broken).unwrap();
        let err = read(dir.path(), "z9.png").unwrap_err();
        assert!(err.message.contains("z9.png couldn't be read as a picture"), "{err:?}");
        let data = base64::engine::general_purpose::STANDARD.encode(&broken);
        let mut history = vec![Msg { role: Speaker::User, blocks: vec![Block::Image { name: "scratch/z9.png".into(), media_type: "image/png".into(), data }] }];
        assert_eq!(make_sendable(&mut history), 1);
        assert!(matches!(&history[0].blocks[0], Block::Text { text } if text.contains("scratch/z9.png") && text.contains("isn't shown")), "{history:?}");
    }

    /// The CRC-32 of a PNG chunk's type and data, written here so the broken picture above is
    /// broken only in its pixel data.
    fn crc32fast_free_crc(bytes: &[u8]) -> [u8; 4] {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        (!crc).to_be_bytes()
    }
}
