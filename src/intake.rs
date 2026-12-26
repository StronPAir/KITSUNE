//! Explicit, local import preparation. No URLs are visited here. The UI shows
//! the resulting text, and fetch/validation require a separate user action.
use crate::R;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};
use std::io::{Cursor, Read};
use std::path::Path;
#[cfg(windows)]
use windows_sys::Win32::System::{DataExchange::*, Memory::*};

const MAX_FILE: usize = 32 * 1024 * 1024;
#[cfg(any(windows,test))]
const MAX_DIB: usize = 52 * 1024 * 1024;
const MAX_PIXELS: u64 = 12 * 1024 * 1024;
const MAX_SIDE: u32 = 8192;
#[cfg(any(windows,test))]
const CF_UNICODETEXT: u32 = 13;
#[cfg(any(windows,test))]
const CF_DIB: u32 = 8;
#[cfg(any(windows,test))]
const CF_DIBV5: u32 = 17;

fn limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(96 * 1024 * 1024);
    limits
}

fn valid_size(w: u32, h: u32, bytes: u64) -> bool {
    (21..=MAX_SIDE).contains(&w)
        && (21..=MAX_SIDE).contains(&h)
        && u64::from(w) * u64::from(h) <= MAX_PIXELS
        && bytes <= 96 * 1024 * 1024
}

fn checked_text(text: String) -> R<String> {
    if text.len() > MAX_FILE || text.trim().is_empty() || text.contains('\0') {
        return Err("empty, binary or oversized input".into());
    }
    Ok(text)
}

fn utf16(bytes: &[u8], clipboard: bool) -> R<String> {
    if !clipboard && !bytes.len().is_multiple_of(2) {
        return Err("invalid UTF-16".into());
    }
    let mut text = String::new();
    let mut terminated = false;
    let units = bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]));
    for c in char::decode_utf16(units) {
        let c = c?;
        if clipboard && c == '\0' {
            terminated = true;
            break;
        }
        text.push(c);
        if text.len() > MAX_FILE {
            return Err("text too large".into());
        }
    }
    if clipboard && !terminated {
        return Err("missing terminator".into());
    }
    checked_text(text)
}

fn scan(decoder: impl ImageDecoder) -> R<String> {
    let (w, h) = decoder.dimensions();
    if !valid_size(w, h, decoder.total_bytes()) {
        return Err("image dimensions".into());
    }
    let image = DynamicImage::from_decoder(decoder)?;
    detect(image.into_luma8())
}

fn detect(mut gray: image::GrayImage) -> R<String> {
    let (w, h) = gray.dimensions();
    // Bound the detector's per-pixel storage and signed intensity sums.
    if u64::from(w) * u64::from(h) > 8 * 1024 * 1024 {
        let side = w.max(h);
        gray = image::imageops::thumbnail(&gray, w * 2800 / side, h * 2800 / side);
    }
    let mut reader = quircs::Quirc::default();
    let mut result = None;
    for code in reader
        .identify(gray.width() as usize, gray.height() as usize, &gray)
        .flatten()
    {
        let Ok(payload) = code.decode() else { continue };
        let text = checked_text(String::from_utf8(payload.payload)?)?;
        if result.as_ref().is_some_and(|s| s != &text) {
            return Err("multiple QR codes; crop to one".into());
        }
        result = Some(text);
    }
    result.ok_or_else(|| "no readable QR".into())
}

fn file_data(data: Vec<u8>) -> R<String> {
    if data.len() > MAX_FILE {
        return Err("file too large".into());
    }
    if let Ok(format) = image::guess_format(&data) {
        if format == ImageFormat::Bmp && data.len() >= 54 {
            let offset = u32::from_le_bytes(data[10..14].try_into()?) as usize;
            let gray = dib(
                &data[14..],
                Some(offset.checked_sub(14).ok_or("BMP offset")?),
            )?;
            drop(data);
            return detect(gray);
        }
        if !matches!(format, ImageFormat::Png | ImageFormat::Jpeg) {
            return Err("image format".into());
        }
        let mut reader = ImageReader::with_format(Cursor::new(data), format);
        reader.limits(limits());
        return scan(reader.into_decoder()?);
    }
    if let Some(raw) = data.strip_prefix(&[0xff, 0xfe]) {
        return utf16(raw, false);
    }
    checked_text(String::from_utf8(data)?)
}

pub fn from_file(path: &Path) -> R<String> {
    let file = std::fs::File::open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.len() > MAX_FILE as u64 {
        return Err("expected regular file under 32 MiB".into());
    }
    let mut data = Vec::with_capacity(info.len() as usize);
    file.take((MAX_FILE + 1) as u64).read_to_end(&mut data)?;
    file_data(data)
}

// Snapshot the bytes while the clipboard is open. The OS owns the HGLOBAL.
// Release it before decoding text or performing expensive image processing.
#[cfg(windows)]
fn clipboard_bytes() -> R<(u32, Vec<u8>)> {
    struct Open;
    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: constructed once, only after successful OpenClipboard.
            unsafe {
                CloseClipboard();
            }
        }
    }
    // SAFETY: read-only access. The handle is locked for the lifetime of the
    // slice and not used after GlobalUnlock or CloseClipboard.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("clipboard unavailable".into());
        }
        let _open = Open;
        for format in [CF_UNICODETEXT, CF_DIB, CF_DIBV5] {
            if IsClipboardFormatAvailable(format) == 0 {
                continue;
            }
            let handle = GetClipboardData(format);
            if handle.is_null() {
                continue;
            }
            let len = GlobalSize(handle);
            let limit = if format == CF_UNICODETEXT {
                MAX_FILE * 2 + 2
            } else {
                MAX_DIB
            };
            if len == 0 || len > limit {
                return Err("clipboard data size".into());
            }
            let ptr = GlobalLock(handle);
            if ptr.is_null() {
                continue;
            }
            let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), len).to_vec();
            GlobalUnlock(handle);
            return Ok((format, bytes));
        }
    }
    Err("expected copied text or screenshot".into())
}

// Decode only Windows BGR/BGRA screenshots. Reject compressed/palettized
// formats and nonstandard channel masks before allocating the scan buffer.
fn dib(b: &[u8], offset: Option<usize>) -> R<image::GrayImage> {
    if b.len() < 40 {
        return Err("DIB header".into());
    }
    let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let size = word(0) as usize;
    let width = word(4);
    let height = word(8) as i32;
    let h = height.unsigned_abs();
    let pixel = match word(12) {
        0x180001 => 3,
        0x200001 => 4,
        _ => return Err("BGR format".into()),
    };
    if !matches!(size, 40 | 52 | 56 | 108 | 124)
        || size > b.len()
        || !valid_size(width, h, b.len() as u64)
        || word(32) != 0
    {
        return Err("DIB dimensions".into());
    }
    let header = match word(16) {
        0 => size,
        3 if b.len() >= 52
            && pixel == 4
            && word(40) == 0xff0000
            && word(44) == 0xff00
            && word(48) == 0xff =>
        {
            size.max(52)
        }
        _ => return Err("DIB compression".into()),
    };
    let start = offset.unwrap_or(header);
    let stride = (width as usize * pixel).next_multiple_of(4);
    if start < header || start > b.len() || b.len() - start < stride * h as usize {
        return Err("DIB size".into());
    }
    let gray = image::GrayImage::from_fn(width, h, |x, y| {
        let line = if height > 0 { h - y - 1 } else { y };
        let i = start + line as usize * stride + x as usize * pixel;
        image::Luma([
            ((29 * b[i] as u32 + 150 * b[i + 1] as u32 + 77 * b[i + 2] as u32) >> 8) as u8,
        ])
    });
    Ok(gray)
}
#[cfg(any(windows,test))]
fn clipboard_data(format: u32, bytes: Vec<u8>) -> R<String> {
    match format {
        CF_UNICODETEXT => utf16(&bytes, true),
        CF_DIB | CF_DIBV5 if bytes.len() <= MAX_DIB => {
            let gray = dib(&bytes, None)?;
            drop(bytes);
            detect(gray)
        }
        _ => Err("invalid clipboard data".into()),
    }
}

#[cfg(target_os="linux")]
pub fn from_clipboard()->R<String>{
    use std::process::{Command, Stdio};
    for kind in ["text","image/png","image/jpeg"] {
        let mut child=Command::new("/usr/bin/wl-paste").args(["-n","-t",kind])
            .stderr(Stdio::null()).stdout(Stdio::piped()).spawn()?;
        let mut buf=Vec::new();
        child.stdout.take().ok_or("clipboard")?.take(MAX_FILE as u64+1).read_to_end(&mut buf)?;
        if child.wait()?.success() && !buf.is_empty(){return file_data(buf)}
    }
    Err("clipboard".into())
}
#[cfg(windows)]
pub fn from_clipboard() -> R<String> {
    let (format, data) = clipboard_bytes()?;
    clipboard_data(format, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, Luma};
    use qrcode::{Color, QrCode};

    fn qr() -> DynamicImage {
        let code = QrCode::new("KITSUNE demo").unwrap();
        let colors = code.to_colors();
        let side = code.width();
        let size = (side + 8) as u32 * 6;
        let gray = GrayImage::from_fn(size, size, |x, y| {
            let (x, y) = ((x / 6) as usize, (y / 6) as usize);
            let inside = (4..side + 4).contains(&x) && (4..side + 4).contains(&y);
            Luma(
                [if inside && colors[(y - 4) * side + x - 4] == Color::Dark {
                    0
                } else {
                    255
                }],
            )
        });
        DynamicImage::ImageLuma8(gray)
    }
    fn encode(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, fmt).unwrap();
        buf.into_inner()
    }
    #[test]
    fn png_jpeg_and_synthetic_dib() {
        let img = qr();
        for f in [ImageFormat::Png, ImageFormat::Jpeg] {
            assert_eq!(file_data(encode(&img, f)).unwrap(), "KITSUNE demo");
        }
        let bmp = encode(&DynamicImage::ImageRgb8(img.into_rgb8()), ImageFormat::Bmp);
        assert_eq!(file_data(bmp.clone()).unwrap(), "KITSUNE demo");
        assert_eq!(
            clipboard_data(CF_DIB, bmp[14..].to_vec()).unwrap(),
            "KITSUNE demo"
        );
    }
    #[test]
    fn unicode_and_bad_inputs() {
        let utf16 = |text: &str| {
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let data = utf16("Пример\0ignored");
        assert_eq!(clipboard_data(CF_UNICODETEXT, data).unwrap(), "Пример");
        assert!(clipboard_data(CF_UNICODETEXT, utf16("no terminator")).is_err());
        assert_eq!(file_data(utf16("\u{feff}тест")).unwrap(), "тест");
        assert!(file_data(vec![0, 255, 255]).is_err());
        assert!(clipboard_data(CF_DIB, vec![0; 4]).is_err());
        assert!(!valid_size(8192, 8192, 1));
        assert!(!valid_size(20, 640, 1));
        assert!(valid_size(3840, 2160, 3840 * 2160 * 4));
    }
}
