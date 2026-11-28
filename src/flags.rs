use gpui::{RenderImage, div, img, prelude::*, px};
use image::{Frame, ImageEncoder, RgbaImage, codecs::png::PngEncoder};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
};

const SIDE: u32 = 32;
const RECORD: usize = 2 + SIDE as usize * SIDE as usize * 4;

struct Flag {
    image: Arc<RenderImage>,
    png: Vec<u8>,
    argb: &'static [u8],
}

static FLAGS: LazyLock<HashMap<&'static str, Flag>> = LazyLock::new(|| {
    include_bytes!("../assets/tray-flags.argb")
        .chunks_exact(RECORD)
        .filter_map(|record| {
            let code = std::str::from_utf8(&record[..2]).ok()?;
            let argb = &record[2..];
            let rgba: Vec<_> = argb
                .chunks_exact(4)
                .flat_map(|p| [p[1], p[2], p[3], p[0]])
                .collect();
            let mut png = Vec::new();
            PngEncoder::new(&mut png)
                .write_image(&rgba, SIDE, SIDE, image::ExtendedColorType::Rgba8)
                .ok()?;
            let mut bgra = rgba;
            for pixel in bgra.chunks_exact_mut(4) {
                pixel.swap(0, 2);
            }
            let frame = Frame::new(RgbaImage::from_raw(SIDE, SIDE, bgra)?);
            Some((
                code,
                Flag {
                    image: Arc::new(RenderImage::new([frame])),
                    png,
                    argb,
                },
            ))
        })
        .collect()
});

pub fn badge(code: &str, size: f32) -> impl IntoElement {
    let badge = div()
        .size(px(size))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center();
    match FLAGS.get(code) {
        Some(flag) => badge.child(img(flag.image.clone()).size(px(size))),
        None => badge.text_size(px(10.)).child(code.to_owned()),
    }
}

#[cfg(target_os = "linux")]
pub fn png(code: &str) -> Vec<u8> {
    FLAGS
        .get(code)
        .map(|flag| flag.png.clone())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
pub fn tray_icon(code: &str) -> Option<ksni::Icon> {
    FLAGS.get(code).map(|flag| ksni::Icon {
        width: SIDE as i32,
        height: SIDE as i32,
        data: flag.argb.to_vec(),
    })
}
