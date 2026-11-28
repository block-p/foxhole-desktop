use gpui::{AssetSource, SharedString};
use std::borrow::Cow;

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let bytes: Option<&'static [u8]> = match path {
            "activity" => Some(include_bytes!("../assets/icons/activity.svg")),
            "refresh" => Some(include_bytes!("../assets/icons/refresh-cw.svg")),
            "power" => Some(include_bytes!("../assets/icons/power.svg")),
            "power-active" => Some(include_bytes!("../assets/icons/power-active.svg")),
            "ping" => Some(include_bytes!("../assets/icons/ping.svg")),
            "logout" => Some(include_bytes!("../assets/icons/log-out.svg")),
            "external" => Some(include_bytes!("../assets/icons/external-link.svg")),
            "wideflags/ar.png" => Some(include_bytes!("../assets/wideflags/ar.png")),
            "wideflags/at.png" => Some(include_bytes!("../assets/wideflags/at.png")),
            "wideflags/au.png" => Some(include_bytes!("../assets/wideflags/au.png")),
            "wideflags/be.png" => Some(include_bytes!("../assets/wideflags/be.png")),
            "wideflags/bg.png" => Some(include_bytes!("../assets/wideflags/bg.png")),
            "wideflags/br.png" => Some(include_bytes!("../assets/wideflags/br.png")),
            "wideflags/ca.png" => Some(include_bytes!("../assets/wideflags/ca.png")),
            "wideflags/cl.png" => Some(include_bytes!("../assets/wideflags/cl.png")),
            "wideflags/co.png" => Some(include_bytes!("../assets/wideflags/co.png")),
            "wideflags/de.png" => Some(include_bytes!("../assets/wideflags/de.png")),
            "wideflags/dk.png" => Some(include_bytes!("../assets/wideflags/dk.png")),
            "wideflags/es.png" => Some(include_bytes!("../assets/wideflags/es.png")),
            "wideflags/fi.png" => Some(include_bytes!("../assets/wideflags/fi.png")),
            "wideflags/fr.png" => Some(include_bytes!("../assets/wideflags/fr.png")),
            "wideflags/gb.png" => Some(include_bytes!("../assets/wideflags/gb.png")),
            "wideflags/gh.png" => Some(include_bytes!("../assets/wideflags/gh.png")),
            "wideflags/ie.png" => Some(include_bytes!("../assets/wideflags/ie.png")),
            "wideflags/ir.png" => Some(include_bytes!("../assets/wideflags/ir.png")),
            "wideflags/it.png" => Some(include_bytes!("../assets/wideflags/it.png")),
            "wideflags/jp.png" => Some(include_bytes!("../assets/wideflags/jp.png")),
            "wideflags/kr.png" => Some(include_bytes!("../assets/wideflags/kr.png")),
            "wideflags/mx.png" => Some(include_bytes!("../assets/wideflags/mx.png")),
            "wideflags/my.png" => Some(include_bytes!("../assets/wideflags/my.png")),
            "wideflags/nl.png" => Some(include_bytes!("../assets/wideflags/nl.png")),
            "wideflags/no.png" => Some(include_bytes!("../assets/wideflags/no.png")),
            "wideflags/nz.png" => Some(include_bytes!("../assets/wideflags/nz.png")),
            "wideflags/pe.png" => Some(include_bytes!("../assets/wideflags/pe.png")),
            "wideflags/ph.png" => Some(include_bytes!("../assets/wideflags/ph.png")),
            "wideflags/pt.png" => Some(include_bytes!("../assets/wideflags/pt.png")),
            "wideflags/se.png" => Some(include_bytes!("../assets/wideflags/se.png")),
            "wideflags/sg.png" => Some(include_bytes!("../assets/wideflags/sg.png")),
            "wideflags/th.png" => Some(include_bytes!("../assets/wideflags/th.png")),
            "wideflags/us.png" => Some(include_bytes!("../assets/wideflags/us.png")),
            "wideflags/za.png" => Some(include_bytes!("../assets/wideflags/za.png")),
            _ => None,
        };
        Ok(bytes.map(Cow::Borrowed))
    }

    fn list(&self, _: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}

pub fn icon(name: &'static str) -> impl gpui::IntoElement {
    icon_sized(name, 16.)
}

pub fn icon_sized(name: &'static str, size: f32) -> impl gpui::IntoElement {
    use gpui::prelude::*;
    let color = if name == "power" { 0x101711 } else { 0xa8ef68 };
    gpui::svg()
        .path(name)
        .size(gpui::px(size))
        .text_color(gpui::rgb(color))
}
