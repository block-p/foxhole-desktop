use crate::flags;
use ksni::{
    Icon, MenuItem, ToolTip,
    menu::{StandardItem, SubMenu},
};
use std::sync::mpsc::Sender;

#[derive(Clone)]
pub enum Action {
    Show,
    SelectRegion(String),
    Disconnect,
    Quit,
}

pub struct Tray {
    pub sender: Sender<Action>,
    pub regions: Vec<(String, String)>,
    pub active: Option<(String, String)>,
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "foxhole-rs".into()
    }
    fn title(&self) -> String {
        "Foxhole".into()
    }
    fn icon_name(&self) -> String {
        match &self.active {
            Some((code, _)) if flags::tray_icon(code).is_some() => "",
            Some(_) => "network-vpn-symbolic",
            None => "network-offline-symbolic",
        }
        .into()
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        self.active
            .as_ref()
            .and_then(|(code, _)| flags::tray_icon(code))
            .into_iter()
            .collect()
    }
    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: "Foxhole".into(),
            description: self
                .active
                .as_ref()
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| "Disconnected".into()),
            ..Default::default()
        }
    }
    fn activate(&mut self, _: i32, _: i32) {
        let _ = self.sender.send(Action::Show);
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        fn item(label: String, action: Action, enabled: bool) -> MenuItem<Tray> {
            let icon_data = match &action {
                Action::SelectRegion(code) => flags::png(code),
                _ => Vec::new(),
            };
            StandardItem {
                label,
                icon_data,
                enabled,
                activate: Box::new(move |tray: &mut Tray| {
                    let _ = tray.sender.send(action.clone());
                }),
                ..Default::default()
            }
            .into()
        }
        vec![
            item("Show Foxhole".into(), Action::Show, true),
            SubMenu {
                label: self
                    .active
                    .as_ref()
                    .map(|(_, name)| format!("{name} · Change location"))
                    .unwrap_or_else(|| "Change location".into()),
                icon_data: self
                    .active
                    .as_ref()
                    .map(|(code, _)| flags::png(code))
                    .unwrap_or_default(),
                enabled: !self.regions.is_empty(),
                submenu: self
                    .regions
                    .iter()
                    .map(|(code, name)| {
                        item(
                            name.clone(),
                            Action::SelectRegion(code.clone()),
                            self.active
                                .as_ref()
                                .is_none_or(|(active, _)| active != code),
                        )
                    })
                    .collect(),
                ..Default::default()
            }
            .into(),
            item(
                "Disconnect".into(),
                Action::Disconnect,
                self.active.is_some(),
            ),
            item("Quit Foxhole".into(), Action::Quit, true),
        ]
    }
}
