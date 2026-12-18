//! Windows 11 look, taken from design-lab-iced ("Windows 11" / Mica preset):
//! neutral grey surfaces (0x202020 dark, 0xf3f3f3 light), hairline borders,
//! 8px corners and a teal-blue accent.
#![allow(dead_code)]

use iced::theme::Palette;
use iced::{Color, Font, Theme};

pub const ACCENT: Color = Color::from_rgb(
    0x1b as f32 / 255.0,
    0x6a as f32 / 255.0,
    0x82 as f32 / 255.0,
);
/// Corner radius of Windows 11 controls and cards.
pub const RADIUS: f32 = 8.0;
/// Windows 11 UI font; iced falls back to its default if it is missing.
pub const FONT: Font = Font::with_name("Segoe UI Variable");

fn rgb(hex: u32) -> Color {
    Color::from_rgb8((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub fn theme(dark: bool) -> Theme {
    if dark {
        Theme::custom(
            "Windows 11 Dark".to_string(),
            Palette {
                background: rgb(0x202020),
                text: rgb(0xffffff),
                primary: ACCENT,
                success: rgb(0x6ccb5f),
                warning: rgb(0xfce100),
                danger: rgb(0xff99a4),
            },
        )
    } else {
        Theme::custom(
            "Windows 11 Light".to_string(),
            Palette {
                background: rgb(0xf3f3f3),
                text: rgb(0x1a1a1a),
                primary: ACCENT,
                success: rgb(0x0f7b0f),
                warning: rgb(0x9d5d00),
                danger: rgb(0xc42b1c),
            },
        )
    }
}

/// Whether Windows is set to dark app mode (registry `AppsUseLightTheme`).
/// Defaults to dark if it cannot be read (or on non-Windows platforms).
#[cfg(windows)]
pub fn system_is_dark() -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "/v",
            "AppsUseLightTheme",
        ])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| !s.trim_end().ends_with("0x1"))
        .unwrap_or(true)
}

#[cfg(not(windows))]
pub fn system_is_dark() -> bool {
    true
}
