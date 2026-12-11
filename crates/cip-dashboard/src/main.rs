//! Vanta CIP snapshot dashboard (Iced).
//!
//! Desktop replacement for `dashboard/index.html`: loads a twin snapshot
//! written by `cip export` (from a path argument, `dashboard/twin.json`, the
//! file picker, or drag-and-drop) and shows risk metrics, algorithm
//! distribution, and filterable, sortable certificate / service / alert tables.

// Release builds are GUI-subsystem apps on Windows (no console window).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod snapshot;
mod win11;

use std::path::{Path, PathBuf};

use iced::widget::{
    button, column, container, row, rule, scrollable, text, text_input, Column, Row,
};
use iced::{event, window, Color, Element, Event, Fill, Font, Length, Subscription, Task, Theme};

use snapshot::{AlertKey, CertKey, Filter, ServiceKey, Snapshot, Sort, FILTERS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThemeChoice {
    System,
    Light,
    Dark,
}

impl ThemeChoice {
    fn next(self) -> Self {
        match self {
            Self::System => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::System,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => "Theme: System",
            Self::Dark => "Theme: Dark",
            Self::Light => "Theme: Light",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn from_key(key: &str) -> Self {
        match key.trim() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }
}

/// Theme preference file (replaces the page's `localStorage["cip-theme"]`).
fn theme_file() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("vanta-cip").join("dashboard-theme"))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
enum Message {
    OpenDialog,
    Picked(Option<PathBuf>),
    Loaded(String, Result<String, String>),
    FileDropped(PathBuf),
    ToggleTheme,
    Query(String),
    Filter(Filter),
    SortCerts(CertKey),
    SortServices(ServiceKey),
    SortAlerts(AlertKey),
}

struct App {
    snapshot: Option<Snapshot>,
    status: String,
    theme: ThemeChoice,
    query: String,
    filter: Filter,
    cert_sort: Sort<CertKey>,
    service_sort: Sort<ServiceKey>,
    alert_sort: Sort<AlertKey>,
    now: i64,
}

impl Default for App {
    fn default() -> Self {
        Self {
            snapshot: None,
            status: "No snapshot loaded.".into(),
            theme: ThemeChoice::System,
            query: String::new(),
            filter: Filter::All,
            cert_sort: Sort {
                key: CertKey::Risk,
                ascending: false,
            },
            service_sort: Sort {
                key: ServiceKey::Risk,
                ascending: false,
            },
            alert_sort: Sort {
                key: AlertKey::Severity,
                ascending: false,
            },
            now: now_unix(),
        }
    }
}

fn read_file(path: PathBuf) -> Task<Message> {
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    Task::perform(
        async move {
            std::fs::read_to_string(&path)
                .map_err(|e| format!("Failed to read {}: {e}", path.display()))
        },
        move |result| Message::Loaded(name.clone(), result),
    )
}

/// The snapshot to open at start-up: a path argument, else `dashboard/twin.json`
/// in the current directory or the repository (as the served page did).
fn startup_path() -> Option<PathBuf> {
    if let Some(arg) = std::env::args_os().nth(1) {
        return Some(PathBuf::from(arg));
    }
    let candidates = [
        PathBuf::from("dashboard/twin.json"),
        PathBuf::from("twin.json"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dashboard/twin.json"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let mut app = Self::default();
        if let Some(saved) = theme_file().and_then(|p| std::fs::read_to_string(p).ok()) {
            app.theme = ThemeChoice::from_key(&saved);
        }
        let task = startup_path().map_or_else(Task::none, read_file);
        (app, task)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::OpenDialog => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Load CIP snapshot")
                            .add_filter("JSON", &["json"])
                            .pick_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::Picked,
                );
            }
            Message::Picked(None) => {}
            Message::Picked(Some(path)) => return read_file(path),
            Message::FileDropped(path) => return read_file(path),
            Message::Loaded(name, Ok(text)) => match snapshot::parse(&text) {
                Ok(snapshot) => {
                    let generated = snapshot
                        .generated_at
                        .map(|t| format!(" (generated {})", snapshot::format_date(Some(t))))
                        .unwrap_or_default();
                    self.status = format!(
                        "{name}: {} certificate(s), {} service(s){generated}",
                        snapshot.certificates.len(),
                        snapshot.services.len()
                    );
                    self.now = now_unix();
                    self.snapshot = Some(snapshot);
                }
                Err(error) => self.status = format!("Failed to parse JSON: {error}"),
            },
            Message::Loaded(_, Err(error)) => self.status = error,
            Message::ToggleTheme => {
                self.theme = self.theme.next();
                if let Some(path) = theme_file() {
                    if let Some(dir) = path.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    let _ = std::fs::write(path, self.theme.key());
                }
            }
            Message::Query(query) => self.query = query,
            Message::Filter(filter) => self.filter = filter,
            Message::SortCerts(key) => self.cert_sort = self.cert_sort.toggle(key),
            Message::SortServices(key) => self.service_sort = self.service_sort.toggle(key),
            Message::SortAlerts(key) => self.alert_sort = self.alert_sort.toggle(key),
        }
        Task::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        event::listen_with(|event, _status, _window| match event {
            Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
            _ => None,
        })
    }

    fn theme(&self) -> Option<Theme> {
        match self.theme {
            ThemeChoice::System => Some(win11::theme(win11::system_is_dark())),
            ThemeChoice::Light => Some(win11::theme(false)),
            ThemeChoice::Dark => Some(win11::theme(true)),
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let header = row![
            column![
                text("Vanta CIP Snapshot").size(26),
                text(&self.status).size(13)
            ]
            .width(Fill),
            button("Load JSON").on_press(Message::OpenDialog),
            button(self.theme.label())
                .style(button::secondary)
                .on_press(Message::ToggleTheme),
        ]
        .spacing(10)
        .align_y(iced::Center);

        let Some(snap) = &self.snapshot else {
            let empty = container(
                column![
                    text("Drop a JSON snapshot here or click Load JSON."),
                    text("Generate one with: cip export testdata > dashboard/twin.json")
                        .font(Font::MONOSPACE)
                        .size(13),
                ]
                .spacing(8)
                .align_x(iced::Center),
            )
            .center(Fill);
            return container(column![header, empty].spacing(16))
                .padding(20)
                .into();
        };

        let m = snap.metrics();
        let metrics = [
            ("Avg Risk", format!("{:.0}/100", m.average_risk)),
            ("High Risk (>=70)", m.high_risk.to_string()),
            ("Violations", m.violations.to_string()),
            ("PQ Ready", format!("{}/{}", m.pq_ready, m.certificates)),
        ]
        .into_iter()
        .fold(row![].spacing(12), |r, (k, v)| {
            r.push(
                container(column![text(k).size(12), text(v).size(24)].spacing(2))
                    .padding(12)
                    .width(Fill)
                    .style(container::bordered_box),
            )
        });

        let mut body = column![metrics].spacing(14);
        if !snap.certificates.is_empty() {
            let dist =
                snap.distribution()
                    .into_iter()
                    .fold(column![].spacing(2), |c, (label, values)| {
                        c.push(row![
                            text(format!("{label}: ")).font(Font {
                                weight: iced::font::Weight::Bold,
                                ..Font::DEFAULT
                            }),
                            text(values)
                        ])
                    });
            body = body.push(dist);
        }

        let filters = FILTERS
            .iter()
            .fold(row![].spacing(6), |r, &(filter, label)| {
                let b = button(text(label)).on_press(Message::Filter(filter));
                r.push(if self.filter == filter {
                    b.style(button::primary)
                } else {
                    b.style(button::secondary)
                })
            });
        body = body.push(
            row![
                text_input(
                    "Filter by subject, issuer, algorithm, cipher...",
                    &self.query
                )
                .on_input(Message::Query)
                .width(Fill),
                filters
            ]
            .spacing(12)
            .align_y(iced::Center),
        );

        let query = self.query.to_lowercase();
        if !snap.certificates.is_empty() {
            body = body.push(self.cert_table(snap, &query));
        }
        if !snap.services.is_empty() {
            body = body.push(self.service_table(snap, &query));
        }
        if !snap.alerts.is_empty() {
            body = body.push(self.alert_table(snap, &query));
        }

        container(
            column![
                header,
                rule::horizontal(1),
                scrollable(body.padding(iced::Padding::ZERO.right(14))).height(Fill)
            ]
            .spacing(14),
        )
        .padding(20)
        .into()
    }

    fn cert_table<'a>(&'a self, snap: &'a Snapshot, query: &str) -> Element<'a, Message> {
        let mut rows: Vec<_> = snap
            .certificates
            .iter()
            .filter(|c| c.matches(self.filter, query, self.now))
            .collect();
        snapshot::sort_certs(&mut rows, self.cert_sort);
        let s = self.cert_sort;
        let header = header_row(vec![
            (
                format!("Subject{}", s.arrow(CertKey::Subject)),
                3,
                Message::SortCerts(CertKey::Subject),
            ),
            (
                format!("Issuer{}", s.arrow(CertKey::Issuer)),
                3,
                Message::SortCerts(CertKey::Issuer),
            ),
            (
                format!("Key{}", s.arrow(CertKey::Key)),
                2,
                Message::SortCerts(CertKey::Key),
            ),
            (
                format!("Signature{}", s.arrow(CertKey::Signature)),
                2,
                Message::SortCerts(CertKey::Signature),
            ),
            (
                format!("Expires{}", s.arrow(CertKey::Expires)),
                2,
                Message::SortCerts(CertKey::Expires),
            ),
            (
                format!("Risk{}", s.arrow(CertKey::Risk)),
                2,
                Message::SortCerts(CertKey::Risk),
            ),
            (
                format!("Compliance{}", s.arrow(CertKey::Compliance)),
                3,
                Message::SortCerts(CertKey::Compliance),
            ),
        ]);
        let body = rows.iter().map(|c| {
            let key = format!(
                "{}{}",
                c.key_algorithm.as_deref().unwrap_or("-"),
                c.key_bits.map(|b| format!(" ({b}b)")).unwrap_or_default()
            );
            let expired = snapshot::is_expired(c.not_after, self.now);
            let mut expires = column![mono(snapshot::format_date(c.not_after))];
            if let Some(rel) = snapshot::relative_expiry(c.not_after, self.now) {
                expires = expires.push(tag(rel, if expired { Tone::Bad } else { Tone::Ok }));
            }
            Row::new()
                .push(cell(text(&c.subject), 3))
                .push(cell(text(&c.issuer), 3))
                .push(cell(mono(key), 2))
                .push(cell(
                    mono(c.signature_algorithm.clone().unwrap_or_else(|| "-".into())),
                    2,
                ))
                .push(cell(expires, 2))
                .push(cell(risk_cell(c.risk_score), 2))
                .push(cell(compliance_cell(c.compliant, &c.violations), 3))
                .spacing(10)
                .into()
        });
        section(
            "Certificates",
            rows.len(),
            snap.certificates.len(),
            header,
            body,
        )
    }

    fn service_table<'a>(&'a self, snap: &'a Snapshot, query: &str) -> Element<'a, Message> {
        let mut rows: Vec<_> = snap
            .services
            .iter()
            .filter(|s| s.matches(self.filter, query))
            .collect();
        snapshot::sort_services(&mut rows, self.service_sort);
        let s = self.service_sort;
        let header = header_row(vec![
            (
                format!("Endpoint{}", s.arrow(ServiceKey::Endpoint)),
                3,
                Message::SortServices(ServiceKey::Endpoint),
            ),
            (
                format!("Protocol{}", s.arrow(ServiceKey::Protocol)),
                2,
                Message::SortServices(ServiceKey::Protocol),
            ),
            (
                format!("Cipher Suite{}", s.arrow(ServiceKey::Cipher)),
                3,
                Message::SortServices(ServiceKey::Cipher),
            ),
            (
                format!("Risk{}", s.arrow(ServiceKey::Risk)),
                2,
                Message::SortServices(ServiceKey::Risk),
            ),
            (
                format!("Compliance{}", s.arrow(ServiceKey::Compliance)),
                3,
                Message::SortServices(ServiceKey::Compliance),
            ),
        ]);
        let body = rows.iter().map(|svc| {
            Row::new()
                .push(cell(mono(svc.label.clone()), 3))
                .push(cell(
                    mono(svc.protocol_version.clone().unwrap_or_else(|| "-".into())),
                    2,
                ))
                .push(cell(
                    mono(svc.cipher_suite.clone().unwrap_or_else(|| "-".into())),
                    3,
                ))
                .push(cell(risk_cell(svc.risk_score), 2))
                .push(cell(compliance_cell(svc.compliant, &svc.violations), 3))
                .spacing(10)
                .into()
        });
        section(
            "TLS Services",
            rows.len(),
            snap.services.len(),
            header,
            body,
        )
    }

    fn alert_table<'a>(&'a self, snap: &'a Snapshot, query: &str) -> Element<'a, Message> {
        let mut rows: Vec<_> = snap.alerts.iter().filter(|a| a.matches(query)).collect();
        snapshot::sort_alerts(&mut rows, self.alert_sort);
        let s = self.alert_sort;
        let header = header_row(vec![
            (
                format!("Severity{}", s.arrow(AlertKey::Severity)),
                1,
                Message::SortAlerts(AlertKey::Severity),
            ),
            (
                format!("Source{}", s.arrow(AlertKey::Source)),
                1,
                Message::SortAlerts(AlertKey::Source),
            ),
            (
                format!("Message{}", s.arrow(AlertKey::Message)),
                6,
                Message::SortAlerts(AlertKey::Message),
            ),
        ]);
        let body = rows.iter().map(|a| {
            let tone = match a.severity.as_str() {
                "Critical" => Tone::Bad,
                "Warning" => Tone::Warn,
                _ => Tone::Ok,
            };
            Row::new()
                .push(cell(tag(a.severity.clone(), tone), 1))
                .push(cell(mono(a.source.clone()), 1))
                .push(cell(text(&a.message), 6))
                .spacing(10)
                .into()
        });
        section("Alerts", rows.len(), snap.alerts.len(), header, body)
    }
}

#[derive(Debug, Clone, Copy)]
enum Tone {
    Ok,
    Warn,
    Bad,
}

impl Tone {
    fn color(self) -> Color {
        match self {
            Self::Ok => Color::from_rgb8(0x2E, 0xA0, 0x43),
            Self::Warn => Color::from_rgb8(0xD9, 0x8E, 0x04),
            Self::Bad => Color::from_rgb8(0xD1, 0x24, 0x2F),
        }
    }
}

fn risk_tone(score: Option<f64>) -> Option<Tone> {
    score.map(|s| {
        if s >= 70.0 {
            Tone::Bad
        } else if s >= 30.0 {
            Tone::Warn
        } else {
            Tone::Ok
        }
    })
}

fn mono<'a>(value: String) -> Element<'a, Message> {
    // Algorithm names are long single words: allow breaking inside them.
    text(value)
        .font(Font::MONOSPACE)
        .size(13)
        .wrapping(text::Wrapping::WordOrGlyph)
        .into()
}

fn tag<'a>(label: String, tone: Tone) -> Element<'a, Message> {
    let color = tone.color();
    container(text(label).size(12).color(color))
        .padding([1, 6])
        .style(move |_: &Theme| container::Style {
            background: Some(Color { a: 0.15, ..color }.into()),
            border: iced::Border {
                color,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

fn risk_cell<'a>(score: Option<f64>) -> Element<'a, Message> {
    let pct = score.map_or(0.0, |s| s.clamp(0.0, 100.0)) as f32;
    let color = risk_tone(score).map_or(Color::from_rgb(0.5, 0.5, 0.5), Tone::color);
    let meter = row![
        container(text(""))
            .width(Length::FillPortion((pct.round() as u16).max(1)))
            .height(6)
            .style(move |_: &Theme| container::Style {
                background: Some(color.into()),
                ..container::Style::default()
            }),
        container(text(""))
            .width(Length::FillPortion((100 - pct.round() as u16).max(1)))
            .height(6),
    ]
    .width(60);
    let label = score.map_or_else(|| "-".to_string(), |s| format!("{:.0}/100", s.round()));
    row![
        container(meter).style(|theme: &Theme| container::Style {
            background: Some(theme.extended_palette().background.weak.color.into()),
            ..container::Style::default()
        }),
        mono(label)
    ]
    .spacing(6)
    .align_y(iced::Center)
    .into()
}

fn compliance_cell<'a>(compliant: bool, violations: &'a [String]) -> Element<'a, Message> {
    let mut col = column![tag(
        if compliant { "compliant" } else { "violation" }.to_string(),
        if compliant { Tone::Ok } else { Tone::Bad }
    )]
    .spacing(3);
    for v in violations {
        col = col.push(text(format!("• {v}")).size(12));
    }
    col.into()
}

fn cell<'a>(content: impl Into<Element<'a, Message>>, portion: u16) -> Element<'a, Message> {
    container(content)
        .width(Length::FillPortion(portion))
        .clip(true)
        .into()
}

fn header_row<'a>(columns: Vec<(String, u16, Message)>) -> Element<'a, Message> {
    columns
        .into_iter()
        .fold(Row::new().spacing(10), |r, (label, portion, message)| {
            r.push(
                button(text(label).size(13))
                    .style(button::text)
                    .padding(0)
                    .on_press(message)
                    .width(Length::FillPortion(portion)),
            )
        })
        .into()
}

fn section<'a>(
    title: &'a str,
    shown: usize,
    total: usize,
    header: Element<'a, Message>,
    rows: impl Iterator<Item = Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut list = Column::new().spacing(0);
    for row in rows {
        list = list
            .push(container(row).padding([8, 0]))
            .push(rule::horizontal(1));
    }
    container(
        column![
            row![
                text(title).size(20),
                text(format!("{shown} of {total}")).size(13)
            ]
            .spacing(10)
            .align_y(iced::Center),
            header,
            rule::horizontal(1),
            list,
        ]
        .spacing(8),
    )
    .padding(12)
    .style(container::bordered_box)
    .into()
}

fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title("Vanta CIP Snapshot")
        .theme(App::theme)
        .default_font(win11::FONT)
        .subscription(App::subscription)
        .window_size((1200.0, 820.0))
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loading_sets_status_and_bad_json_reports_error() {
        let mut app = App::default();
        let sample = include_str!("../../../dashboard/twin.json").to_string();
        let _ = app.update(Message::Loaded("twin.json".into(), Ok(sample)));
        assert!(app.snapshot.is_some());
        assert!(app
            .status
            .starts_with("twin.json: 2 certificate(s), 0 service(s) (generated "));
        let _ = app.update(Message::Loaded("bad.json".into(), Ok("{not json".into())));
        assert!(app.status.starts_with("Failed to parse JSON"));
        // A failed load keeps the previously loaded snapshot on screen.
        assert!(app.snapshot.is_some());
    }

    #[test]
    fn sort_and_filter_messages_update_state() {
        let mut app = App::default();
        let _ = app.update(Message::SortCerts(CertKey::Risk));
        assert!(app.cert_sort.ascending);
        let _ = app.update(Message::SortAlerts(AlertKey::Source));
        assert_eq!(
            app.alert_sort,
            Sort {
                key: AlertKey::Source,
                ascending: false
            }
        );
        let _ = app.update(Message::Filter(Filter::Expired));
        assert_eq!(app.filter, Filter::Expired);
    }

    #[test]
    fn theme_keys_round_trip() {
        for choice in [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark] {
            assert_eq!(ThemeChoice::from_key(choice.key()), choice);
        }
        assert_eq!(
            risk_tone(Some(75.0)).map(Tone::color),
            Some(Tone::Bad.color())
        );
        assert!(risk_tone(None).is_none());
    }
}
