use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroize;

use crate::config::{self as app_config, HotkeyConfig};
use crate::session::{
    self, ChangeMasterError, InitialState, Session, MIN_MASTER_PASSWORD_LEN,
};
use crate::storage::{self, EncryptedVault, LegacyVerifierVault};

const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
const MAX_LOGIN_ATTEMPTS: u32 = 5;

pub fn run() -> Result<(), eframe::Error> {
    storage::cleanup_stale_tmp();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([640.0, 480.0])
            .with_resizable(true),
        ..Default::default()
    };
    eframe::run_native(
        "Password Manager",
        options,
        Box::new(|cc| {
            setup_style(&cc.egui_ctx);
            Box::new(App::new())
        }),
    )
}

/// Quick-pick mode: shown by `passwort-manager --picker` when the
/// auto-type daemon fires the global hotkey. Lists vault entries
/// (sorted by relevance to the active window's title), lets the user
/// type to filter / arrow keys to move / Enter to pick / Esc to cancel.
/// Prints the chosen entry name to stdout and exits.
pub fn run_picker(
    target_title: Option<String>,
    entries: Vec<crate::ipc::EntryRef>,
    unlock_mode: bool,
    note: Option<String>,
) -> Result<(), eframe::Error> {
    eprintln!("[picker] starting, target={:?}", target_title);
    eprintln!(
        "[picker] DISPLAY={:?} XDG_SESSION_TYPE={:?}",
        std::env::var_os("DISPLAY"),
        std::env::var_os("XDG_SESSION_TYPE")
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([460.0, 360.0])
            .with_resizable(false)
            .with_decorations(true)
            .with_always_on_top()
            .with_title("Password Manager — Pick"),
        centered: true,
        ..Default::default()
    };
    let result = eframe::run_native(
        "Password Manager — Pick",
        options,
        Box::new(move |cc| {
            setup_style(&cc.egui_ctx);
            eprintln!("[picker] creator callback invoked, building PickerApp");
            Box::new(picker::PickerApp::new(
                target_title,
                entries,
                unlock_mode,
                note,
            ))
        }),
    );
    eprintln!("[picker] eframe::run_native returned: {:?}", result.as_ref().err());
    result
}

/// Quick-save mode: shown by `passwort-manager --quick-save` when the
/// auto-type daemon's save hotkey fires. Small dialog with name (pre-filled
/// from the active window's title), username, and password fields.
/// Calls the daemon's Save RPC and exits.
pub fn run_quick_save(
    target_title: Option<String>,
    locked: bool,
) -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([440.0, 360.0])
            .with_min_inner_size([380.0, 280.0])
            .with_resizable(true)
            .with_decorations(true)
            .with_always_on_top()
            .with_title("Save credential"),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Save credential",
        options,
        Box::new(move |cc| {
            setup_style(&cc.egui_ctx);
            Box::new(quick_save::QuickSaveApp::new(target_title, locked))
        }),
    )
}

mod quick_save {
    use super::{COLOR_ACCENT, COLOR_ERROR, COLOR_MUTED};
    use eframe::egui;
    use zeroize::Zeroize;

    /// The quick-save dialog no longer talks to the daemon. It collects
    /// the form (name/username/password, plus a master password in
    /// `--locked` mode) and emits the user's intent as a single line of
    /// JSON on stdout for `passwort-autotype` (the single approved
    /// client) to act on. So quick-save has no client identity and
    /// needs no approval.
    pub struct QuickSaveApp {
        name: String,
        username: String,
        password: String,
        show_password: bool,
        /// Validation messages only (e.g. "Name required"). Daemon
        /// outcomes are reported by autotype after this process exits.
        message: Option<String>,
        /// Determined at launch by autotype checking the daemon's
        /// Status — show the inline unlock UI when true.
        locked: bool,
        master: String,
    }

    impl QuickSaveApp {
        pub fn new(target_title: Option<String>, locked: bool) -> Self {
            Self {
                name: target_title
                    .map(|t| sanitize_title(&t))
                    .unwrap_or_default(),
                username: String::new(),
                password: String::new(),
                show_password: false,
                message: None,
                locked,
                master: String::new(),
            }
        }

        /// Print the user's intent as one JSON line on stdout and exit.
        /// autotype reads it and performs the actual daemon op with its
        /// own approved token. Caller has already validated the inputs.
        fn emit_and_exit(&mut self, action: &str, include_master: bool) -> ! {
            let mut obj = serde_json::Map::new();
            obj.insert("action".into(), action.into());
            obj.insert("name".into(), self.name.clone().into());
            obj.insert("username".into(), self.username.clone().into());
            obj.insert("password".into(), self.password.clone().into());
            if include_master {
                obj.insert("master".into(), self.master.clone().into());
            }
            println!(
                "{}",
                serde_json::to_string(&serde_json::Value::Object(obj))
                    .unwrap_or_else(|_| "{\"action\":\"cancel\"}".into())
            );
            self.password.zeroize();
            self.username.zeroize();
            self.master.zeroize();
            std::process::exit(0);
        }

        fn locked_ui(&mut self, ui: &mut egui::Ui) {
            ui.colored_label(
                COLOR_MUTED,
                "Save credential for the active app (vault is locked).",
            );
            ui.add_space(8.0);

            // Full credential form, same as the unlocked dialog. Without
            // this the user has nowhere to type the account password
            // they're saving — only the master would be entered.
            ui.label("Name");
            ui.add(
                egui::TextEdit::singleline(&mut self.name)
                    .desired_width(f32::INFINITY)
                    .margin(egui::vec2(8.0, 6.0)),
            );
            ui.add_space(6.0);

            ui.label("Username");
            ui.add(
                egui::TextEdit::singleline(&mut self.username)
                    .desired_width(f32::INFINITY)
                    .margin(egui::vec2(8.0, 6.0)),
            );
            ui.add_space(6.0);

            ui.label("Password");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(ui.available_width() - 70.0)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.checkbox(&mut self.show_password, "show");
            });
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label("Master password (to unlock the vault)");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.master)
                    .password(true)
                    .desired_width(f32::INFINITY)
                    .margin(egui::vec2(8.0, 6.0)),
            );
            // No auto-focus on master: the user usually needs to fill
            // the credential password (above) first; Tab moves between
            // fields. Pressing Enter inside master still triggers
            // "Unlock & Save".
            let mut do_unlock = resp.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Unlock & Save").strong(),
                        )
                        .fill(COLOR_ACCENT)
                        .min_size(egui::vec2(130.0, 28.0)),
                    )
                    .clicked()
                {
                    do_unlock = true;
                }
                if ui
                    .add_sized(
                        egui::vec2(170.0, 28.0),
                        egui::Button::new("Save without unlocking"),
                    )
                    .on_hover_text(
                        "Stash sealed; review at the next GUI unlock",
                    )
                    .clicked()
                {
                    if self.name.trim().is_empty() {
                        self.message = Some("Name required.".into());
                    } else if self.password.is_empty() {
                        self.message = Some("Password required.".into());
                    } else {
                        self.emit_and_exit("stash", false);
                    }
                }
                if ui
                    .add_sized(
                        egui::vec2(80.0, 28.0),
                        egui::Button::new("Cancel"),
                    )
                    .clicked()
                {
                    std::process::exit(1);
                }
            });
            if do_unlock {
                if self.master.is_empty() {
                    self.message = Some("Master password required.".into());
                } else if self.name.trim().is_empty() {
                    self.message = Some("Name required.".into());
                } else if self.password.is_empty() {
                    self.message = Some("Password required.".into());
                } else {
                    self.emit_and_exit("unlock_save", true);
                }
            }
            if let Some(msg) = &self.message {
                ui.add_space(8.0);
                ui.colored_label(COLOR_ERROR, msg.as_str());
            }
        }
    }

    impl Drop for QuickSaveApp {
        fn drop(&mut self) {
            self.username.zeroize();
            self.password.zeroize();
            self.master.zeroize();
        }
    }

    impl eframe::App for QuickSaveApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                std::process::exit(1);
            }

            egui::CentralPanel::default().show(ctx, |ui| {
              egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                if self.locked {
                    self.locked_ui(ui);
                    return;
                }
                ui.colored_label(COLOR_MUTED, "Save credential for the active app");
                ui.add_space(8.0);

                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.name)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(6.0);

                ui.label("Username");
                ui.add(
                    egui::TextEdit::singleline(&mut self.username)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(6.0);

                ui.label("Password");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password)
                            .password(!self.show_password)
                            .desired_width(ui.available_width() - 70.0)
                            .margin(egui::vec2(8.0, 6.0)),
                    );
                    ui.checkbox(&mut self.show_password, "show");
                });
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    let save_btn = egui::Button::new(
                        egui::RichText::new("Save").strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(100.0, 28.0));
                    let save_clicked = ui.add(save_btn).clicked()
                        || ctx.input(|i| i.key_pressed(egui::Key::Enter));
                    if save_clicked {
                        if self.name.trim().is_empty() {
                            self.message = Some("Name required.".into());
                        } else if self.password.is_empty() {
                            self.message = Some("Password required.".into());
                        } else {
                            self.emit_and_exit("save", false);
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        std::process::exit(1);
                    }
                });

                if let Some(msg) = &self.message {
                    ui.add_space(8.0);
                    ui.colored_label(COLOR_ERROR, msg.as_str());
                }
              });
            });
        }
    }

    /// Trim common window-title noise: " — Mozilla Firefox", " - Chromium",
    /// " — Login", trailing parens, and so on. Keeps the meaningful name
    /// the user is most likely to want for the entry.
    fn sanitize_title(t: &str) -> String {
        let lower_strip = [
            " - mozilla firefox",
            " — mozilla firefox",
            " - google chrome",
            " — google chrome",
            " - chromium",
            " — chromium",
            " - brave",
            " — brave",
            " - microsoft edge",
            " — microsoft edge",
            " - sign in",
            " — sign in",
            " - login",
            " — login",
            " - log in",
            " — log in",
        ];
        let mut s = t.trim().to_string();
        loop {
            let lower = s.to_lowercase();
            let mut shortened = false;
            for suffix in &lower_strip {
                if lower.ends_with(suffix) {
                    s.truncate(s.len() - suffix.len());
                    shortened = true;
                    break;
                }
            }
            if !shortened {
                break;
            }
        }
        s.trim().to_string()
    }
}

mod picker {
    use super::{COLOR_ACCENT, COLOR_ERROR, COLOR_MUTED};
    use crate::ipc::EntryRef;
    use eframe::egui;
    use zeroize::Zeroize;

    /// The picker no longer talks to the daemon. `passwort-autotype`
    /// (the single approved client) fetches the entries and, when the
    /// vault is locked, drives the unlock — handing this window only
    /// what it needs (entries via stdin, or unlock mode) and reading
    /// back the user's choice / typed master password on stdout. So the
    /// picker has no client identity and needs no approval.
    pub struct PickerApp {
        entries: Vec<EntryRef>,
        filter: String,
        selected: usize,
        target_title: Option<String>,
        first_frame: bool,
        /// Unlock mode: show only a master-password prompt and print
        /// the entered password to stdout for autotype to act on.
        unlock_mode: bool,
        master: String,
        /// Optional message (e.g. "Wrong master password.") autotype
        /// passes in to show above the prompt on a retry.
        note: Option<String>,
    }

    impl PickerApp {
        pub fn new(
            target_title: Option<String>,
            entries: Vec<EntryRef>,
            unlock_mode: bool,
            note: Option<String>,
        ) -> Self {
            eprintln!(
                "[picker] built: {} entries, unlock_mode={}",
                entries.len(),
                unlock_mode
            );
            Self {
                entries,
                filter: String::new(),
                selected: 0,
                target_title,
                first_frame: true,
                unlock_mode,
                master: String::new(),
                note,
            }
        }

        fn unlock_panel(&mut self, ui: &mut egui::Ui) {
            ui.colored_label(COLOR_MUTED, "The vault is locked.");
            if let Some(n) = &self.note {
                ui.add_space(4.0);
                ui.colored_label(COLOR_ERROR, n.as_str());
            }
            ui.add_space(6.0);
            ui.label("Master password");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.master)
                    .password(true)
                    .desired_width(f32::INFINITY)
                    .margin(egui::vec2(8.0, 6.0)),
            );
            if !resp.has_focus() {
                resp.request_focus();
            }
            let mut go = resp.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Unlock").strong(),
                        )
                        .fill(COLOR_ACCENT)
                        .min_size(egui::vec2(100.0, 28.0)),
                    )
                    .clicked()
                {
                    go = true;
                }
                if ui
                    .add_sized(
                        egui::vec2(80.0, 28.0),
                        egui::Button::new("Cancel"),
                    )
                    .clicked()
                {
                    std::process::exit(1);
                }
            });
            if go && !self.master.is_empty() {
                // Hand the master password back to autotype (the only
                // approved client); it performs the actual Unlock.
                println!("{}", self.master);
                self.master.zeroize();
                std::process::exit(0);
            }
        }

        fn filtered(&self) -> Vec<&EntryRef> {
            if self.filter.is_empty() {
                return self.entries.iter().collect();
            }
            let f = self.filter.to_lowercase();
            self.entries
                .iter()
                .filter(|e| {
                    e.name.to_lowercase().contains(&f)
                        || e.username.to_lowercase().contains(&f)
                })
                .collect()
        }
    }

    impl Drop for PickerApp {
        fn drop(&mut self) {
            self.master.zeroize();
        }
    }

    impl eframe::App for PickerApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            if self.first_frame {
                self.first_frame = false;
                eprintln!("[picker] first frame — window should now be visible");
            }

            if self.unlock_mode {
                // Esc cancels.
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    std::process::exit(1);
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    if let Some(t) = &self.target_title {
                        ui.colored_label(COLOR_MUTED, format!("→ {}", t));
                        ui.add_space(4.0);
                    }
                    self.unlock_panel(ui);
                });
                return;
            }
            // Compute filtered names + selection once per frame so the
            // borrow-checker doesn't complain when we mutate self.selected.
            let filtered_names: Vec<(String, String)> = self
                .filtered()
                .into_iter()
                .map(|e| (e.name.clone(), e.username.clone()))
                .collect();
            if !filtered_names.is_empty() && self.selected >= filtered_names.len() {
                self.selected = filtered_names.len() - 1;
            }

            // Keyboard navigation
            let len = filtered_names.len();
            let pick_now: Option<String> = ctx.input(|i| {
                if i.key_pressed(egui::Key::Escape) {
                    std::process::exit(1);
                }
                if i.key_pressed(egui::Key::ArrowDown) && len > 0 {
                    self.selected = (self.selected + 1) % len;
                }
                if i.key_pressed(egui::Key::ArrowUp) && len > 0 {
                    self.selected = (self.selected + len - 1) % len;
                }
                if i.key_pressed(egui::Key::Enter) && len > 0 {
                    return Some(filtered_names[self.selected].0.clone());
                }
                None
            });
            if let Some(name) = pick_now {
                println!("{}", name);
                std::process::exit(0);
            }

            egui::CentralPanel::default().show(ctx, |ui| {
                // Header showing what window we're filling for
                if let Some(t) = &self.target_title {
                    ui.colored_label(COLOR_MUTED, format!("→ {}", t));
                    ui.add_space(4.0);
                }

                // Filter input — auto-focused
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Type to filter…")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                if !resp.has_focus() {
                    resp.request_focus();
                }

                ui.add_space(4.0);

                if filtered_names.is_empty() {
                    ui.colored_label(COLOR_MUTED, "No entries match.");
                    return;
                }

                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, (name, username)) in filtered_names.iter().enumerate() {
                        let is_sel = i == self.selected;
                        let label = if username.is_empty() {
                            name.clone()
                        } else {
                            format!("{} — {}", username, name)
                        };
                        let text = if is_sel {
                            egui::RichText::new(label).color(egui::Color32::WHITE).strong()
                        } else {
                            egui::RichText::new(label)
                        };
                        let resp = ui.add_sized(
                            egui::vec2(ui.available_width(), 26.0),
                            egui::SelectableLabel::new(is_sel, text),
                        );
                        if resp.clicked() {
                            println!("{}", name);
                            std::process::exit(0);
                        }
                        if is_sel {
                            ui.painter().rect_stroke(
                                resp.rect,
                                4.0,
                                egui::Stroke::new(1.0, COLOR_ACCENT),
                            );
                        }
                    }
                });
            });
        }
    }
}

// =================== Theme ===================
fn setup_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    let bg = egui::Color32::from_rgb(0x1e, 0x1e, 0x22);
    let bg_alt = egui::Color32::from_rgb(0x26, 0x26, 0x2c);
    let bg_panel = egui::Color32::from_rgb(0x18, 0x18, 0x1c);
    let bg_hover = egui::Color32::from_rgb(0x33, 0x33, 0x3a);
    let border = egui::Color32::from_rgb(0x33, 0x33, 0x3a);
    let text = egui::Color32::from_rgb(0xdc, 0xdd, 0xde);
    let muted = egui::Color32::from_rgb(0x8e, 0x8e, 0x96);
    let accent = egui::Color32::from_rgb(0x7c, 0x6d, 0xd8);
    let accent_soft = egui::Color32::from_rgba_premultiplied(0x44, 0x3c, 0x82, 0xa0);

    let v = &mut style.visuals;
    v.dark_mode = true;
    v.override_text_color = Some(text);
    v.window_fill = bg;
    v.panel_fill = bg;
    v.faint_bg_color = bg_alt;
    v.extreme_bg_color = bg_panel;
    v.code_bg_color = bg_alt;
    v.window_stroke = egui::Stroke::new(1.0, border);
    v.window_rounding = egui::Rounding::same(8.0);
    v.menu_rounding = egui::Rounding::same(6.0);

    v.widgets.noninteractive.bg_fill = bg_alt;
    v.widgets.noninteractive.weak_bg_fill = bg_alt;
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, border);
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, muted);
    v.widgets.noninteractive.rounding = egui::Rounding::same(5.0);

    v.widgets.inactive.bg_fill = bg_alt;
    v.widgets.inactive.weak_bg_fill = bg_alt;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, border);
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, text);
    v.widgets.inactive.rounding = egui::Rounding::same(5.0);

    v.widgets.hovered.bg_fill = bg_hover;
    v.widgets.hovered.weak_bg_fill = bg_hover;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, accent);
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.5, text);
    v.widgets.hovered.rounding = egui::Rounding::same(5.0);

    v.widgets.active.bg_fill = accent;
    v.widgets.active.weak_bg_fill = accent;
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0, accent);
    v.widgets.active.fg_stroke = egui::Stroke::new(1.5, egui::Color32::WHITE);
    v.widgets.active.rounding = egui::Rounding::same(5.0);

    v.widgets.open.bg_fill = bg_hover;
    v.widgets.open.weak_bg_fill = bg_hover;
    v.widgets.open.bg_stroke = egui::Stroke::new(1.0, accent);
    v.widgets.open.fg_stroke = egui::Stroke::new(1.0, text);
    v.widgets.open.rounding = egui::Rounding::same(5.0);

    v.selection.bg_fill = accent_soft;
    v.selection.stroke = egui::Stroke::new(1.0, accent);
    v.hyperlink_color = accent;

    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = egui::Margin::symmetric(16.0, 14.0);
    style.spacing.menu_margin = egui::Margin::symmetric(8.0, 6.0);
    style.spacing.indent = 14.0;

    use egui::{FontFamily, FontId, TextStyle};
    style.text_styles = [
        (TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
    ]
    .into();

    ctx.set_style(style);
}

const COLOR_MUTED: egui::Color32 = egui::Color32::from_rgb(0x8e, 0x8e, 0x96);
const COLOR_ACCENT: egui::Color32 = egui::Color32::from_rgb(0x7c, 0x6d, 0xd8);
const COLOR_ERROR: egui::Color32 = egui::Color32::from_rgb(0xe0, 0x6c, 0x75);
const COLOR_OK: egui::Color32 = egui::Color32::from_rgb(0x98, 0xc3, 0x79);

// =================== State ===================
enum Screen {
    Setup {
        existing: Vec<crate::storage::Account>,
        password: String,
        confirm: String,
    },
    Login {
        vault: EncryptedVault,
        password: String,
        attempts_left: u32,
    },
    LegacyLogin {
        vault: LegacyVerifierVault,
        password: String,
        attempts_left: u32,
    },
    Main {
        session: Session,
        selected: Option<usize>,
        modal: Option<Modal>,
        reveal_password: bool,
    },
    Fatal(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HotkeySlot {
    Fill,
    Save,
}

enum Modal {
    Add {
        name: String,
        url: String,
        username: String,
        password: String,
        totp_secret: String,
        notes: String,
        show_password: bool,
    },
    Edit {
        idx: usize,
        name: String,
        url: String,
        username: String,
        password: String,
        totp_secret: String,
        notes: String,
        show_password: bool,
        original_name: String,
    },
    DeleteConfirm {
        idx: usize,
        name: String,
    },
    ChangeMaster {
        current: String,
        new: String,
        confirm: String,
    },
    HotkeySettings {
        fill: HotkeyConfig,
        save: HotkeyConfig,
        /// None = not capturing; Some(HotkeySlot) = capturing for that slot.
        capturing: Option<HotkeySlot>,
        message: Option<(String, bool)>, // (text, is_error)
    },
    Audit {
        /// Shared with the worker thread. Mutex guards a small struct of
        /// progress + accumulated results. Each frame the modal grabs the
        /// lock briefly, snapshots the state, and re-renders.
        progress: std::sync::Arc<std::sync::Mutex<AuditProgress>>,
        /// `None` until the user clicks Run. `Some(_)` once the worker is
        /// alive — kept here so it doesn't get joined/dropped while we
        /// still want results.
        worker: Option<std::thread::JoinHandle<()>>,
    },
    Export {
        /// User toggle: write a bundle (vault + config) instead of a raw vault.
        with_config: bool,
        /// Resulting backup path once the file's been written. None until
        /// the user clicks Export.
        result: Option<Result<std::path::PathBuf, String>>,
    },
    /// Live "authenticator" view: every account that has a TOTP secret,
    /// with its current 6-digit code + countdown, refreshed each second.
    /// No fields — reads from the live session every frame.
    Tokens,
    /// Offline vault health report: weak + reused passwords. No fields —
    /// recomputed from the live session each frame (cheap, O(n)).
    Health,
    Import {
        /// Path the user picked, or empty until they click Browse.
        path: String,
        /// merge=true → add to existing; merge=false → replace.
        merge: bool,
        /// Apply imported config (only meaningful for bundle files).
        apply_config: bool,
        /// Master password for the imported file (might differ from current).
        password: String,
        /// Hide/show the password field.
        show_password: bool,
        /// Result of the last attempt: Some(Ok(message)) or Some(Err(message)).
        result: Option<Result<String, String>>,
        /// Receiver for the file picker worker thread. `None` when no
        /// picker is active. We poll this each frame; if the user picked
        /// a file (or cancelled / hit an error), we drain it back into
        /// `path`. Running the picker on a worker thread keeps any
        /// rfd / xdg-desktop-portal panic from bringing down the app and
        /// avoids fighting egui for the display-server event queue.
        chooser_rx: Option<std::sync::mpsc::Receiver<Result<Option<std::path::PathBuf>, String>>>,
    },
    /// Import plaintext credential exports from other password managers
    /// (Chrome/Firefox/Bitwarden/KeePassXC/1Password — CSV or Bitwarden
    /// JSON). Always *merges* into the current unlocked vault.
    ImportForeign {
        path: String,
        chooser_rx:
            Option<std::sync::mpsc::Receiver<Result<Option<std::path::PathBuf>, String>>>,
        /// Parse result once a file is loaded: Ok((format, entries)) or
        /// Err(human message). `None` until the user loads a file.
        parsed: Option<Result<(String, Vec<crate::importers::Imported>), String>>,
        /// Set once the import is committed: Ok(count) or Err(message).
        done: Option<Result<usize, String>>,
    },
    /// Shown right after unlock when the browser extension stashed
    /// credentials while the vault was locked. The user must explicitly
    /// keep or discard them — inbox writes are unauthenticated, so
    /// nothing is merged without review.
    ReviewCaptures {
        captures: Vec<crate::inbox::Capture>,
        done: Option<Result<usize, String>>,
    },
    /// Manage which local clients (browser extension, quick-save, picker,
    /// …) may talk to the daemon. Replaces hunting for `passwortctl
    /// approve` in a terminal: pending requests are approved/denied here,
    /// approved ones can be revoked. Reads the allowlist live each frame.
    Clients {
        message: Option<(String, bool)>,
    },
    /// PC-initiated USB sync with the phone. Runs adb pull → decrypt
    /// → merge → persist → adb push synchronously in the button click
    /// (one to two seconds blocking UI — short enough to keep the
    /// code simple, long enough that we explain what's happening).
    MobileSync {
        /// Result of the last run, `None` until the user clicks Run.
        result: Option<Result<crate::sync::SyncStats, String>>,
        /// True after a fast-path attempt failed with PhoneDecryptFailed
        /// — typically because of divergent master rotations on the two
        /// sides. Reveals the master-password input field below so the
        /// user can supply the master for an Argon2id re-derive.
        needs_master: bool,
        /// Buffer for the master input. Cleared on success.
        master: String,
        /// Toggle for the master input's password-visibility eye.
        show_master: bool,
    },
}

#[derive(Default)]
pub struct AuditProgress {
    pub total: usize,
    pub done: usize,
    pub results: Vec<crate::ipc::PwnedEntry>,
    pub finished: bool,
    /// Set by the worker if HIBP is disabled in config or another global
    /// failure happened — short-circuits the progress display.
    pub fatal_error: Option<String>,
}

impl Drop for Modal {
    fn drop(&mut self) {
        match self {
            Modal::Add {
                name,
                url,
                username,
                password,
                totp_secret,
                notes,
                ..
            } => {
                name.zeroize();
                url.zeroize();
                username.zeroize();
                password.zeroize();
                totp_secret.zeroize();
                notes.zeroize();
            }
            Modal::Edit {
                name,
                url,
                username,
                password,
                totp_secret,
                notes,
                original_name,
                ..
            } => {
                name.zeroize();
                url.zeroize();
                username.zeroize();
                password.zeroize();
                totp_secret.zeroize();
                notes.zeroize();
                original_name.zeroize();
            }
            Modal::DeleteConfirm { name, .. } => {
                name.zeroize();
            }
            Modal::ChangeMaster {
                current,
                new,
                confirm,
            } => {
                current.zeroize();
                new.zeroize();
                confirm.zeroize();
            }
            Modal::HotkeySettings { .. } => {
                // No sensitive fields.
            }
            Modal::Audit { .. } => {
                // No sensitive fields stored on this side — passwords were
                // sent to the worker thread by clone and are zeroed there.
            }
            Modal::Export { .. } => {
                // No sensitive fields — result is just a path.
            }
            Modal::Tokens => {
                // Reads live session; nothing owned here.
            }
            Modal::Health => {
                // Reads live session; nothing owned here.
            }
            Modal::Import { password, path, .. } => {
                password.zeroize();
                path.zeroize();
            }
            Modal::ImportForeign { path, parsed, .. } => {
                path.zeroize();
                if let Some(Ok((_, entries))) = parsed {
                    for e in entries {
                        e.password.zeroize();
                        e.totp_secret.zeroize();
                        e.username.zeroize();
                        e.notes.zeroize();
                    }
                }
            }
            Modal::ReviewCaptures { captures, .. } => {
                for c in captures {
                    c.password.zeroize();
                    c.totp_secret.zeroize();
                    c.username.zeroize();
                    c.notes.zeroize();
                }
            }
            Modal::Clients { .. } => {
                // Only client labels / status text — nothing secret.
            }
            Modal::MobileSync { master, .. } => {
                // The merged payload lives in the live Session, which
                // has its own zeroize-on-drop. Only the master-input
                // buffer is owned here; zero it on close.
                master.zeroize();
            }
        }
    }
}

struct App {
    screen: Screen,
    error: String,
    info: String,
    clipboard_clear_at: Option<Instant>,
    /// Last time the user touched the keyboard/mouse while unlocked.
    /// Drives the optional GUI idle auto-lock (see Settings).
    last_activity: Instant,
    /// Pending-client count last observed, so a *newly* arrived client
    /// approval request auto-surfaces exactly once instead of nagging.
    pending_seen: usize,
}

impl App {
    fn new() -> Self {
        let screen = match session::initial_state() {
            InitialState::NeedsSetup(existing) => Screen::Setup {
                existing,
                password: String::new(),
                confirm: String::new(),
            },
            InitialState::NeedsLogin(vault) => Screen::Login {
                vault,
                password: String::new(),
                attempts_left: MAX_LOGIN_ATTEMPTS,
            },
            InitialState::NeedsLoginLegacy(vault) => Screen::LegacyLogin {
                vault,
                password: String::new(),
                attempts_left: MAX_LOGIN_ATTEMPTS,
            },
            InitialState::Corrupted => {
                Screen::Fatal("Vault file is unreadable or corrupted.".to_string())
            }
            InitialState::IoError(e) => Screen::Fatal(format!("Failed to read vault: {}", e)),
        };
        Self {
            screen,
            error: String::new(),
            info: String::new(),
            clipboard_clear_at: None,
            last_activity: Instant::now(),
            pending_seen: 0,
        }
    }
}

// =================== Clipboard ===================
fn copy_to_clipboard(text: &str) -> Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.set_text(text.to_string()).map_err(|e| e.to_string())?;
    Ok(())
}

fn clear_clipboard() {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(String::new());
    }
}

/// Open a stored account URL in the user's default browser via
/// `xdg-open`. A bare host (no scheme) is treated as https. The URL is
/// passed as a single argv entry (no shell), so it can't be used for
/// command injection. Failures are silent — best-effort convenience.
fn open_url(raw: &str) {
    let raw = raw.trim();
    if raw.is_empty() {
        return;
    }
    let target = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{}", raw)
    };
    let _ = std::process::Command::new("xdg-open")
        .arg(&target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

// =================== eframe::App ===================
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(at) = self.clipboard_clear_at {
            if Instant::now() >= at {
                clear_clipboard();
                self.clipboard_clear_at = None;
                self.info = "Clipboard cleared.".to_string();
            } else {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }

        // GUI idle auto-lock (opt-in, configured in Settings). Guards the
        // always-open window: after N minutes with no keyboard/mouse
        // input, drop the session and fall back to the password prompt —
        // the same transition the Lock button performs. Independent of
        // the daemon's own PASSWORT_IDLE_TIMEOUT_SECS.
        if matches!(self.screen, Screen::Main { .. }) {
            let cfg = app_config::load();
            if cfg.gui_autolock_enabled && cfg.gui_autolock_minutes > 0 {
                let active = ctx.input(|i| {
                    i.pointer.is_moving() || i.pointer.any_down() || !i.events.is_empty()
                });
                let now = Instant::now();
                if active {
                    self.last_activity = now;
                }
                let limit =
                    Duration::from_secs(cfg.gui_autolock_minutes as u64 * 60);
                let idle = now.saturating_duration_since(self.last_activity);
                if idle >= limit {
                    if let InitialState::NeedsLogin(vault) = session::initial_state() {
                        self.screen = Screen::Login {
                            vault,
                            password: String::new(),
                            attempts_left: MAX_LOGIN_ATTEMPTS,
                        };
                        self.error.clear();
                        self.info = "Locked after inactivity.".to_string();
                        // The user walked away — don't leave a copied
                        // password sitting on the clipboard until its
                        // 30 s timer would have fired.
                        if self.clipboard_clear_at.take().is_some() {
                            clear_clipboard();
                        }
                    }
                } else {
                    // egui only repaints on input; without scheduling a
                    // wake-up the idle clock would never advance while
                    // the user is actually away from the machine.
                    ctx.request_repaint_after(
                        (limit - idle).min(Duration::from_secs(20)),
                    );
                }
            }
        }

        // Surface the client-approval prompt when a *new* client asks
        // for daemon access (edge-triggered: only when the pending count
        // grows, and only if no other modal is open, so it informs
        // rather than nags). Approval stays a deliberate human click.
        if let Screen::Main { modal, .. } = &mut self.screen {
            let pending = crate::auth::load().pending.len();
            if modal.is_none() && pending > self.pending_seen {
                *modal = Some(Modal::Clients { message: None });
            }
            if modal.is_none() || matches!(modal, Some(Modal::Clients { .. })) {
                self.pending_seen = pending;
            }
        }

        let is_main = matches!(self.screen, Screen::Main { .. });
        if is_main {
            self.render_main_layout(ctx);
        } else {
            egui::CentralPanel::default().show(ctx, |ui| {
                self.render_centered(ui, ctx);
            });
        }
    }
}

// =================== Centered screens ===================
impl App {
    fn render_centered(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let App {
            screen,
            error,
            info,
            ..
        } = self;
        let mut next: Option<Screen> = None;

        ui.vertical_centered(|ui| {
            ui.add_space(60.0);
            ui.allocate_ui_with_layout(
                egui::vec2(380.0, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| match screen {
                    Screen::Setup {
                        existing,
                        password,
                        confirm,
                    } => {
                        next = render_setup(ui, existing, password, confirm, error, info);
                    }
                    Screen::Login {
                        vault,
                        password,
                        attempts_left,
                    } => {
                        next = render_login(ui, vault, password, attempts_left, error, info);
                    }
                    Screen::LegacyLogin {
                        vault,
                        password,
                        attempts_left,
                    } => {
                        next =
                            render_legacy_login(ui, vault, password, attempts_left, error, info);
                    }
                    Screen::Fatal(msg) => {
                        ui.heading("Something's wrong");
                        ui.add_space(8.0);
                        ui.label(msg.as_str());
                        ui.add_space(12.0);
                        if ui.button("Quit").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }
                    Screen::Main { .. } => {}
                },
            );
        });

        if let Some(n) = next {
            self.screen = n;
        }
    }
}

fn card_heading(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.heading(title);
    if let Some(s) = subtitle {
        ui.colored_label(COLOR_MUTED, s);
    }
    ui.add_space(14.0);
}

fn labeled_password_field(ui: &mut egui::Ui, label: &str, value: &mut String) -> egui::Response {
    ui.colored_label(COLOR_MUTED, label);
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .desired_width(f32::INFINITY)
            .margin(egui::vec2(8.0, 6.0)),
    )
}

fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(egui::RichText::new(label).strong())
        .fill(COLOR_ACCENT)
        .min_size(egui::vec2(120.0, 32.0));
    ui.add(btn)
}

fn render_setup(
    ui: &mut egui::Ui,
    existing: &mut Vec<crate::storage::Account>,
    password: &mut String,
    confirm: &mut String,
    error: &mut String,
    info: &mut String,
) -> Option<Screen> {
    let subtitle = if existing.is_empty() {
        format!("Choose a master password (min {} characters).", MIN_MASTER_PASSWORD_LEN)
    } else {
        format!(
            "{} existing account(s) will be encrypted with your new master password.",
            existing.len()
        )
    };
    card_heading(ui, "Create your vault", Some(&subtitle));

    labeled_password_field(ui, "Master password", password);
    ui.add_space(6.0);
    labeled_password_field(ui, "Confirm master password", confirm);
    ui.add_space(14.0);

    let mut next = None;
    if primary_button(ui, "Create vault").clicked() {
        if password.len() < MIN_MASTER_PASSWORD_LEN {
            *error = format!(
                "Password must be at least {} characters.",
                MIN_MASTER_PASSWORD_LEN
            );
        } else if password != confirm {
            *error = "Passwords do not match.".to_string();
        } else {
            let pw_bytes = password.as_bytes().to_vec();
            let existing_take = std::mem::take(existing);
            password.zeroize();
            confirm.zeroize();
            match session::setup(&pw_bytes, existing_take) {
                Ok(s) => {
                    error.clear();
                    *info = "Vault created.".to_string();
                    let cap_modal = post_unlock_modal(&s);
                    next = Some(Screen::Main {
                        session: s,
                        selected: None,
                        modal: cap_modal,
                        reveal_password: false,
                    });
                }
                Err(e) => {
                    *error = format!("Failed to write vault: {}", e);
                }
            }
        }
    }

    render_status(ui, error, info);
    next
}

fn render_login(
    ui: &mut egui::Ui,
    vault: &EncryptedVault,
    password: &mut String,
    attempts_left: &mut u32,
    error: &mut String,
    info: &mut String,
) -> Option<Screen> {
    card_heading(ui, "Unlock vault", Some("Enter your master password."));

    let resp = labeled_password_field(ui, "Master password", password);
    let submit = (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
        || {
            ui.add_space(14.0);
            primary_button(ui, "Unlock").clicked()
        };

    let mut next = None;
    if submit {
        let pw_bytes = password.as_bytes().to_vec();
        match session::login(vault, &pw_bytes) {
            Ok(s) => {
                password.zeroize();
                error.clear();
                *info = "Unlocked.".to_string();
                let cap_modal = post_unlock_modal(&s);
                next = Some(Screen::Main {
                    session: s,
                    selected: None,
                    modal: cap_modal,
                    reveal_password: false,
                });
            }
            Err(_) => {
                password.zeroize();
                *attempts_left = attempts_left.saturating_sub(1);
                if *attempts_left == 0 {
                    next = Some(Screen::Fatal("Too many failed attempts.".to_string()));
                } else {
                    *error = format!(
                        "Wrong password. {} attempt(s) remaining.",
                        *attempts_left
                    );
                }
            }
        }
    }

    render_status(ui, error, info);
    next
}

fn render_legacy_login(
    ui: &mut egui::Ui,
    vault: &LegacyVerifierVault,
    password: &mut String,
    attempts_left: &mut u32,
    error: &mut String,
    info: &mut String,
) -> Option<Screen> {
    card_heading(
        ui,
        "Unlock vault",
        Some("Legacy format detected — vault will be upgraded after login."),
    );

    labeled_password_field(ui, "Master password", password);
    ui.add_space(14.0);

    let mut next = None;
    if primary_button(ui, "Unlock").clicked() {
        let pw_bytes = password.as_bytes().to_vec();
        match session::login_legacy(vault, &pw_bytes) {
            Ok(s) => {
                password.zeroize();
                error.clear();
                *info = "Unlocked. Vault upgraded.".to_string();
                let cap_modal = post_unlock_modal(&s);
                next = Some(Screen::Main {
                    session: s,
                    selected: None,
                    modal: cap_modal,
                    reveal_password: false,
                });
            }
            Err(_) => {
                password.zeroize();
                *attempts_left = attempts_left.saturating_sub(1);
                if *attempts_left == 0 {
                    next = Some(Screen::Fatal("Too many failed attempts.".to_string()));
                } else {
                    *error = format!(
                        "Wrong password. {} attempt(s) remaining.",
                        *attempts_left
                    );
                }
            }
        }
    }

    render_status(ui, error, info);
    next
}

fn render_status(ui: &mut egui::Ui, error: &str, info: &str) {
    ui.add_space(10.0);
    if !error.is_empty() {
        ui.colored_label(COLOR_ERROR, error);
    } else if !info.is_empty() {
        ui.colored_label(COLOR_OK, info);
    }
}

// =================== Main layout ===================
impl App {
    fn render_main_layout(&mut self, ctx: &egui::Context) {
        let App {
            screen,
            error,
            info,
            clipboard_clear_at,
            // Idle tracking + the client-approval prompt are handled in
            // `update()`, before this runs.
            last_activity: _,
            pending_seen: _,
        } = self;

        let (session, selected, modal, reveal) = match screen {
            Screen::Main {
                session,
                selected,
                modal,
                reveal_password,
            } => (session, selected, modal, reveal_password),
            _ => return,
        };

        let mut next: Option<Screen> = None;
        let mut copy_request: Option<usize> = None;
        let mut copy_username_request: Option<usize> = None;
        let mut totp_copy_request: Option<String> = None;
        let mut lock_request = false;

        // Top bar
        egui::TopBottomPanel::top("topbar")
            .exact_height(48.0)
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Vault")
                            .heading()
                            .color(egui::Color32::WHITE),
                    );
                    // One tiny read per top-bar paint (config is ~250 B and
                    // the main screen doesn't repaint when idle). Drives
                    // which optional buttons are shown — toggled in Settings.
                    let tb = app_config::load().toolbar;
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            // Keep the toolbar off the window's right
                            // edge so buttons don't sit flush against it
                            // on a small window.
                            ui.add_space(12.0);
                            // Always-on: Lock (security-core) and Settings
                            // (the only way back to re-enable hidden buttons).
                            if ui.button("Lock").clicked() {
                                lock_request = true;
                            }
                            if ui.button("Settings").clicked() {
                                let cfg = app_config::load();
                                *modal = Some(Modal::HotkeySettings {
                                    fill: cfg.hotkey,
                                    save: cfg.save_hotkey,
                                    capturing: None,
                                    message: None,
                                });
                            }
                            if tb.change_master && ui.button("Change master").clicked() {
                                *modal = Some(Modal::ChangeMaster {
                                    current: String::new(),
                                    new: String::new(),
                                    confirm: String::new(),
                                });
                            }
                            if tb.tokens
                                && ui
                                    .button("Tokens")
                                    .on_hover_text(
                                        "Live 2FA codes for every account that has a TOTP secret",
                                    )
                                    .clicked()
                            {
                                *modal = Some(Modal::Tokens);
                            }
                            if tb.audit
                                && ui
                                    .button("Audit")
                                    .on_hover_text(
                                        "Check every saved password against haveibeenpwned.com",
                                    )
                                    .clicked()
                            {
                                *modal = Some(Modal::Audit {
                                    progress: std::sync::Arc::new(
                                        std::sync::Mutex::new(AuditProgress::default()),
                                    ),
                                    worker: None,
                                });
                            }
                            if tb.health
                                && ui
                                    .button("Health")
                                    .on_hover_text(
                                        "Offline check for weak and reused passwords (no network)",
                                    )
                                    .clicked()
                            {
                                *modal = Some(Modal::Health);
                            }
                            if tb.export
                                && ui
                                    .button("Export")
                                    .on_hover_text("Save an encrypted backup of the vault")
                                    .clicked()
                            {
                                *modal = Some(Modal::Export {
                                    with_config: false,
                                    result: None,
                                });
                            }
                            if tb.import
                                && ui
                                    .button("Import")
                                    .on_hover_text(
                                        "Restore from a backup file — replace or merge into the current vault",
                                    )
                                    .clicked()
                            {
                                *modal = Some(Modal::Import {
                                    path: String::new(),
                                    merge: false,
                                    apply_config: false,
                                    password: String::new(),
                                    show_password: false,
                                    result: None,
                                    chooser_rx: None,
                                });
                            }
                            if tb.mobile_sync
                                && ui
                                    .button("Sync phone")
                                    .on_hover_text(
                                        "Two-way merge the vault with an Android phone plugged in over USB",
                                    )
                                    .clicked()
                            {
                                *modal = Some(Modal::MobileSync {
                                    result: None,
                                    needs_master: false,
                                    master: String::new(),
                                    show_master: false,
                                });
                            }
                        },
                    );
                });
            });

        // Sidebar — width scales with the window instead of a fixed
        // 240 px. On a small/non-maximized window a fixed sidebar eats a
        // huge share of the width; proportional-with-clamp keeps it
        // sensible at every size (never thinner than a name fits, never
        // wider than it needs).
        let sidebar_w = (ctx.screen_rect().width() * 0.26).clamp(170.0, 260.0);
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(sidebar_w)
            .frame(
                egui::Frame::default()
                    .fill(egui::Color32::from_rgb(0x18, 0x18, 0x1c))
                    .inner_margin(egui::Margin::symmetric(10.0, 12.0)),
            )
            .show(ctx, |ui| {
                let new_btn = egui::Button::new(
                    egui::RichText::new("+ New account").strong(),
                )
                .min_size(egui::vec2(ui.available_width(), 30.0))
                .fill(COLOR_ACCENT);
                if ui.add(new_btn).clicked() {
                    *modal = Some(Modal::Add {
                        name: String::new(),
                        url: String::new(),
                        username: String::new(),
                        password: String::new(),
                        totp_secret: String::new(),
                        notes: String::new(),
                        show_password: false,
                    });
                }

                ui.add_space(10.0);
                // Search box. Filter string lives in egui temp memory so
                // it survives frames without threading another field
                // through Screen::Main and its constructors.
                let filter_id = egui::Id::new("account_filter");
                let mut filter: String =
                    ui.data_mut(|d| d.get_temp(filter_id).unwrap_or_default());
                let fr = ui.add(
                    egui::TextEdit::singleline(&mut filter)
                        .hint_text("Search…")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(6.0, 4.0)),
                );
                if fr.changed() {
                    ui.data_mut(|d| d.insert_temp(filter_id, filter.clone()));
                }
                let needle = filter.trim().to_lowercase();
                let matches = |a: &crate::storage::Account| -> bool {
                    needle.is_empty()
                        || a.name.to_lowercase().contains(&needle)
                        || a.username.to_lowercase().contains(&needle)
                };
                let shown = session.accounts.iter().filter(|a| matches(a)).count();
                ui.add_space(6.0);
                ui.colored_label(
                    COLOR_MUTED,
                    egui::RichText::new(if needle.is_empty() {
                        format!("ACCOUNTS  ({})", session.accounts.len())
                    } else {
                        format!("ACCOUNTS  ({}/{})", shown, session.accounts.len())
                    })
                    .small(),
                );
                ui.add_space(4.0);

                if session.accounts.is_empty() {
                    ui.add_space(12.0);
                    ui.colored_label(COLOR_MUTED, "No accounts yet.");
                } else if shown == 0 {
                    ui.add_space(12.0);
                    ui.colored_label(COLOR_MUTED, "No matches.");
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for (i, account) in session.accounts.iter().enumerate() {
                            if !matches(account) {
                                continue;
                            }
                            let is_sel = *selected == Some(i);
                            let label = egui::RichText::new(&account.name)
                                .color(if is_sel {
                                    egui::Color32::WHITE
                                } else {
                                    egui::Color32::from_rgb(0xdc, 0xdd, 0xde)
                                });
                            let btn = egui::SelectableLabel::new(is_sel, label);
                            let resp = ui.add_sized(
                                egui::vec2(ui.available_width(), 26.0),
                                btn,
                            );
                            if resp.clicked() {
                                *selected = Some(i);
                                *reveal = false;
                            }
                            if resp.double_clicked() {
                                *selected = Some(i);
                                copy_request = Some(i);
                            }
                        }
                    });
                }
            });

        // Bottom status bar
        egui::TopBottomPanel::bottom("statusbar")
            .exact_height(28.0)
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add_space(8.0);
                    if !error.is_empty() {
                        ui.colored_label(COLOR_ERROR, error.as_str());
                    } else if !info.is_empty() {
                        ui.colored_label(COLOR_OK, info.as_str());
                    } else {
                        ui.colored_label(
                            COLOR_MUTED,
                            format!("{} account(s) in vault", session.accounts.len()),
                        );
                    }
                });
            });

        // Central detail
        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(egui::Color32::from_rgb(0x1e, 0x1e, 0x22))
                    .inner_margin(egui::Margin::symmetric(28.0, 24.0)),
            )
            .show(ctx, |ui| {
                let sel_idx = match selected.as_ref().copied() {
                    Some(i) if i < session.accounts.len() => Some(i),
                    _ => None,
                };

                match sel_idx {
                    None => {
                        ui.vertical_centered(|ui| {
                            ui.add_space(80.0);
                            ui.colored_label(
                                COLOR_MUTED,
                                egui::RichText::new("Select an account").size(18.0),
                            );
                            ui.add_space(6.0);
                            ui.colored_label(
                                COLOR_MUTED,
                                "or click \u{2018}+ New account\u{2019} to create one.",
                            );
                        });
                    }
                    Some(idx) => {
                        let account = &session.accounts[idx];
                        ui.heading(&account.name);
                        ui.add_space(2.0);
                        if account.username.is_empty() {
                            ui.colored_label(COLOR_MUTED, "Stored credential");
                        } else {
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    COLOR_MUTED,
                                    format!("Username: {}", account.username),
                                );
                                if ui
                                    .add_sized(
                                        egui::vec2(60.0, 22.0),
                                        egui::Button::new("Copy"),
                                    )
                                    .on_hover_text("Copy the username / email")
                                    .clicked()
                                {
                                    copy_username_request = Some(idx);
                                }
                            });
                        }
                        if !account.url.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.colored_label(COLOR_MUTED, "URL:");
                                ui.colored_label(COLOR_MUTED, account.url.as_str());
                                if ui
                                    .add_sized(
                                        egui::vec2(60.0, 22.0),
                                        egui::Button::new("Open"),
                                    )
                                    .on_hover_text(
                                        "Open in your default browser",
                                    )
                                    .clicked()
                                {
                                    open_url(&account.url);
                                }
                            });
                        }
                        ui.add_space(20.0);

                        ui.colored_label(COLOR_MUTED, "PASSWORD");
                        ui.add_space(4.0);

                        ui.horizontal(|ui| {
                            let display = if *reveal {
                                account.password.clone()
                            } else {
                                "\u{2022}".repeat(account.password.chars().count().max(8))
                            };
                            let mut display_mut = display;
                            ui.add_sized(
                                egui::vec2(ui.available_width() - 200.0, 28.0),
                                egui::TextEdit::singleline(&mut display_mut)
                                    .interactive(false)
                                    .font(egui::TextStyle::Monospace)
                                    .margin(egui::vec2(8.0, 6.0)),
                            );
                            if ui
                                .add_sized(
                                    egui::vec2(70.0, 28.0),
                                    egui::Button::new(if *reveal { "Hide" } else { "Show" }),
                                )
                                .clicked()
                            {
                                *reveal = !*reveal;
                            }
                            if ui
                                .add_sized(
                                    egui::vec2(110.0, 28.0),
                                    egui::Button::new(
                                        egui::RichText::new("Copy").strong(),
                                    )
                                    .fill(COLOR_ACCENT),
                                )
                                .clicked()
                            {
                                copy_request = Some(idx);
                            }
                        });

                        // TOTP code with countdown, refreshed every second.
                        if !account.totp_secret.is_empty() {
                            ui.add_space(20.0);
                            ui.colored_label(COLOR_MUTED, "TWO-FACTOR CODE");
                            ui.add_space(4.0);
                            match crate::crypto::totp_code(&account.totp_secret) {
                                Some((code, remaining)) => {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(&code)
                                                .monospace()
                                                .size(22.0),
                                        );
                                        ui.colored_label(
                                            COLOR_MUTED,
                                            format!("expires in {}s", remaining),
                                        );
                                        if ui
                                            .add_sized(
                                                egui::vec2(80.0, 24.0),
                                                egui::Button::new("Copy"),
                                            )
                                            .clicked()
                                        {
                                            totp_copy_request = Some(code.clone());
                                        }
                                    });
                                    // Repaint when the countdown ticks so it stays current
                                    ctx.request_repaint_after(std::time::Duration::from_secs(1));
                                }
                                None => {
                                    ui.colored_label(
                                        COLOR_ERROR,
                                        "Invalid TOTP secret (must be Base32).",
                                    );
                                }
                            }
                        }

                        if !account.notes.is_empty() {
                            ui.add_space(20.0);
                            let reveal_id =
                                egui::Id::new(("notes_reveal", idx));
                            let mut show_notes: bool = ui
                                .data_mut(|d| d.get_temp(reveal_id))
                                .unwrap_or(false);
                            ui.horizontal(|ui| {
                                ui.colored_label(COLOR_MUTED, "NOTES / RECOVERY CODES");
                                if ui
                                    .add_sized(
                                        egui::vec2(60.0, 20.0),
                                        egui::Button::new(if show_notes {
                                            "Hide"
                                        } else {
                                            "Show"
                                        }),
                                    )
                                    .clicked()
                                {
                                    show_notes = !show_notes;
                                }
                                if ui
                                    .add_sized(
                                        egui::vec2(60.0, 20.0),
                                        egui::Button::new("Copy"),
                                    )
                                    .clicked()
                                {
                                    let _ = copy_to_clipboard(&account.notes);
                                    *clipboard_clear_at =
                                        Some(Instant::now() + CLIPBOARD_CLEAR);
                                    *info =
                                        "Notes copied (clipboard clears in 30s)."
                                            .to_string();
                                }
                            });
                            ui.add_space(4.0);
                            if show_notes {
                                let mut shown = account.notes.clone();
                                egui::ScrollArea::vertical()
                                    .max_height(120.0)
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::TextEdit::multiline(&mut shown)
                                                .interactive(false)
                                                .desired_width(f32::INFINITY)
                                                .font(egui::TextStyle::Monospace)
                                                .margin(egui::vec2(8.0, 6.0)),
                                        );
                                    });
                            } else {
                                ui.colored_label(
                                    COLOR_MUTED,
                                    "(hidden — click Show)",
                                );
                            }
                            ui.data_mut(|d| d.insert_temp(reveal_id, show_notes));
                        }

                        ui.add_space(28.0);
                        ui.separator();
                        ui.add_space(14.0);
                        let mut pwned_check_request: Option<(String, String)> = None;
                        ui.horizontal(|ui| {
                            if ui
                                .add_sized(egui::vec2(90.0, 30.0), egui::Button::new("Edit"))
                                .clicked()
                            {
                                *modal = Some(Modal::Edit {
                                    idx,
                                    name: account.name.clone(),
                                    url: account.url.clone(),
                                    username: account.username.clone(),
                                    password: account.password.clone(),
                                    totp_secret: account.totp_secret.clone(),
                                    notes: account.notes.clone(),
                                    show_password: false,
                                    original_name: account.name.clone(),
                                });
                            }
                            if ui
                                .add_sized(
                                    egui::vec2(90.0, 30.0),
                                    egui::Button::new(
                                        egui::RichText::new("Delete").color(COLOR_ERROR),
                                    ),
                                )
                                .clicked()
                            {
                                *modal = Some(Modal::DeleteConfirm {
                                    idx,
                                    name: account.name.clone(),
                                });
                            }
                            if ui
                                .add_sized(
                                    egui::vec2(140.0, 30.0),
                                    egui::Button::new("Check pwned"),
                                )
                                .on_hover_text(
                                    "Query haveibeenpwned.com (k-anonymous) for this password",
                                )
                                .clicked()
                            {
                                pwned_check_request = Some((
                                    account.name.clone(),
                                    account.password.clone(),
                                ));
                            }
                        });
                        if let Some((name, password)) = pwned_check_request {
                            if !app_config::load().hibp_enabled {
                                *error = "HIBP check is disabled. Enable it in Settings first.".to_string();
                            } else {
                                // Synchronous: one HTTP request, ~200ms typical.
                                // Acceptable to block the UI briefly; for
                                // checking ALL entries use `passwortctl audit`.
                                match crate::hibp::check_password(&password) {
                                    Ok(r) if r.breach_count == 0 => {
                                        *info = format!(
                                            "\"{}\" — not found in any known breach.",
                                            name
                                        );
                                        *error = String::new();
                                    }
                                    Ok(r) => {
                                        *error = format!(
                                            "\"{}\" — password appears in {} breach{}. Change it.",
                                            name,
                                            r.breach_count,
                                            if r.breach_count == 1 { "" } else { "es" },
                                        );
                                        *info = String::new();
                                    }
                                    Err(e) => {
                                        *error = format!("HIBP check failed: {}", e);
                                        *info = String::new();
                                    }
                                }
                            }
                        }
                    }
                }
            });

        // Modals
        let mut modal_taken = modal.take();
        if let Some(m) = modal_taken.as_mut() {
            let res = render_modal(ctx, m, session);
            match res {
                ModalResult::Keep => *modal = modal_taken,
                ModalResult::Close => {}
                ModalResult::CloseWithInfo(msg) => {
                    *info = msg;
                    error.clear();
                }
                ModalResult::CloseWithError(msg) => {
                    *error = msg;
                }
                ModalResult::DeleteSelected => {
                    *selected = None;
                    *info = "Account deleted.".to_string();
                    error.clear();
                }
                ModalResult::Replace(m) => *modal = Some(*m),
            }
        }

        // Handle queued actions
        if let Some(idx) = copy_request {
            if idx < session.accounts.len() {
                let pw = session.accounts[idx].password.clone();
                match copy_to_clipboard(&pw) {
                    Ok(_) => {
                        *clipboard_clear_at = Some(Instant::now() + CLIPBOARD_CLEAR);
                        *info =
                            format!("Copied. Clears in {}s.", CLIPBOARD_CLEAR.as_secs());
                        error.clear();
                    }
                    Err(e) => *error = format!("Clipboard error: {}", e),
                }
            }
        }

        if let Some(idx) = copy_username_request {
            if idx < session.accounts.len() {
                let user = session.accounts[idx].username.clone();
                match copy_to_clipboard(&user) {
                    Ok(_) => {
                        // Usernames / emails are less sensitive than
                        // passwords — no auto-clear timer. The same
                        // clear-on-next-copy behavior applies via the
                        // shared clipboard.
                        *info = String::from("Username copied.");
                        error.clear();
                    }
                    Err(e) => *error = format!("Clipboard error: {}", e),
                }
            }
        }

        if let Some(code) = totp_copy_request {
            match copy_to_clipboard(&code) {
                Ok(_) => {
                    *clipboard_clear_at = Some(Instant::now() + CLIPBOARD_CLEAR);
                    *info = format!(
                        "TOTP code copied. Clears in {}s.",
                        CLIPBOARD_CLEAR.as_secs()
                    );
                    error.clear();
                }
                Err(e) => *error = format!("Clipboard error: {}", e),
            }
        }

        if lock_request {
            if let InitialState::NeedsLogin(vault) = session::initial_state() {
                next = Some(Screen::Login {
                    vault,
                    password: String::new(),
                    attempts_left: MAX_LOGIN_ATTEMPTS,
                });
            }
        }

        if let Some(n) = next {
            self.screen = n;
        }
    }
}

// =================== Modals ===================
enum ModalResult {
    Keep,
    Close,
    CloseWithInfo(String),
    CloseWithError(String),
    DeleteSelected,
    /// Swap the open modal for another one (e.g. Import → foreign
    /// import). Boxed because `Modal` is large.
    Replace(Box<Modal>),
}

/// Run right after a successful unlock: ensure the locked-capture
/// keypair exists (created on first unlock, refreshed if the master
/// password changed), and if the browser extension stashed credentials
/// while the vault was locked, surface them as a mandatory review
/// modal. Returns `None` when there's nothing to review.
fn post_unlock_modal(session: &Session) -> Option<Modal> {
    let _ = crate::inbox::ensure_keypair(&*session.key);
    if !crate::inbox::has_pending() {
        return None;
    }
    match crate::inbox::open_all(&*session.key) {
        Ok(caps) if !caps.is_empty() => Some(Modal::ReviewCaptures {
            captures: caps,
            done: None,
        }),
        // Empty or undecryptable — nothing to act on; tidy the file.
        _ => {
            let _ = crate::inbox::clear();
            None
        }
    }
}

fn render_modal(ctx: &egui::Context, modal: &mut Modal, session: &mut Session) -> ModalResult {
    let mut result = ModalResult::Keep;
    let title = match modal {
        Modal::Add { .. } => "New account",
        Modal::Edit { .. } => "Edit account",
        Modal::DeleteConfirm { .. } => "Delete account",
        Modal::ChangeMaster { .. } => "Change master password",
        Modal::HotkeySettings { .. } => "Settings",
        Modal::Audit { .. } => "Audit (Have I Been Pwned)",
        Modal::Export { .. } => "Export vault",
        Modal::Import { .. } => "Import vault",
        Modal::Tokens => "Authenticator — 2FA codes",
        Modal::Health => "Vault health",
        Modal::ImportForeign { .. } => "Import from another manager",
        Modal::ReviewCaptures { .. } => "Captured while locked — review",
        Modal::Clients { .. } => "Connected apps",
        Modal::MobileSync { .. } => "Sync with phone (USB)",
    };

    // Audit + Import + Tokens want more horizontal room when there's room
    // to give. These are the *preferred* widths on a roomy window.
    let preferred_width: f32 = match modal {
        Modal::Audit { .. } => 620.0,
        Modal::Health => 560.0,
        Modal::ImportForeign { .. } => 560.0,
        Modal::ReviewCaptures { .. } => 560.0,
        Modal::Clients { .. } => 560.0,
        Modal::MobileSync { .. } => 480.0,
        Modal::Import { .. } => 500.0,
        Modal::Tokens => 440.0,
        _ => 360.0,
    };
    // Size the modal relative to the *app window*, not absolutely. Two
    // bounds, both needed:
    //   * `width - 64`  → always leave a clear margin so the dialog reads
    //     as floating inside the app, never jammed edge-to-edge (this is
    //     why a 620 px Audit modal still looked huge in a 640 px window).
    //   * `width * 0.92` → on a genuinely small window, scale the dialog
    //     down with it instead of pinning it near full width.
    // Floor keeps it usable; the vertical scroll handles height.
    let sr = ctx.screen_rect();
    let default_width = preferred_width
        .min(sr.width() - 64.0)
        .min(sr.width() * 0.92)
        .max(260.0);

    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(default_width)
        .show(ctx, |ui| {
            // Hard-bound the content width. Without this, any child that
            // sizes itself off `ui.available_width()` (e.g. the TOTP
            // quick-add row) creates a feedback loop in an auto-sized
            // window: window grows → available_width grows → child grows →
            // window grows, every frame. Bounding it here fixes every
            // modal at once.
            ui.set_max_width(default_width);

            // Bound the modal's height to the visible window, not to its
            // content. A tall modal (Settings, Add, Import…) shown in a
            // small, non-maximized app window would otherwise grow past
            // the viewport — and because the window is centered, the
            // bottom (the Close / Create buttons) ends up clipped off the
            // screen and unreachable, so the modal can't be dismissed.
            // Cap the body to the available height and let it scroll, so
            // the buttons stay in reach at any window size. The title bar
            // stays fixed on top; only the body scrolls.
            //
            // Vertical-only on purpose: horizontal overflow is solved by
            // shrinking the window width to fit (see `default_width`
            // above), which lets text wrap. Enabling horizontal scroll
            // here instead would give content infinite width, stopping
            // wrapping and defeating the `set_max_width` bound — which
            // breaks the layout and the vertical scroll with it.
            let max_body_h = (ctx.screen_rect().height() - 120.0).max(160.0);
            egui::ScrollArea::vertical()
                .max_height(max_body_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {
            match modal {
            Modal::Add {
                name,
                url,
                username,
                password,
                totp_secret,
                notes,
                show_password,
            } => {
                ui.colored_label(COLOR_MUTED, "Name (e.g. site / app)");
                ui.add(
                    egui::TextEdit::singleline(name)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "URL (optional — used by the browser extension to match the site)");
                ui.add(
                    egui::TextEdit::singleline(url)
                        .hint_text("https://example.com")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Username (optional)");
                ui.add(
                    egui::TextEdit::singleline(username)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Password");
                ui.add(
                    egui::TextEdit::singleline(password)
                        .password(!*show_password)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.checkbox(show_password, "Show password");
                    if ui.button("\u{2728} Generate").on_hover_text(
                        "Replace with a random 20-char password (~131 bits of entropy)"
                    ).clicked() {
                        *password = crate::generator::generate(
                            crate::generator::DEFAULT_LENGTH,
                            crate::generator::Charset::default(),
                        );
                        *show_password = true;
                    }
                });
                ui.add_space(8.0);
                totp_quick_add_row(ui, "add", name, username, totp_secret);
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "TOTP secret (optional, Base32)");
                ui.add(
                    egui::TextEdit::singleline(totp_secret)
                        .hint_text("e.g. JBSWY3DPEHPK3PXP")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Notes / recovery codes (optional)");
                ui.add(
                    egui::TextEdit::multiline(notes)
                        .hint_text("2FA backup codes, PINs, security answers…")
                        .desired_width(f32::INFINITY)
                        .desired_rows(3)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let create = egui::Button::new(
                        egui::RichText::new("Create").strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(90.0, 28.0));
                    if ui.add(create).clicked() {
                        if name.trim().is_empty() {
                            result = ModalResult::CloseWithError(
                                "Name cannot be empty.".to_string(),
                            );
                            return;
                        }
                        let n = std::mem::take(name);
                        let ul = std::mem::take(url);
                        let u = std::mem::take(username);
                        let p = std::mem::take(password);
                        let t = std::mem::take(totp_secret);
                        let nt = std::mem::take(notes);
                        match session.add_account(n, ul, u, p, t, nt) {
                            Ok(_) => {
                                result =
                                    ModalResult::CloseWithInfo("Account added.".to_string())
                            }
                            Err(e) => {
                                result = ModalResult::CloseWithError(format!(
                                    "Failed to save: {}",
                                    e
                                ))
                            }
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });
            }

            Modal::Edit {
                idx,
                name,
                url,
                username,
                password,
                totp_secret,
                notes,
                show_password,
                original_name,
            } => {
                ui.colored_label(
                    COLOR_MUTED,
                    format!("Editing \u{201c}{}\u{201d}", original_name),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Name");
                ui.add(
                    egui::TextEdit::singleline(name)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "URL (used by the browser extension to match the site)");
                ui.add(
                    egui::TextEdit::singleline(url)
                        .hint_text("https://example.com")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Username");
                ui.add(
                    egui::TextEdit::singleline(username)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Password");
                ui.add(
                    egui::TextEdit::singleline(password)
                        .password(!*show_password)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.checkbox(show_password, "Show password");
                    if ui.button("\u{2728} Generate").on_hover_text(
                        "Replace with a random 20-char password (~131 bits of entropy)"
                    ).clicked() {
                        *password = crate::generator::generate(
                            crate::generator::DEFAULT_LENGTH,
                            crate::generator::Charset::default(),
                        );
                        *show_password = true;
                    }
                });
                ui.add_space(8.0);
                totp_quick_add_row(ui, "edit", name, username, totp_secret);
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "TOTP secret (Base32)");
                ui.add(
                    egui::TextEdit::singleline(totp_secret)
                        .hint_text("e.g. JBSWY3DPEHPK3PXP")
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Notes / recovery codes");
                ui.add(
                    egui::TextEdit::multiline(notes)
                        .hint_text("2FA backup codes, PINs, security answers…")
                        .desired_width(f32::INFINITY)
                        .desired_rows(3)
                        .margin(egui::vec2(8.0, 6.0)),
                );

                // ---- Password history ----
                let hist: Vec<(String, String)> = session
                    .accounts
                    .get(*idx)
                    .map(|a| {
                        a.history
                            .iter()
                            .rev() // newest first
                            .map(|h| (h.password.clone(), h.changed_at.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !hist.is_empty() {
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);
                    let sid = egui::Id::new(("pwhist_show", *idx));
                    let mut show: bool =
                        ui.data_mut(|d| d.get_temp(sid).unwrap_or(false));
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "Password history ({})",
                                hist.len()
                            ))
                            .strong(),
                        );
                        if ui.checkbox(&mut show, "Show").changed() {
                            ui.data_mut(|d| d.insert_temp(sid, show));
                        }
                    });
                    ui.colored_label(
                        COLOR_MUTED,
                        "Previous passwords. \"Restore\" puts one back in \
                         the field above — then Save to keep it.",
                    );
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_source(("pwhist", *idx))
                        .max_height(140.0)
                        .show(ui, |ui| {
                            for (pw, when) in &hist {
                                ui.horizontal(|ui| {
                                    let mut shown = if show {
                                        pw.clone()
                                    } else {
                                        "\u{2022}".repeat(
                                            pw.chars().count().clamp(6, 18),
                                        )
                                    };
                                    ui.add(
                                        egui::TextEdit::singleline(&mut shown)
                                            .interactive(false)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(
                                                ui.available_width() - 150.0,
                                            ),
                                    );
                                    ui.colored_label(COLOR_MUTED, ago(when));
                                    if ui
                                        .add_sized(
                                            egui::vec2(70.0, 22.0),
                                            egui::Button::new("Restore"),
                                        )
                                        .clicked()
                                    {
                                        *password = pw.clone();
                                        *show_password = true;
                                    }
                                });
                            }
                        });
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let save = egui::Button::new(
                        egui::RichText::new("Save").strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(90.0, 28.0));
                    if ui.add(save).clicked() {
                        if name.trim().is_empty() {
                            result = ModalResult::CloseWithError(
                                "Name cannot be empty.".to_string(),
                            );
                            return;
                        }
                        let n = std::mem::take(name);
                        let ul = std::mem::take(url);
                        let u = std::mem::take(username);
                        let p = std::mem::take(password);
                        let t = std::mem::take(totp_secret);
                        let nt = std::mem::take(notes);
                        match session.edit_account(
                            *idx,
                            Some(n),
                            Some(ul),
                            Some(u),
                            Some(p),
                            Some(t),
                            Some(nt),
                        ) {
                            Ok(_) => {
                                result =
                                    ModalResult::CloseWithInfo("Account updated.".to_string())
                            }
                            Err(e) => {
                                result = ModalResult::CloseWithError(format!(
                                    "Failed to save: {}",
                                    e
                                ))
                            }
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });
            }

            Modal::DeleteConfirm { idx, name } => {
                ui.label(format!(
                    "Delete \u{201c}{}\u{201d}? This cannot be undone.",
                    name
                ));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let del = egui::Button::new(
                        egui::RichText::new("Delete").color(egui::Color32::WHITE).strong(),
                    )
                    .fill(COLOR_ERROR)
                    .min_size(egui::vec2(90.0, 28.0));
                    if ui.add(del).clicked() {
                        match session.delete_account(*idx) {
                            Ok(_) => result = ModalResult::DeleteSelected,
                            Err(e) => {
                                result = ModalResult::CloseWithError(format!(
                                    "Failed to save: {}",
                                    e
                                ))
                            }
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });
            }

            Modal::ChangeMaster {
                current,
                new,
                confirm,
            } => {
                ui.colored_label(COLOR_MUTED, "Current master password");
                ui.add(
                    egui::TextEdit::singleline(current)
                        .password(true)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "New master password");
                ui.add(
                    egui::TextEdit::singleline(new)
                        .password(true)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(8.0);
                ui.colored_label(COLOR_MUTED, "Confirm new master password");
                ui.add(
                    egui::TextEdit::singleline(confirm)
                        .password(true)
                        .desired_width(f32::INFINITY)
                        .margin(egui::vec2(8.0, 6.0)),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let save = egui::Button::new(
                        egui::RichText::new("Save").strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(90.0, 28.0));
                    if ui.add(save).clicked() {
                        if new.len() < MIN_MASTER_PASSWORD_LEN {
                            result = ModalResult::CloseWithError(format!(
                                "Password must be at least {} characters.",
                                MIN_MASTER_PASSWORD_LEN
                            ));
                            return;
                        }
                        if new != confirm {
                            result = ModalResult::CloseWithError(
                                "Passwords do not match.".to_string(),
                            );
                            return;
                        }
                        let cur_bytes = current.as_bytes().to_vec();
                        let new_bytes = new.as_bytes().to_vec();
                        match session.change_master_password(&cur_bytes, &new_bytes) {
                            Ok(_) => {
                                result = ModalResult::CloseWithInfo(
                                    "Master password changed.".to_string(),
                                )
                            }
                            Err(ChangeMasterError::WrongCurrent) => {
                                result = ModalResult::CloseWithError(
                                    "Wrong current master password.".to_string(),
                                );
                            }
                            Err(ChangeMasterError::Io(e)) => {
                                result = ModalResult::CloseWithError(format!(
                                    "Failed to save: {}",
                                    e
                                ));
                            }
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });
            }

            Modal::HotkeySettings {
                fill,
                save,
                capturing,
                message,
            } => {
                ui.colored_label(
                    COLOR_MUTED,
                    "Hotkeys for native-app auto-type (e.g. Steam, Discord).",
                );
                ui.add_space(8.0);

                if let Some(slot) = capturing {
                    let what = match slot {
                        HotkeySlot::Fill => "FILL hotkey",
                        HotkeySlot::Save => "SAVE hotkey",
                    };
                    ui.heading(format!("Press your {}…", what));
                    ui.add_space(4.0);
                    ui.colored_label(
                        COLOR_MUTED,
                        "Hold modifiers (Ctrl, Alt, Shift, Super) and press a letter / digit / F-key.",
                    );
                    ui.add_space(4.0);
                    ui.colored_label(COLOR_MUTED, "Esc to cancel.");
                    ui.add_space(8.0);

                    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                        *capturing = None;
                    } else {
                        let captured = ctx.input(|i| {
                            for event in &i.events {
                                if let egui::Event::Key {
                                    key,
                                    pressed: true,
                                    modifiers,
                                    ..
                                } = event
                                {
                                    if let Some(name) = egui_key_to_config_key(*key) {
                                        return Some((*modifiers, name));
                                    }
                                }
                            }
                            None
                        });
                        if let Some((mods, key_name)) = captured {
                            let mut modifiers: Vec<String> = Vec::new();
                            if mods.ctrl { modifiers.push("ctrl".into()); }
                            if mods.alt { modifiers.push("alt".into()); }
                            if mods.shift { modifiers.push("shift".into()); }
                            if mods.command { modifiers.push("super".into()); }
                            let has_strong = mods.ctrl || mods.alt || mods.command;
                            if !has_strong {
                                *message = Some((
                                    "Hotkey must include Ctrl, Alt, or Super.".to_string(),
                                    true,
                                ));
                                *capturing = None;
                            } else {
                                let new_hk = HotkeyConfig { modifiers, key: key_name };
                                match slot {
                                    HotkeySlot::Fill => *fill = new_hk.clone(),
                                    HotkeySlot::Save => *save = new_hk.clone(),
                                }
                                let mut cfg = app_config::load();
                                cfg.hotkey = fill.clone();
                                cfg.save_hotkey = save.clone();
                                match app_config::save(&cfg) {
                                    Ok(_) => {
                                        *message = Some((
                                            format!("Saved {}: {}", what, new_hk.human()),
                                            false,
                                        ));
                                    }
                                    Err(e) => {
                                        *message =
                                            Some((format!("Save failed: {}", e), true));
                                    }
                                }
                                *capturing = None;
                            }
                        }
                    }
                } else {
                    // Fill hotkey row
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Fill:").strong());
                        ui.label(fill.human());
                    });
                    ui.colored_label(
                        COLOR_MUTED,
                        "Pressed on a focused login field — types your saved username + password.",
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(egui::vec2(110.0, 26.0), egui::Button::new("Change…"))
                            .clicked()
                        {
                            *capturing = Some(HotkeySlot::Fill);
                            *message = None;
                        }
                    });
                    ui.add_space(12.0);

                    // Save hotkey row
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Save:").strong());
                        ui.label(save.human());
                    });
                    ui.colored_label(
                        COLOR_MUTED,
                        "Pressed on a native-app login window — opens a small dialog to save the credential.",
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(egui::vec2(110.0, 26.0), egui::Button::new("Change…"))
                            .clicked()
                        {
                            *capturing = Some(HotkeySlot::Save);
                            *message = None;
                        }
                    });

                    ui.add_space(12.0);
                    if ui
                        .add_sized(egui::vec2(160.0, 26.0), egui::Button::new("Reset both to default"))
                        .clicked()
                    {
                        *fill = HotkeyConfig {
                            modifiers: vec!["ctrl".into(), "alt".into()],
                            key: "p".into(),
                        };
                        *save = HotkeyConfig {
                            modifiers: vec!["ctrl".into(), "alt".into()],
                            key: "s".into(),
                        };
                        let mut cfg = app_config::load();
                        cfg.hotkey = fill.clone();
                        cfg.save_hotkey = save.clone();
                        match app_config::save(&cfg) {
                            Ok(_) => {
                                *message = Some((
                                    format!("Reset: fill={} save={}", fill.human(), save.human()),
                                    false,
                                ));
                            }
                            Err(e) => {
                                *message = Some((format!("Save failed: {}", e), true));
                            }
                        }
                    }

                    ui.add_space(8.0);
                    ui.colored_label(
                        COLOR_MUTED,
                        "Changes apply within ~2 seconds. Requires `xdotool` and `passwort-autotype` running.",
                    );
                }

                if let Some((msg, is_err)) = message {
                    ui.add_space(10.0);
                    let color = if *is_err { COLOR_ERROR } else { COLOR_OK };
                    ui.colored_label(color, msg.as_str());
                }

                // HIBP toggle — only shown when not capturing a hotkey.
                if capturing.is_none() {
                    ui.add_space(18.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Have I Been Pwned breach check").strong(),
                    );
                    ui.colored_label(
                        COLOR_MUTED,
                        "Sends a 5-char SHA-1 prefix of each password to api.pwnedpasswords.com (k-anonymous — your passwords never leave the daemon).",
                    );
                    ui.add_space(6.0);
                    let mut cfg = app_config::load();
                    let was = cfg.hibp_enabled;
                    if ui.checkbox(&mut cfg.hibp_enabled, "Enable HIBP check").changed() {
                        match app_config::save(&cfg) {
                            Ok(_) => {
                                *message = Some((
                                    if cfg.hibp_enabled {
                                        "HIBP check enabled.".to_string()
                                    } else {
                                        "HIBP check disabled.".to_string()
                                    },
                                    false,
                                ));
                            }
                            Err(e) => {
                                cfg.hibp_enabled = was;
                                *message = Some((format!("Save failed: {}", e), true));
                            }
                        }
                    }
                    ui.add_space(4.0);
                    ui.colored_label(
                        COLOR_MUTED,
                        "To check every entry at once, run:  passwortctl audit",
                    );

                    // ---- GUI auto-lock ----
                    ui.add_space(18.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Auto-lock the window").strong(),
                    );
                    ui.colored_label(
                        COLOR_MUTED,
                        "Return to the password prompt after a period with no \
                         keyboard or mouse activity — protects the open \
                         window if you step away. Separate from the daemon's \
                         own idle lock.",
                    );
                    ui.add_space(6.0);
                    let mut cfg = app_config::load();
                    let mut changed = ui
                        .checkbox(
                            &mut cfg.gui_autolock_enabled,
                            "Lock the window after inactivity",
                        )
                        .changed();
                    ui.add_enabled_ui(cfg.gui_autolock_enabled, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("After");
                            changed |= ui
                                .add(
                                    egui::DragValue::new(
                                        &mut cfg.gui_autolock_minutes,
                                    )
                                    .clamp_range(1..=240)
                                    .speed(0.2),
                                )
                                .changed();
                            ui.label("minute(s) idle");
                        });
                    });
                    if changed {
                        match app_config::save(&cfg) {
                            Ok(_) => {
                                *message = Some((
                                    if cfg.gui_autolock_enabled {
                                        format!(
                                            "Auto-lock on — {} min idle.",
                                            cfg.gui_autolock_minutes
                                        )
                                    } else {
                                        "Auto-lock off.".to_string()
                                    },
                                    false,
                                ));
                            }
                            Err(e) => {
                                *message = Some((
                                    format!("Save failed: {}", e),
                                    true,
                                ));
                            }
                        }
                    }

                    // ---- Connected apps ----
                    ui.add_space(18.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Connected apps").strong(),
                    );
                    ui.colored_label(
                        COLOR_MUTED,
                        "Approve or revoke the local apps (browser \
                         extension, quick-save, picker…) allowed to talk \
                         to the background service — no terminal needed.",
                    );
                    ui.add_space(6.0);
                    let waiting = crate::auth::load().pending.len();
                    let btn_label = if waiting > 0 {
                        format!("Manage connected apps  ({} waiting)", waiting)
                    } else {
                        "Manage connected apps".to_string()
                    };
                    let btn = egui::Button::new(if waiting > 0 {
                        egui::RichText::new(btn_label).strong()
                    } else {
                        egui::RichText::new(btn_label)
                    });
                    if ui.add_sized(egui::vec2(240.0, 28.0), btn).clicked() {
                        result = ModalResult::Replace(Box::new(
                            Modal::Clients { message: None },
                        ));
                        return;
                    }

                    // ---- Toolbar buttons ----
                    ui.add_space(18.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new("Toolbar buttons").strong());
                    ui.colored_label(
                        COLOR_MUTED,
                        "Hide features you don't use for a cleaner top bar. \
                         Lock and Settings always stay visible.",
                    );
                    ui.add_space(6.0);
                    let mut cfg = app_config::load();
                    let before = cfg.toolbar.clone();
                    ui.checkbox(&mut cfg.toolbar.change_master, "Change master");
                    ui.checkbox(&mut cfg.toolbar.tokens, "Tokens (2FA codes)");
                    ui.checkbox(&mut cfg.toolbar.audit, "Audit (HIBP)");
                    ui.checkbox(&mut cfg.toolbar.health, "Health (offline check)");
                    ui.checkbox(&mut cfg.toolbar.export, "Export");
                    ui.checkbox(&mut cfg.toolbar.import, "Import");
                    ui.checkbox(&mut cfg.toolbar.mobile_sync, "Sync phone (USB)");
                    if cfg.toolbar != before {
                        match app_config::save(&cfg) {
                            Ok(_) => {
                                *message =
                                    Some(("Toolbar updated.".to_string(), false));
                            }
                            Err(e) => {
                                *message =
                                    Some((format!("Save failed: {}", e), true));
                            }
                        }
                    }
                }

                ui.add_space(14.0);
                if ui
                    .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                    .clicked()
                {
                    result = ModalResult::Close;
                }
            }

            Modal::Audit { progress, worker } => {
                // Snapshot under brief lock, render from snapshot.
                let snap = {
                    let p = progress.lock().unwrap();
                    (
                        p.total,
                        p.done,
                        p.finished,
                        p.fatal_error.clone(),
                        p.results.clone(),
                    )
                };
                let (total, done, finished, fatal, results) = snap;

                if let Some(err) = fatal {
                    ui.colored_label(COLOR_ERROR, err);
                    ui.add_space(12.0);
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                    return;
                }

                if worker.is_none() && !finished {
                    // Idle state — pre-launch screen
                    ui.colored_label(
                        COLOR_MUTED,
                        format!(
                            "About to check {} saved password{} against \
                             haveibeenpwned.com (k-anonymous). One HTTP \
                             request per entry, takes ~{} second{} total.",
                            session.accounts.len(),
                            if session.accounts.len() == 1 { "" } else { "s" },
                            session.accounts.len().max(1),
                            if session.accounts.len() == 1 { "" } else { "s" },
                        ),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_sized(
                                egui::vec2(110.0, 28.0),
                                egui::Button::new(
                                    egui::RichText::new("Run audit").strong(),
                                )
                                .fill(COLOR_ACCENT),
                            )
                            .clicked()
                        {
                            if !app_config::load().hibp_enabled {
                                let mut p = progress.lock().unwrap();
                                p.fatal_error = Some(
                                    "HIBP check is disabled in Settings. Enable it first."
                                        .to_string(),
                                );
                            } else {
                                // Snapshot (name, username, password) on the
                                // GUI thread, hand to the worker. The vault
                                // is already unlocked here so this is safe.
                                let snapshot: Vec<(String, String, String)> = session
                                    .accounts
                                    .iter()
                                    .map(|a| {
                                        (
                                            a.name.clone(),
                                            a.username.clone(),
                                            a.password.clone(),
                                        )
                                    })
                                    .collect();
                                {
                                    let mut p = progress.lock().unwrap();
                                    p.total = snapshot.len();
                                    p.done = 0;
                                    p.results.clear();
                                    p.finished = false;
                                }
                                let progress_clone = progress.clone();
                                let ctx_clone = ctx.clone();
                                let handle = std::thread::spawn(move || {
                                    for (name, username, password) in snapshot {
                                        let entry = match crate::hibp::check_password(&password) {
                                            Ok(r) => crate::ipc::PwnedEntry {
                                                name,
                                                username,
                                                breach_count: Some(r.breach_count),
                                                error: None,
                                            },
                                            Err(e) => crate::ipc::PwnedEntry {
                                                name,
                                                username,
                                                breach_count: None,
                                                error: Some(e.to_string()),
                                            },
                                        };
                                        {
                                            let mut p = progress_clone.lock().unwrap();
                                            p.results.push(entry);
                                            p.done = p.results.len();
                                        }
                                        ctx_clone.request_repaint();
                                    }
                                    {
                                        let mut p = progress_clone.lock().unwrap();
                                        p.finished = true;
                                    }
                                    ctx_clone.request_repaint();
                                });
                                *worker = Some(handle);
                            }
                        }
                        if ui
                            .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                            .clicked()
                        {
                            result = ModalResult::Close;
                        }
                    });
                } else {
                    // Running or finished — show progress + results.
                    if !finished {
                        ui.label(format!("Checked {} of {}…", done, total));
                        ctx.request_repaint_after(std::time::Duration::from_millis(200));
                    } else {
                        let bad = results
                            .iter()
                            .filter(|r| r.breach_count.unwrap_or(0) > 0)
                            .count();
                        let clean = results
                            .iter()
                            .filter(|r| r.breach_count == Some(0))
                            .count();
                        let errs = results.iter().filter(|r| r.error.is_some()).count();
                        ui.label(
                            egui::RichText::new(format!(
                                "Done. {} clean · {} compromised · {} error{}",
                                clean,
                                bad,
                                errs,
                                if errs == 1 { "" } else { "s" }
                            ))
                            .strong(),
                        );
                    }
                    ui.add_space(8.0);
                    // 240 px keeps the whole modal under ~440 px tall — safe
                    // for the smallest sensible window. Name+username gets
                    // truncated at 32 visible chars so a long URL doesn't
                    // push the right-aligned status off-screen.
                    egui::ScrollArea::vertical()
                        .max_height(240.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for r in &results {
                                ui.horizontal(|ui| {
                                    let user = if r.username.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({})", r.username)
                                    };
                                    let full = format!("{}{}", r.name, user);
                                    let label = truncate_chars(&full, 64);
                                    match (r.breach_count, &r.error) {
                                        (Some(0), _) => {
                                            ui.colored_label(COLOR_OK, "\u{2713}");
                                            ui.label(&label).on_hover_text(&full);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| ui.colored_label(COLOR_MUTED, "clean"),
                                            );
                                        }
                                        (Some(n), _) => {
                                            ui.colored_label(COLOR_ERROR, "\u{26a0}");
                                            ui.label(&label).on_hover_text(&full);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    ui.colored_label(
                                                        COLOR_ERROR,
                                                        format!(
                                                            "{} breach{}",
                                                            n,
                                                            if n == 1 { "" } else { "es" }
                                                        ),
                                                    )
                                                },
                                            );
                                        }
                                        (None, Some(e)) => {
                                            ui.colored_label(COLOR_MUTED, "?");
                                            ui.label(&label).on_hover_text(&full);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| ui.colored_label(
                                                    COLOR_MUTED,
                                                    truncate_chars(e, 48),
                                                ).on_hover_text(e.as_str()),
                                            );
                                        }
                                        _ => {}
                                    }
                                });
                            }
                        });
                    ui.add_space(12.0);
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                }
            }

            Modal::Export { with_config, result: out } => {
                ui.colored_label(
                    COLOR_MUTED,
                    "Copies your encrypted vault file to a backup. The file is \
                     already encrypted with your master password — safe to copy \
                     to a USB stick or cloud storage.",
                );
                ui.add_space(10.0);
                ui.checkbox(with_config, "Also include settings (hotkeys + HIBP toggle)")
                    .on_hover_text(
                        "Wraps the vault in a bundle that also carries config.json. \
                         When importing, you can choose to apply those settings on \
                         the new machine. Master password is NEVER in the export.",
                    );
                ui.add_space(10.0);
                match out {
                    None => {
                        if ui
                            .add_sized(
                                egui::vec2(140.0, 28.0),
                                egui::Button::new(
                                    egui::RichText::new("Export now").strong(),
                                )
                                .fill(COLOR_ACCENT),
                            )
                            .clicked()
                        {
                            *out = Some(do_export(*with_config));
                        }
                    }
                    Some(Ok(path)) => {
                        ui.colored_label(COLOR_OK, "\u{2713} Exported.");
                        ui.add_space(6.0);
                        ui.colored_label(COLOR_MUTED, "Saved to:");
                        let mut path_str = path.display().to_string();
                        ui.add(
                            egui::TextEdit::singleline(&mut path_str)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace)
                                .interactive(false)
                                .margin(egui::vec2(8.0, 6.0)),
                        );
                        ui.add_space(6.0);
                        if ui.button("Copy path").clicked() {
                            ctx.output_mut(|o| o.copied_text = path.display().to_string());
                        }
                    }
                    Some(Err(e)) => {
                        ui.colored_label(COLOR_ERROR, format!("Export failed: {}", e));
                    }
                }
                ui.add_space(12.0);
                if ui
                    .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                    .clicked()
                {
                    result = ModalResult::Close;
                }
            }

            Modal::Tokens => {
                let with_totp: Vec<&crate::storage::Account> = session
                    .accounts
                    .iter()
                    .filter(|a| !a.totp_secret.is_empty())
                    .collect();
                if with_totp.is_empty() {
                    ui.colored_label(
                        COLOR_MUTED,
                        "No accounts have a 2FA secret yet. Add one via \"+ New \
                         account\" → Quick-add 2FA (paste an otpauth:// URI or \
                         import its QR image).",
                    );
                } else {
                    ui.colored_label(
                        COLOR_MUTED,
                        "Live codes — refresh every 30s. Click a code to copy it.",
                    );
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        for acc in with_totp {
                            match crate::crypto::totp_code(&acc.totp_secret) {
                                Some((code, remaining)) => {
                                    ui.horizontal(|ui| {
                                        let pretty = if code.len() == 6 {
                                            format!("{} {}", &code[..3], &code[3..])
                                        } else {
                                            code.clone()
                                        };
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new(&pretty)
                                                        .monospace()
                                                        .size(22.0)
                                                        .color(egui::Color32::WHITE),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_text("Click to copy")
                                            .clicked()
                                        {
                                            ctx.output_mut(|o| o.copied_text = code.clone());
                                        }
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.colored_label(
                                                    if remaining <= 5 {
                                                        COLOR_ERROR
                                                    } else {
                                                        COLOR_MUTED
                                                    },
                                                    format!("{:>2}s", remaining),
                                                );
                                                ui.add_space(8.0);
                                                let nm = truncate_chars(&acc.name, 28);
                                                ui.label(nm).on_hover_text(&acc.name);
                                            },
                                        );
                                    });
                                    ui.separator();
                                }
                                None => {
                                    ui.horizontal(|ui| {
                                        ui.colored_label(COLOR_ERROR, "invalid secret");
                                        ui.label(truncate_chars(&acc.name, 28));
                                    });
                                    ui.separator();
                                }
                            }
                        }
                    });
                    // Keep the countdown live.
                    ctx.request_repaint_after(std::time::Duration::from_secs(1));
                }
                ui.add_space(12.0);
                if ui
                    .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                    .clicked()
                {
                    result = ModalResult::Close;
                }
            }

            Modal::Health => {
                let report = crate::health::analyze(&session.accounts);
                ui.colored_label(
                    COLOR_MUTED,
                    "Local-only — nothing leaves this machine. For breach \
                     checking against haveibeenpwned.com, use Audit instead.",
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{} accounts", report.total))
                            .strong(),
                    );
                    ui.colored_label(COLOR_MUTED, "·");
                    let wc = report.weak_count();
                    ui.colored_label(
                        if wc > 0 { COLOR_ERROR } else { COLOR_OK },
                        format!("{} weak", wc),
                    );
                    ui.colored_label(COLOR_MUTED, "·");
                    let rc = report.reused_count();
                    ui.colored_label(
                        if rc > 0 { COLOR_ERROR } else { COLOR_OK },
                        format!("{} reused", rc),
                    );
                });
                ui.add_space(10.0);

                if report.total == 0 {
                    ui.colored_label(COLOR_MUTED, "Vault is empty.");
                } else if report.all_clear() {
                    ui.colored_label(
                        COLOR_OK,
                        "\u{2713} No weak or reused passwords. Nice.",
                    );
                } else {
                    egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        let weak: Vec<&crate::health::EntryHealth> =
                            report.entries.iter().filter(|e| e.weak).collect();
                        if !weak.is_empty() {
                            ui.label(
                                egui::RichText::new("Weak passwords").strong(),
                            );
                            ui.colored_label(
                                COLOR_MUTED,
                                "Short or low-variety — replace with generated ones.",
                            );
                            ui.add_space(4.0);
                            for e in weak {
                                ui.horizontal(|ui| {
                                    ui.colored_label(COLOR_ERROR, "\u{2022}");
                                    let label = if e.username.is_empty() {
                                        truncate_chars(&e.name, 32)
                                    } else {
                                        format!(
                                            "{} ({})",
                                            truncate_chars(&e.name, 24),
                                            truncate_chars(&e.username, 18)
                                        )
                                    };
                                    ui.label(label);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(
                                            egui::Align::Center,
                                        ),
                                        |ui| {
                                            ui.colored_label(
                                                COLOR_MUTED,
                                                if e.bits == 0 {
                                                    "empty".to_string()
                                                } else {
                                                    format!("~{} bits", e.bits)
                                                },
                                            );
                                        },
                                    );
                                });
                            }
                            ui.add_space(12.0);
                        }

                        if !report.reused_groups.is_empty() {
                            ui.label(
                                egui::RichText::new("Reused passwords").strong(),
                            );
                            ui.colored_label(
                                COLOR_MUTED,
                                "Each group shares one password — a breach of \
                                 one breaches them all.",
                            );
                            ui.add_space(4.0);
                            for (gi, group) in
                                report.reused_groups.iter().enumerate()
                            {
                                ui.colored_label(
                                    COLOR_ERROR,
                                    format!(
                                        "Group {} — {} entries:",
                                        gi + 1,
                                        group.len()
                                    ),
                                );
                                for &idx in group {
                                    let e = &report.entries[idx];
                                    let label = if e.username.is_empty() {
                                        truncate_chars(&e.name, 36)
                                    } else {
                                        format!(
                                            "{} ({})",
                                            truncate_chars(&e.name, 26),
                                            truncate_chars(&e.username, 20)
                                        )
                                    };
                                    ui.label(format!("    \u{2022} {}", label));
                                }
                                ui.add_space(6.0);
                            }
                        }
                    });
                }

                ui.add_space(12.0);
                if ui
                    .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                    .clicked()
                {
                    result = ModalResult::Close;
                }
            }

            Modal::ImportForeign {
                path,
                chooser_rx,
                parsed,
                done,
            } => {
                if let Some(outcome) = done {
                    match outcome {
                        Ok(n) => ui.colored_label(
                            COLOR_OK,
                            format!("Imported {} account(s) into the vault.", n),
                        ),
                        Err(e) => ui.colored_label(
                            COLOR_ERROR,
                            format!("Import failed: {}", e),
                        ),
                    };
                    ui.add_space(12.0);
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                    return;
                }

                ui.colored_label(
                    COLOR_MUTED,
                    "Import a plaintext export from another password manager \
                     (Chrome/Edge, Firefox, Bitwarden, KeePassXC, 1Password — \
                     CSV, or Bitwarden JSON). Entries are merged into your \
                     current vault.",
                );
                ui.add_space(10.0);

                // Drain the file-picker worker if it finished.
                if let Some(rx) = chooser_rx.as_ref() {
                    if let Ok(res) = rx.try_recv() {
                        match res {
                            Ok(Some(p)) => {
                                *path = p.display().to_string();
                                *parsed = None;
                            }
                            Ok(None) => {}
                            Err(e) => *parsed = Some(Err(e)),
                        }
                        *chooser_rx = None;
                    } else {
                        ctx.request_repaint_after(
                            std::time::Duration::from_millis(150),
                        );
                    }
                }
                let picker_busy = chooser_rx.is_some();

                ui.label("File:");
                ui.horizontal(|ui| {
                    ui.add_sized(
                        egui::vec2(ui.available_width() - 110.0, 26.0),
                        egui::TextEdit::singleline(path)
                            .hint_text("path/to/passwords.csv")
                            .margin(egui::vec2(6.0, 4.0)),
                    );
                    let label = if picker_busy { "Opening…" } else { "Browse…" };
                    if ui
                        .add_enabled_ui(!picker_busy, |ui| {
                            ui.add_sized(
                                egui::vec2(100.0, 26.0),
                                egui::Button::new(label),
                            )
                        })
                        .inner
                        .clicked()
                    {
                        let (tx, rx) = std::sync::mpsc::channel();
                        let start_dir = std::env::var_os("HOME")
                            .map(std::path::PathBuf::from)
                            .unwrap_or_else(|| std::path::PathBuf::from("."));
                        std::thread::spawn(move || {
                            use std::process::Command;
                            let result: Result<
                                Option<std::path::PathBuf>,
                                String,
                            > = match Command::new("zenity")
                                .arg("--file-selection")
                                .arg("--title=Pick an exported password file")
                                .arg(format!("--filename={}/", start_dir.display()))
                                .arg("--file-filter=Exports | *.csv *.json")
                                .arg("--file-filter=All files | *")
                                .output()
                            {
                                Ok(out) if out.status.success() => {
                                    let s = String::from_utf8_lossy(&out.stdout)
                                        .trim_end_matches(['\n', '\r'])
                                        .to_string();
                                    if s.is_empty() {
                                        Ok(None)
                                    } else {
                                        Ok(Some(std::path::PathBuf::from(s)))
                                    }
                                }
                                Ok(_) => Ok(None),
                                Err(e)
                                    if e.kind()
                                        == std::io::ErrorKind::NotFound =>
                                {
                                    Err("zenity not installed (sudo apt \
                                         install zenity). Paste the path \
                                         manually for now."
                                        .into())
                                }
                                Err(e) => Err(e.to_string()),
                            };
                            let _ = tx.send(result);
                        });
                        *chooser_rx = Some(rx);
                    }
                });
                ui.add_space(10.0);

                if ui
                    .add_enabled_ui(!path.trim().is_empty() && !picker_busy, |ui| {
                        ui.add_sized(
                            egui::vec2(140.0, 28.0),
                            egui::Button::new("Load & preview"),
                        )
                    })
                    .inner
                    .clicked()
                {
                    *parsed = Some(match std::fs::read_to_string(path.trim()) {
                        Ok(text) => crate::importers::parse(&text),
                        Err(e) => Err(format!("Could not read file: {}", e)),
                    });
                }

                match parsed {
                    Some(Err(msg)) => {
                        ui.add_space(8.0);
                        ui.colored_label(COLOR_ERROR, msg.as_str());
                    }
                    Some(Ok((fmt, entries))) => {
                        ui.add_space(8.0);
                        ui.colored_label(
                            COLOR_OK,
                            format!(
                                "Detected {} — {} entr{}.",
                                fmt,
                                entries.len(),
                                if entries.len() == 1 { "y" } else { "ies" }
                            ),
                        );
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical()
                            .max_height(220.0)
                            .show(ui, |ui| {
                                for e in entries.iter() {
                                    ui.horizontal(|ui| {
                                        ui.label(truncate_chars(&e.name, 32));
                                        ui.with_layout(
                                            egui::Layout::right_to_left(
                                                egui::Align::Center,
                                            ),
                                            |ui| {
                                                if !e.username.is_empty() {
                                                    ui.colored_label(
                                                        COLOR_MUTED,
                                                        truncate_chars(
                                                            &e.username,
                                                            28,
                                                        ),
                                                    );
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                        ui.add_space(6.0);
                        ui.colored_label(
                            COLOR_MUTED,
                            "Passwords aren't shown. They're merged as-is — \
                             duplicates aren't removed.",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            let n = entries.len();
                            let imp = egui::Button::new(
                                egui::RichText::new(format!(
                                    "Import {} into vault",
                                    n
                                ))
                                .strong(),
                            )
                            .fill(COLOR_ACCENT)
                            .min_size(egui::vec2(180.0, 28.0));
                            if ui.add(imp).clicked() {
                                let accounts = entries
                                    .iter()
                                    .cloned()
                                    .map(crate::storage::Account::from);
                                *done = Some(
                                    session
                                        .add_accounts(accounts)
                                        .map_err(|e| e.to_string()),
                                );
                            }
                            if ui
                                .add_sized(
                                    egui::vec2(90.0, 28.0),
                                    egui::Button::new("Cancel"),
                                )
                                .clicked()
                            {
                                result = ModalResult::Close;
                            }
                        });
                    }
                    None => {
                        ui.add_space(12.0);
                        if ui
                            .add_sized(
                                egui::vec2(80.0, 28.0),
                                egui::Button::new("Cancel"),
                            )
                            .clicked()
                        {
                            result = ModalResult::Close;
                        }
                    }
                }
            }

            Modal::ReviewCaptures { captures, done } => {
                if let Some(outcome) = done {
                    match outcome {
                        Ok(n) => ui.colored_label(
                            COLOR_OK,
                            format!("Added {} captured account(s) to the vault.", n),
                        ),
                        Err(e) => ui.colored_label(
                            COLOR_ERROR,
                            format!("Could not add: {}", e),
                        ),
                    };
                    ui.add_space(12.0);
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                    return;
                }

                ui.colored_label(
                    COLOR_MUTED,
                    "The browser extension stashed these while the vault was \
                     locked. Anything that can reach the daemon can drop an \
                     entry here, so review before keeping them.",
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} captured credential(s)",
                        captures.len()
                    ))
                    .strong(),
                );
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        for c in captures.iter() {
                            ui.horizontal(|ui| {
                                ui.label(truncate_chars(&c.name, 30));
                                ui.with_layout(
                                    egui::Layout::right_to_left(
                                        egui::Align::Center,
                                    ),
                                    |ui| {
                                        if !c.username.is_empty() {
                                            ui.colored_label(
                                                COLOR_MUTED,
                                                truncate_chars(&c.username, 26),
                                            );
                                        }
                                    },
                                );
                            });
                            if !c.url.is_empty() {
                                ui.colored_label(
                                    COLOR_MUTED,
                                    format!("    {}", truncate_chars(&c.url, 48)),
                                );
                            }
                        }
                    });
                ui.add_space(6.0);
                ui.colored_label(
                    COLOR_MUTED,
                    "Passwords aren't shown. \"Keep\" merges them as new \
                     entries; \"Discard\" deletes the inbox unread.",
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let n = captures.len();
                    let keep = egui::Button::new(
                        egui::RichText::new(format!("Keep all {}", n)).strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(140.0, 28.0));
                    if ui.add(keep).clicked() {
                        let accounts = captures
                            .iter()
                            .cloned()
                            .map(crate::storage::Account::from);
                        match session.add_accounts(accounts) {
                            Ok(added) => {
                                let _ = crate::inbox::clear();
                                *done = Some(Ok(added));
                            }
                            Err(e) => *done = Some(Err(e.to_string())),
                        }
                    }
                    if ui
                        .add_sized(
                            egui::vec2(110.0, 28.0),
                            egui::Button::new("Discard all"),
                        )
                        .on_hover_text("Delete the captured items without saving")
                        .clicked()
                    {
                        let _ = crate::inbox::clear();
                        result = ModalResult::CloseWithInfo(
                            "Discarded captured credentials.".to_string(),
                        );
                    }
                });
            }

            Modal::Clients { message } => {
                let mut list = crate::auth::load();
                let mut changed = false;

                ui.colored_label(
                    COLOR_MUTED,
                    "Apps allowed to talk to the background service. \
                     Approve only something you just intentionally \
                     launched (e.g. you pressed the Save hotkey). Deny \
                     anything you don't recognize.",
                );
                ui.add_space(10.0);

                let mut pending: Vec<(String, crate::auth::PendingClient)> = list
                    .pending
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                pending.sort_by(|a, b| a.1.label.cmp(&b.1.label));
                ui.label(
                    egui::RichText::new(format!("Waiting ({})", pending.len()))
                        .strong(),
                );
                ui.add_space(2.0);
                if pending.is_empty() {
                    ui.colored_label(COLOR_MUTED, "Nothing waiting for approval.");
                } else {
                    for (id, p) in &pending {
                        ui.horizontal(|ui| {
                            ui.label(truncate_chars(&p.label, 30));
                            ui.colored_label(
                                COLOR_MUTED,
                                format!(
                                    "· {}",
                                    &id[..id.len().min(12)]
                                ),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(
                                    egui::Align::Center,
                                ),
                                |ui| {
                                    // Deny is the plain/easy action;
                                    // Approve is the deliberate one.
                                    if ui
                                        .add_sized(
                                            egui::vec2(64.0, 24.0),
                                            egui::Button::new("Deny"),
                                        )
                                        .clicked()
                                    {
                                        crate::auth::revoke(&mut list, id);
                                        *message = Some((
                                            format!("Denied {}.", p.label),
                                            false,
                                        ));
                                        changed = true;
                                    }
                                    if ui
                                        .add_sized(
                                            egui::vec2(80.0, 24.0),
                                            egui::Button::new(
                                                egui::RichText::new("Approve")
                                                    .strong(),
                                            )
                                            .fill(COLOR_ACCENT),
                                        )
                                        .clicked()
                                    {
                                        crate::auth::approve(&mut list, id);
                                        *message = Some((
                                            format!("Approved {}.", p.label),
                                            false,
                                        ));
                                        changed = true;
                                    }
                                },
                            );
                        });
                    }
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                let mut approved: Vec<(String, crate::auth::ApprovedClient)> =
                    list.approved
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                approved.sort_by(|a, b| a.1.label.cmp(&b.1.label));
                ui.label(
                    egui::RichText::new(format!(
                        "Approved ({})",
                        approved.len()
                    ))
                    .strong(),
                );
                ui.add_space(2.0);
                egui::ScrollArea::vertical().max_height(190.0).show(
                    ui,
                    |ui| {
                        for (id, c) in &approved {
                            ui.horizontal(|ui| {
                                ui.label(truncate_chars(&c.label, 34));
                                ui.with_layout(
                                    egui::Layout::right_to_left(
                                        egui::Align::Center,
                                    ),
                                    |ui| {
                                        if ui
                                            .add_sized(
                                                egui::vec2(80.0, 22.0),
                                                egui::Button::new("Revoke"),
                                            )
                                            .clicked()
                                        {
                                            crate::auth::revoke(
                                                &mut list, id,
                                            );
                                            *message = Some((
                                                format!(
                                                    "Revoked {}.",
                                                    c.label
                                                ),
                                                false,
                                            ));
                                            changed = true;
                                        }
                                    },
                                );
                            });
                        }
                    },
                );

                if changed {
                    if let Err(e) = crate::auth::save(&list) {
                        *message =
                            Some((format!("Save failed: {}", e), true));
                    }
                }
                if let Some((m, is_err)) = message {
                    ui.add_space(8.0);
                    ui.colored_label(
                        if *is_err { COLOR_ERROR } else { COLOR_OK },
                        m.as_str(),
                    );
                }

                ui.add_space(12.0);
                if ui
                    .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                    .clicked()
                {
                    result = ModalResult::Close;
                }
            }

            Modal::MobileSync {
                result: out,
                needs_master,
                master,
                show_master,
            } => {
                ui.colored_label(
                    COLOR_MUTED,
                    "Two-way merge the vault with an Android phone plugged in \
                     over USB. Same master password on both sides. Deletions \
                     propagate; newer edits win on conflict.",
                );
                ui.add_space(12.0);

                if let Some(r) = out {
                    match r {
                        Ok(stats) => {
                            ui.colored_label(COLOR_OK, "Sync completed.");
                            ui.add_space(6.0);
                            ui.label(format!("• Added to phone: {}", stats.added_from_a));
                            ui.label(format!("• Added to PC: {}", stats.added_from_b));
                            ui.label(format!("• Unchanged: {}", stats.unchanged));
                            if stats.resolved_conflicts > 0 {
                                ui.label(format!(
                                    "• Resolved conflicts (newer won): {}",
                                    stats.resolved_conflicts,
                                ));
                            }
                            if stats.deleted_on_a + stats.deleted_on_b > 0 {
                                ui.label(format!(
                                    "• Deletions propagated: {}",
                                    (stats.deleted_on_a + stats.deleted_on_b) / 2,
                                ));
                            }
                            ui.add_space(8.0);
                            ui.colored_label(
                                COLOR_MUTED,
                                "Lock & unlock the phone's app to see the \
                                 merged vault — its in-memory state is \
                                 still the pre-sync version.",
                            );
                        }
                        Err(msg) => {
                            ui.colored_label(COLOR_ERROR, msg.as_str());
                        }
                    }
                } else if !*needs_master {
                    ui.colored_label(
                        COLOR_MUTED,
                        "Make sure:\n  • Phone is plugged in over USB\n  \
                         • USB-debugging is enabled\n  • The phone has \
                         already imported the vault at least once",
                    );
                }

                // Master-password fallback. Shown when the fast path
                // failed because the phone's salt diverged (typical
                // cause: someone changed master on both sides
                // independently, even with the same password).
                if *needs_master {
                    ui.add_space(4.0);
                    ui.colored_label(
                        COLOR_ERROR,
                        "Phone's salt doesn't match — likely an independent \
                         master rotation. Enter the master password the \
                         phone is using so we can re-derive its key:",
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(master)
                                .password(!*show_master)
                                .hint_text("Phone's master password")
                                .desired_width(f32::INFINITY),
                        );
                    });
                    ui.checkbox(show_master, "Show password");
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if out.is_none() && !*needs_master {
                        // Idle — show the Run button.
                        if ui
                            .add_sized(
                                egui::vec2(110.0, 28.0),
                                egui::Button::new(
                                    egui::RichText::new("Run sync").strong(),
                                )
                                .fill(COLOR_ACCENT),
                            )
                            .on_hover_text(
                                "Pulls phone vault → merges → pushes back. \
                                 Takes a second or two.",
                            )
                            .clicked()
                        {
                            match crate::sync::run_mobile_sync(session) {
                                Ok(stats) => *out = Some(Ok(stats)),
                                Err(crate::sync::MobileSyncError::PhoneDecryptFailed) => {
                                    *needs_master = true;
                                }
                                Err(e) => *out = Some(Err(e.to_string())),
                            }
                        }
                    } else if out.is_none() && *needs_master {
                        // Master prompt up — retry button derives the key
                        // from the typed master.
                        if ui
                            .add_sized(
                                egui::vec2(160.0, 28.0),
                                egui::Button::new(
                                    egui::RichText::new("Retry with master").strong(),
                                )
                                .fill(COLOR_ACCENT),
                            )
                            .clicked()
                            && !master.is_empty()
                        {
                            match crate::sync::run_mobile_sync_with_master(
                                session,
                                master.as_bytes(),
                            ) {
                                Ok(stats) => {
                                    master.zeroize();
                                    *needs_master = false;
                                    *show_master = false;
                                    *out = Some(Ok(stats));
                                }
                                Err(crate::sync::MobileSyncError::PhoneDecryptFailed) => {
                                    // Wrong master typed — leave the
                                    // prompt up with an inline error.
                                    *out = Some(Err(
                                        "That master didn't decrypt the phone's vault. Try again."
                                            .to_string(),
                                    ));
                                }
                                Err(e) => *out = Some(Err(e.to_string())),
                            }
                        }
                    } else {
                        // After a run — let the user trigger another
                        // pass without closing the modal.
                        if ui
                            .add_sized(
                                egui::vec2(110.0, 28.0),
                                egui::Button::new("Run again"),
                            )
                            .clicked()
                        {
                            *out = None;
                            *needs_master = false;
                            master.zeroize();
                            *show_master = false;
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Close"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });
            }

            Modal::Import {
                path,
                merge,
                apply_config,
                password,
                show_password,
                result: out,
                chooser_rx,
            } => {
                ui.colored_label(
                    COLOR_MUTED,
                    "Restore from a backup file (raw vault or bundle).",
                );
                ui.add_space(6.0);
                if ui
                    .button("Switching from another password manager? Import a CSV / JSON export →")
                    .on_hover_text(
                        "Chrome/Edge, Firefox, Bitwarden, KeePassXC, 1Password",
                    )
                    .clicked()
                {
                    result = ModalResult::Replace(Box::new(Modal::ImportForeign {
                        path: String::new(),
                        chooser_rx: None,
                        parsed: None,
                        done: None,
                    }));
                    return;
                }
                ui.add_space(10.0);

                // Drain the picker thread if it has a result ready. Done
                // before rendering so the path field reflects the latest.
                if let Some(rx) = chooser_rx.as_ref() {
                    if let Ok(res) = rx.try_recv() {
                        match res {
                            Ok(Some(p)) => *path = p.display().to_string(),
                            Ok(None) => {} // user cancelled
                            Err(e) => *out = Some(Err(format!(
                                "File picker failed: {}. Paste the path manually instead.",
                                e
                            ))),
                        }
                        *chooser_rx = None;
                    } else {
                        // Picker still running — keep repainting so we
                        // notice the moment it returns.
                        ctx.request_repaint_after(std::time::Duration::from_millis(150));
                    }
                }
                let picker_busy = chooser_rx.is_some();

                // File picker row
                ui.label("File:");
                ui.horizontal(|ui| {
                    ui.add_sized(
                        egui::vec2(ui.available_width() - 110.0, 26.0),
                        egui::TextEdit::singleline(path)
                            .hint_text("path/to/passwort-vault-….json")
                            .margin(egui::vec2(6.0, 4.0)),
                    );
                    let browse_label = if picker_busy { "Opening…" } else { "Browse…" };
                    let browse_btn = egui::Button::new(browse_label);
                    let resp = ui.add_enabled_ui(!picker_busy, |ui| {
                        ui.add_sized(egui::vec2(100.0, 26.0), browse_btn)
                    });
                    if resp.inner.clicked() {
                        let (tx, rx) = std::sync::mpsc::channel();
                        let start_dir = std::env::var_os("HOME")
                            .map(std::path::PathBuf::from)
                            .unwrap_or_else(|| std::path::PathBuf::from("."));
                        std::thread::spawn(move || {
                            // Shell out to `zenity` — installed on every
                            // GNOME / Cinnamon / MATE system as part of the
                            // base. It's a tiny, sync, native GTK dialog
                            // that doesn't need an async runtime, doesn't
                            // depend on xdg-desktop-portal being healthy,
                            // and plays nicely with egui's own X11
                            // connection. We run it in a worker thread so
                            // the GUI stays responsive while the user
                            // browses.
                            use std::process::Command;
                            let result: Result<Option<std::path::PathBuf>, String> =
                                match Command::new("zenity")
                                    .arg("--file-selection")
                                    .arg("--title=Pick a passwort backup file")
                                    .arg(format!(
                                        "--filename={}/",
                                        start_dir.display()
                                    ))
                                    .arg("--file-filter=Passwort backup | *.json")
                                    .arg("--file-filter=All files | *")
                                    .output()
                                {
                                    Ok(out) if out.status.success() => {
                                        let s = String::from_utf8_lossy(&out.stdout)
                                            .trim_end_matches(['\n', '\r'])
                                            .to_string();
                                        if s.is_empty() {
                                            Ok(None)
                                        } else {
                                            Ok(Some(std::path::PathBuf::from(s)))
                                        }
                                    }
                                    // zenity exits non-zero on cancel — that's fine.
                                    Ok(_) => Ok(None),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
                                        "zenity not installed (sudo apt install zenity). \
                                         Paste the path manually for now."
                                            .into(),
                                    ),
                                    Err(e) => Err(e.to_string()),
                                };
                            let _ = tx.send(result);
                        });
                        *chooser_rx = Some(rx);
                    }
                });
                ui.add_space(10.0);

                // Mode selector
                ui.label("Mode:");
                ui.horizontal(|ui| {
                    ui.radio_value(merge, false, "Replace");
                    ui.radio_value(merge, true, "Merge");
                });
                ui.colored_label(
                    COLOR_MUTED,
                    if *merge {
                        "Add imported accounts to your current vault. \
                         Existing entries with the same (name, username) are \
                         overwritten by the imported value. Requires the \
                         vault to be unlocked already (it is)."
                    } else {
                        "Wipe the current vault and use only the imported one. \
                         Your current vault is backed up to vault.json.pre-import \
                         first. The daemon will be locked; re-unlock with the \
                         master password used at the time of export."
                    },
                );
                ui.add_space(10.0);

                ui.checkbox(
                    apply_config,
                    "Apply settings from bundle (if file is a bundle, not a raw vault)",
                );
                ui.add_space(10.0);

                if *merge {
                    ui.label("Master password for the imported file:");
                    ui.colored_label(
                        COLOR_MUTED,
                        "If the export came from this machine, it's the same as your current one.",
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::singleline(password)
                            .password(!*show_password)
                            .desired_width(f32::INFINITY)
                            .margin(egui::vec2(8.0, 6.0)),
                    );
                    ui.checkbox(show_password, "Show password");
                    ui.add_space(8.0);
                }

                ui.horizontal(|ui| {
                    let go = egui::Button::new(
                        egui::RichText::new(if *merge { "Merge" } else { "Replace" })
                            .strong(),
                    )
                    .fill(COLOR_ACCENT)
                    .min_size(egui::vec2(100.0, 28.0));
                    if ui.add(go).clicked() {
                        if path.trim().is_empty() {
                            *out = Some(Err("Pick a file first.".into()));
                        } else if *merge && password.is_empty() {
                            *out = Some(Err("Master password required for merge.".into()));
                        } else {
                            *out = Some(do_import(
                                session,
                                path.trim(),
                                *merge,
                                *apply_config,
                                password,
                            ));
                            password.zeroize();
                            *password = String::new();
                        }
                    }
                    if ui
                        .add_sized(egui::vec2(80.0, 28.0), egui::Button::new("Cancel"))
                        .clicked()
                    {
                        result = ModalResult::Close;
                    }
                });

                if let Some(out) = out {
                    ui.add_space(10.0);
                    match out {
                        Ok(msg) => ui.colored_label(COLOR_OK, msg.as_str()),
                        Err(msg) => ui.colored_label(COLOR_ERROR, msg.as_str()),
                    };
                }
            }
            }
            });
        });

    result
}

/// "Quick add 2FA" row: paste an `otpauth://` URI or import its QR image,
/// and we fill in name / username / TOTP secret automatically. Used by
/// both the Add and Edit modals. `scope` disambiguates the transient
/// egui-memory keys so the two modals don't share a buffer.
fn totp_quick_add_row(
    ui: &mut egui::Ui,
    scope: &str,
    name: &mut String,
    username: &mut String,
    totp_secret: &mut String,
) {
    let uri_id = egui::Id::new(("totp_uri_buf", scope));
    let status_id = egui::Id::new(("totp_status", scope));
    let mut uri: String =
        ui.data_mut(|d| d.get_temp::<String>(uri_id).unwrap_or_default());
    let mut status: Option<(String, bool)> =
        ui.data_mut(|d| d.get_temp::<(String, bool)>(status_id));

    let apply = |text: &str,
                 name: &mut String,
                 username: &mut String,
                 totp_secret: &mut String|
     -> (String, bool) {
        match crate::crypto::parse_otpauth_uri(text) {
            Some(p) => {
                *totp_secret = p.secret;
                if name.trim().is_empty() {
                    *name = if !p.issuer.is_empty() {
                        p.issuer.clone()
                    } else {
                        p.account.clone()
                    };
                }
                if username.trim().is_empty() && !p.account.is_empty() {
                    *username = p.account.clone();
                }
                let warn = if p.nonstandard {
                    " (note: site uses non-default algorithm/digits/period — codes may not match)"
                } else {
                    ""
                };
                (format!("Loaded 2FA secret{}", warn), p.nonstandard)
            }
            None => (
                "Not a valid otpauth:// URI (need an otpauth://totp/… string or its QR)"
                    .to_string(),
                true,
            ),
        }
    };

    ui.colored_label(
        COLOR_MUTED,
        "Quick-add 2FA — paste the otpauth:// URI or import its QR image:",
    );
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut uri)
                .hint_text("otpauth://totp/Issuer:account?secret=…")
                .desired_width(ui.available_width() - 190.0)
                .margin(egui::vec2(6.0, 4.0)),
        );
        if ui.add_sized(egui::vec2(70.0, 24.0), egui::Button::new("Apply")).clicked()
            && !uri.trim().is_empty()
        {
            status = Some(apply(uri.trim(), name, username, totp_secret));
        }
        if ui
            .add_sized(egui::vec2(110.0, 24.0), egui::Button::new("QR image…"))
            .clicked()
        {
            // Synchronous zenity pick. The native dialog is itself modal,
            // so a brief main-window freeze while it's open is expected
            // and fine. zenity returns promptly on pick/cancel.
            use std::process::Command;
            let start = std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            match Command::new("zenity")
                .arg("--file-selection")
                .arg("--title=Pick a 2FA QR-code image")
                .arg(format!("--filename={}/", start.display()))
                .arg("--file-filter=Images | *.png *.jpg *.jpeg *.gif *.bmp *.webp")
                .arg("--file-filter=All files | *")
                .output()
            {
                Ok(out) if out.status.success() => {
                    let p = String::from_utf8_lossy(&out.stdout)
                        .trim_end_matches(['\n', '\r'])
                        .to_string();
                    if !p.is_empty() {
                        match crate::qr::decode_file(std::path::Path::new(&p)) {
                            Ok(text) => {
                                status = Some(apply(
                                    text.trim(),
                                    name,
                                    username,
                                    totp_secret,
                                ))
                            }
                            Err(e) => status = Some((e, true)),
                        }
                    }
                }
                Ok(_) => {} // cancelled
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    status = Some((
                        "zenity not installed (sudo apt install zenity)".to_string(),
                        true,
                    ))
                }
                Err(e) => status = Some((e.to_string(), true)),
            }
        }
    });
    if let Some((msg, is_err)) = &status {
        let color = if *is_err { COLOR_ERROR } else { COLOR_OK };
        ui.colored_label(color, msg.as_str());
    }

    ui.data_mut(|d| {
        d.insert_temp(uri_id, uri);
        match &status {
            Some(s) => d.insert_temp(status_id, s.clone()),
            None => {}
        }
    });
}

/// Truncate `s` to at most `max` characters; if it's longer, keep the
/// first `max - 1` chars and append "…". Counts unicode characters, not
/// bytes, so multi-byte names don't break.
fn truncate_chars(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{}\u{2026}", head)
}

/// Humanize a unix-epoch-seconds string (as stored in password history)
/// into a coarse "… ago", with no date dependency.
fn ago(epoch: &str) -> String {
    let then: u64 = match epoch.parse() {
        Ok(v) => v,
        Err(_) => return "unknown".to_string(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = now.saturating_sub(then);
    if s < 60 {
        "just now".to_string()
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else if s < 86_400 {
        format!("{}h ago", s / 3600)
    } else {
        format!("{}d ago", s / 86_400)
    }
}

/// Synchronous helper used by the Export modal. Mirrors `cmd_export` in
/// ipc.rs but returns a Result the GUI can render without doing process exit.
/// `with_config=true` writes a bundle (vault + config); false writes the
/// raw EncryptedVault.
fn do_export(with_config: bool) -> Result<std::path::PathBuf, String> {
    let src = crate::storage::vault_path();
    if !src.exists() {
        return Err(format!("no vault to export at {}", src.display()));
    }
    let stamp = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let dest = home.join(format!(
        "passwort-vault-{}{}.json",
        stamp,
        if with_config { "-bundle" } else { "" }
    ));
    if dest.exists() {
        return Err(format!(
            "refusing to overwrite existing file {}",
            dest.display()
        ));
    }
    if with_config {
        let raw = std::fs::read_to_string(&src).map_err(|e| e.to_string())?;
        let vault = crate::storage::parse_encrypted(&raw)
            .ok_or_else(|| "current vault is not the expected format".to_string())?;
        let cfg = app_config::load();
        let json = crate::portable::serialize_bundle(&vault, Some(&cfg))
            .map_err(|e| e.to_string())?;
        std::fs::write(&dest, json).map_err(|e| e.to_string())?;
    } else {
        std::fs::copy(src, &dest).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
    }
    Ok(dest)
}

/// Synchronous helper used by the Import modal. Returns a human-readable
/// success or error message.
///
/// In MERGE mode the daemon's already-unlocked session is mutated: we
/// decrypt the imported vault with `password` and append every account
/// whose (name, username) pair isn't already present. The current key is
/// kept (not the imported file's key).
///
/// In REPLACE mode we write the imported encrypted vault verbatim to
/// disk (same shape the daemon expects), back up the previous vault to
/// `vault.json.pre-import`, and instruct the user to re-unlock.
fn do_import(
    session: &mut crate::session::Session,
    path: &str,
    merge: bool,
    apply_config: bool,
    password: &str,
) -> Result<String, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read failed: {}", e))?;
    let parsed = crate::portable::parse(&data).ok_or_else(|| {
        "file is not a valid passwort backup (neither a bundle nor a raw vault)".to_string()
    })?;
    let (vault, src_config) = match parsed {
        crate::portable::Parsed::Bundle(b) => (b.vault, b.config),
        crate::portable::Parsed::RawVault(v) => (v, None),
    };

    let mut messages: Vec<String> = Vec::new();

    if merge {
        let imported = crate::session::decrypt_accounts(&vault, password.as_bytes())
            .map_err(|_| "wrong master password for the imported file".to_string())?;
        match session.merge_accounts(imported) {
            Ok((added, skipped)) => messages.push(format!(
                "Merged: {} added, {} skipped (duplicates by name + username).",
                added, skipped
            )),
            Err(e) => return Err(format!("merge save failed: {}", e)),
        }
    } else {
        let dest = crate::storage::vault_path();
        if dest.exists() {
            let mut backup_os = dest.as_os_str().to_owned();
            backup_os.push(".pre-import");
            let backup = std::path::PathBuf::from(backup_os);
            let _ = std::fs::remove_file(&backup);
            std::fs::copy(dest, &backup).map_err(|e| format!("backup failed: {}", e))?;
        } else if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let vault_json = serde_json::to_string_pretty(&vault).map_err(|e| e.to_string())?;
        std::fs::write(dest, vault_json).map_err(|e| format!("write failed: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                dest,
                std::fs::Permissions::from_mode(0o600),
            );
        }
        messages.push(
            "Vault replaced. Close & reopen the app, then unlock with the imported file's master password."
                .to_string(),
        );
    }

    if apply_config {
        match src_config {
            Some(cfg) => {
                app_config::save(&cfg).map_err(|e| format!("config write failed: {}", e))?;
                messages.push("Settings applied (hotkeys + HIBP toggle).".to_string());
            }
            None => messages.push(
                "(no config in the file — \"Apply settings\" was ignored.)".to_string(),
            ),
        }
    }

    Ok(messages.join(" "))
}

fn egui_key_to_config_key(k: egui::Key) -> Option<String> {
    use egui::Key::*;
    let s = match k {
        A => "a", B => "b", C => "c", D => "d", E => "e", F => "f",
        G => "g", H => "h", I => "i", J => "j", K => "k", L => "l",
        M => "m", N => "n", O => "o", P => "p", Q => "q", R => "r",
        S => "s", T => "t", U => "u", V => "v", W => "w", X => "x",
        Y => "y", Z => "z",
        Num0 => "0", Num1 => "1", Num2 => "2", Num3 => "3", Num4 => "4",
        Num5 => "5", Num6 => "6", Num7 => "7", Num8 => "8", Num9 => "9",
        F1 => "f1", F2 => "f2", F3 => "f3", F4 => "f4",
        F5 => "f5", F6 => "f6", F7 => "f7", F8 => "f8",
        F9 => "f9", F10 => "f10", F11 => "f11", F12 => "f12",
        Space => "space",
        Enter => "enter",
        _ => return None,
    };
    Some(s.to_string())
}
