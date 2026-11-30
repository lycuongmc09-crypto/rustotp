//! RustOTP - an offline TOTP authenticator.
//!
//! Pure Rust UI (Slint) + pure Rust crypto (rustotp-core). No network,
//! no permissions, secrets stay in the app-private data directory.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustotp_core::{decode_secret, group_code, normalize_secret, totp_code};
use serde::{Deserialize, Serialize};
use slint::{Model, VecModel};

slint::include_modules!();

const DEFAULT_DIGITS: u32 = 6;
const DEFAULT_PERIOD: u32 = 30;
const LOG_INFO: i32 = 4;
const LOG_ERROR: i32 = 6;

/// Writes to logcat so crashes and startup problems show up in adb logcat.
#[cfg(target_os = "android")]
fn log_line(level: i32, message: &str) {
    use std::ffi::CString;

    extern "C" {
        fn __android_log_write(
            prio: i32,
            tag: *const std::os::raw::c_char,
            text: *const std::os::raw::c_char,
        ) -> i32;
    }

    if let (Ok(tag), Ok(text)) = (CString::new("RustOTP"), CString::new(message)) {
        unsafe {
            __android_log_write(level, tag.as_ptr(), text.as_ptr());
        }
    }
}

#[cfg(not(target_os = "android"))]
fn log_line(_level: i32, message: &str) {
    eprintln!("{message}");
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        log_line(LOG_ERROR, &format!("PANIC: {info}"));
    }));
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct StoredAccount {
    issuer: String,
    label: String,
    secret: String,
    #[serde(default = "default_digits")]
    digits: u32,
    #[serde(default = "default_period")]
    period: u32,
}

fn default_digits() -> u32 {
    DEFAULT_DIGITS
}

fn default_period() -> u32 {
    DEFAULT_PERIOD
}

struct AppState {
    accounts: Vec<StoredAccount>,
    selected: usize,
    path: Option<PathBuf>,
    model: Rc<VecModel<AccountEntry>>,
    last_second: u64,
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn remaining_seconds(period: u32, now: u64) -> (u64, u64) {
    let period = period.clamp(1, 300) as u64;
    (period - (now % period), period)
}

fn current_code(account: &StoredAccount, now: u64) -> String {
    match decode_secret(&account.secret) {
        Some(key) => totp_code(&key, now, account.digits.clamp(1, 9), account.period.clamp(1, 300)),
        None => "------".to_string(),
    }
}

fn build_entry(index: usize, account: &StoredAccount, now: u64) -> AccountEntry {
    let (remaining, period) = remaining_seconds(account.period, now);
    AccountEntry {
        index: index as i32,
        issuer: account.issuer.as_str().into(),
        label: account.label.as_str().into(),
        code: group_code(&current_code(account, now)).as_str().into(),
        seconds_left: remaining as i32,
        fraction: (remaining as f32) / (period as f32),
    }
}

fn summary(accounts: &[StoredAccount]) -> String {
    match accounts.len() {
        0 => "Chưa có tài khoản".to_string(),
        1 => "1 tài khoản · mã tự làm mới mỗi 30s".to_string(),
        n => format!("{n} tài khoản · mã tự làm mới mỗi 30s"),
    }
}

/// Recomputes the visible codes. Returns immediately unless the current second
/// changed, so the 250 ms timer never triggers pointless redraws.
fn refresh(ui: &AppWindow, state: &mut AppState) {
    let now = unix_secs();
    if now == state.last_second && state.model.row_count() == state.accounts.len() {
        return;
    }

    let count_changed = state.model.row_count() != state.accounts.len();
    let rows: Vec<AccountEntry> = state
        .accounts
        .iter()
        .enumerate()
        .map(|(index, account)| build_entry(index, account, now))
        .collect();

    if count_changed {
        state.model = Rc::new(VecModel::from(rows));
        let model: slint::ModelRc<AccountEntry> = state.model.clone().into();
        ui.set_entries(model);
        ui.set_summary_text(summary(&state.accounts).as_str().into());
    } else {
        for (index, row) in rows.into_iter().enumerate() {
            state.model.set_row_data(index, row);
        }
    }
    state.last_second = now;

    if let Some(account) = state.accounts.get(state.selected) {
        let (remaining, period) = remaining_seconds(account.period, now);
        ui.set_detail_issuer(account.issuer.as_str().into());
        ui.set_detail_label(account.label.as_str().into());
        ui.set_detail_code(group_code(&current_code(account, now)).as_str().into());
        ui.set_detail_seconds(format!("còn lại {remaining}s").as_str().into());
        ui.set_detail_fraction((remaining as f32) / (period as f32));
    }
}

fn load_accounts(path: Option<&Path>) -> Vec<StoredAccount> {
    let Some(path) = path else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_accounts(state: &AppState) {
    let Some(path) = state.path.as_deref() else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string_pretty(&state.accounts) {
        if let Err(err) = std::fs::write(path, text) {
            log_line(LOG_ERROR, &format!("cannot write accounts: {err}"));
        }
    }
}

fn clear_form(ui: &AppWindow) {
    ui.set_form_issuer("".into());
    ui.set_form_label("".into());
    ui.set_form_secret("".into());
    ui.set_form_status("".into());
}

/// Starts the whole app. data_dir is the app-private storage directory.
pub fn run(data_dir: Option<PathBuf>) {
    install_panic_hook();
    log_line(LOG_INFO, "starting RustOTP");

    let path = data_dir.map(|dir| dir.join("accounts.json"));
    let accounts = load_accounts(path.as_deref());

    let ui = AppWindow::new().expect("cannot create the Slint window");
    log_line(LOG_INFO, "window created");

    let state = Rc::new(RefCell::new(AppState {
        accounts,
        selected: 0,
        path,
        model: Rc::new(VecModel::from(Vec::<AccountEntry>::new())),
        last_second: u64::MAX,
    }));

    {
        let st = state.borrow();
        ui.set_summary_text(summary(&st.accounts).as_str().into());
        log_line(LOG_INFO, &format!("loaded {} account(s)", st.accounts.len()));
    }

    {
        let weak = ui.as_weak();
        let state = state.clone();
        ui.on_select_entry(move |index| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            {
                let mut st = state.borrow_mut();
                if index >= 0 && (index as usize) < st.accounts.len() {
                    st.selected = index as usize;
                }
                st.last_second = u64::MAX;
                refresh(&ui, &mut st);
            }
            ui.set_view(1);
        });
    }

    {
        let weak = ui.as_weak();
        let state = state.clone();
        ui.on_add_entry(move |issuer, label, secret| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let normalized = normalize_secret(secret.as_str());
            if decode_secret(&normalized).is_none() {
                ui.set_form_status("Secret không hợp lệ: cần chuỗi Base32 (A-Z, 2-7).".into());
                return;
            }
            let issuer_text = issuer.as_str().trim().to_string();
            let label_text = label.as_str().trim().to_string();
            {
                let mut st = state.borrow_mut();
                st.accounts.push(StoredAccount {
                    issuer: if issuer_text.is_empty() {
                        "Tài khoản".to_string()
                    } else {
                        issuer_text
                    },
                    label: if label_text.is_empty() {
                        "2FA".to_string()
                    } else {
                        label_text
                    },
                    secret: normalized,
                    digits: DEFAULT_DIGITS,
                    period: DEFAULT_PERIOD,
                });
                save_accounts(&st);
                st.selected = st.accounts.len().saturating_sub(1);
                st.last_second = u64::MAX;
                refresh(&ui, &mut st);
            }
            clear_form(&ui);
            ui.set_view(0);
        });
    }

    {
        let weak = ui.as_weak();
        let state = state.clone();
        ui.on_delete_entry(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            {
                let mut st = state.borrow_mut();
                if st.selected < st.accounts.len() {
                    let index = st.selected;
                    st.accounts.remove(index);
                    if st.selected >= st.accounts.len() && !st.accounts.is_empty() {
                        st.selected = st.accounts.len() - 1;
                    }
                    save_accounts(&st);
                }
                st.last_second = u64::MAX;
                refresh(&ui, &mut st);
            }
            ui.set_view(0);
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_open_add(move || {
            if let Some(ui) = weak.upgrade() {
                clear_form(&ui);
                ui.set_view(2);
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_back(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_view(0);
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_reset_form(move || {
            if let Some(ui) = weak.upgrade() {
                clear_form(&ui);
            }
        });
    }

    // Keeps every visible code in sync with the wall clock. refresh() is a
    // no-op unless the second actually changed.
    let timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        let state = state.clone();
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(250),
            move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                let mut st = state.borrow_mut();
                refresh(&ui, &mut st);
            },
        );
    }

    if let Err(err) = ui.run() {
        log_line(LOG_ERROR, &format!("UI event loop failed: {err}"));
    }
    drop(timer);
    log_line(LOG_INFO, "app exited");
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let data_dir = app.internal_data_path();
    log_line(LOG_INFO, "android_main: initializing Slint");
    if let Err(err) = slint::android::init(app) {
        log_line(LOG_ERROR, &format!("cannot initialize the Android backend: {err}"));
        return;
    }
    log_line(LOG_INFO, "Slint backend ready");
    run(data_dir);
}
