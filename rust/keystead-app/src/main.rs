#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about_cmd;
mod audit_cmd;
mod backup_cmd;
mod clipboard;
mod commands;
mod config;
mod connect_cmd;
mod emergency_card_cmd;
mod family_cmd;
mod hello;
mod i18n_cmd;
mod onboarding_cmd;
mod update_cmd;
mod icons_cmd;
mod import_cmd;
mod panel_cmd;
mod plugins_cmd;
mod rescue_cmd;
mod security;
mod share_cmd;
mod ssh_agent_cmd;
#[cfg(windows)]
mod ssh_channels;
#[cfg(windows)]
mod winsys;
#[cfg(windows)]
mod browser_url;
#[cfg(windows)]
mod quick_cmd;
mod state;

use std::sync::Arc;
use tauri::{Manager, WindowEvent};

/// Sprzątanie przed zamknięciem: zlecone zapisy muszą się dokończyć, a sekrety zniknąć ze schowka.
pub(crate) fn shutdown(st: &state::AppState) {
    st.saver.flush();
    clipboard::clear();
    connect_cmd::cleanup();
    ssh_agent_cmd::stop();
    #[cfg(windows)]
    quick_cmd::stop_hotkeys();
    keystead_core::attachments::cleanup_temp_copies();
}

fn main() {
    keystead_core::attachments::cleanup_temp_copies();
    keystead_core::i18n::set_language(&keystead_core::i18n::preferred_language());
    let state = Arc::new(state::AppState::new());
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(state.clone())
        .setup(move |app| {
            state::set_app_handle(app.handle().clone());
            security::probe_hello(state.clone());
            security::start_watchdog(state.clone());
            #[cfg(windows)]
            quick_cmd::start();
            update_cmd::start();
            Ok(())
        })
        .on_window_event(|window, event| {
            // tylko okno główne – zamknięcie panelu czy okienka szybkiego dostępu niczego nie sprząta
            if let (WindowEvent::CloseRequested { .. }, "main") = (event, window.label()) {
                shutdown(&window.app_handle().state::<Arc<state::AppState>>());
            }
        })
        .invoke_handler(tauri::generate_handler![
            i18n_cmd::i18n_catalog,
            about_cmd::about_info,
            onboarding_cmd::onboarding_state,
            onboarding_cmd::onboarding_done,
            onboarding_cmd::vault_file_exists,
            about_cmd::open_about_file,
            update_cmd::update_state,
            update_cmd::check_app_update,
            update_cmd::install_app_update,
            i18n_cmd::set_ui_language,
            commands::app_info,
            commands::forget_recent,
            commands::check_master_password,
            commands::open_vault,
            commands::create_vault,
            commands::open_with_recovery_code,
            commands::lock,
            commands::server_open,
            commands::server_create,
            commands::server_enroll,
            commands::server_confirm_totp,
            commands::server_fetch_certificate,
            commands::server_trust_certificate,
            commands::server_discover,
            commands::server_forget,
            commands::sync_status,
            commands::sync_poll,
            commands::sync_resolve,
            commands::sync_history,
            commands::sync_restore,
            commands::vault_overview,
            commands::list_entries,
            commands::get_entry,
            commands::save_entry,
            commands::delete_entry,
            commands::restore_entry,
            commands::purge_entry,
            commands::toggle_favorite,
            commands::duplicate_entry,
            commands::add_category,
            commands::rename_vault,
            commands::update_settings,
            commands::copy_text,
            commands::copy_field,
            commands::totp_code,
            commands::parse_otpauth,
            commands::generator_options,
            commands::save_generator_options,
            commands::generate_password,
            commands::password_strength,
            commands::change_master_password,
            commands::add_recovery_code,
            commands::remove_recovery_code,
            commands::add_attachment,
            commands::open_attachment,
            commands::save_attachment,
            commands::remove_attachment,
            commands::export_encrypted_copy,
            security::security_info,
            security::set_lock_on_session_lock,
            security::hello_login_state,
            security::hello_unlock,
            security::hello_after_unlock,
            security::hello_enable,
            security::hello_disable,
            security::vault_needs_yubikey,
            security::yubikey_devices,
            security::yubikey_enable,
            security::yubikey_disable,
            security::org_sync,
            security::org_key_accept,
            backup_cmd::backup_settings,
            backup_cmd::backup_save,
            backup_cmd::backup_test,
            backup_cmd::backup_run,
            backup_cmd::cloud_login,
            backup_cmd::cloud_login_cancel,
            backup_cmd::cloud_logout,
            backup_cmd::oauth_clients,
            backup_cmd::oauth_clients_save,
            plugins_cmd::plugins_catalog,
            plugins_cmd::set_plugins,
            plugins_cmd::templates_list,
            plugins_cmd::template_save,
            plugins_cmd::template_delete,
            plugins_cmd::password_qr,
            plugins_cmd::capture_guard,
            plugins_cmd::qr_read_clipboard,
            plugins_cmd::qr_read_file,
            plugins_cmd::handoff_start,
            plugins_cmd::handoff_stop,
            rescue_cmd::rescue_domino,
            rescue_cmd::rescue_steps,
            rescue_cmd::rescue_cases,
            rescue_cmd::rescue_set_done,
            rescue_cmd::rescue_finish,
            rescue_cmd::rescue_generate,
            rescue_cmd::rescue_save_password,
            emergency_card_cmd::emergency_card_save,
            icons_cmd::site_icons,
            icons_cmd::site_icons_setting,
            icons_cmd::set_site_icons,
            #[cfg(windows)]
            quick_cmd::quick_context,
            #[cfg(windows)]
            quick_cmd::quick_search,
            #[cfg(windows)]
            quick_cmd::quick_pick,
            #[cfg(windows)]
            quick_cmd::quick_confirm_warning,
            #[cfg(windows)]
            quick_cmd::quick_close,
            #[cfg(windows)]
            quick_cmd::hotkeys_get,
            #[cfg(windows)]
            quick_cmd::hotkeys_set,
            panel_cmd::panel_toggle,
            panel_cmd::panel_is_open,
            panel_cmd::panel_select,
            ssh_agent_cmd::ssh_agent_status,
            ssh_agent_cmd::ssh_agent_set_confirm,
            ssh_agent_cmd::ssh_confirm,
            ssh_agent_cmd::ssh_entry_key,
            ssh_agent_cmd::ssh_copy_public,
            ssh_agent_cmd::ssh_key_inspect,
            ssh_agent_cmd::ssh_key_generate,
            ssh_agent_cmd::ssh_key_read_file,
            ssh_agent_cmd::ssh_copy_public_line,
            connect_cmd::connect_entry,
            connect_cmd::connect_prefs,
            connect_cmd::connect_prefs_save,
            share_cmd::share_available,
            share_cmd::share_create,
            share_cmd::share_list,
            share_cmd::share_revoke,
            share_cmd::share_copy_link,
            family_cmd::family_info,
            family_cmd::family_set_name,
            family_cmd::family_parse_card,
            family_cmd::family_add_contact,
            family_cmd::family_remove_contact,
            family_cmd::family_open_package,
            family_cmd::family_accept_package,
            family_cmd::family_recipients,
            family_cmd::family_seal,
            family_cmd::family_card_qr,
            family_cmd::family_copy,
            family_cmd::family_read_clipboard,
            family_cmd::family_read_file,
            family_cmd::family_save_file,
            import_cmd::import_formats,
            import_cmd::import_detect,
            import_cmd::import_analyze,
            import_cmd::import_apply,
            import_cmd::import_delete_source,
            import_cmd::tidy_preview,
            import_cmd::tidy_apply,
            audit_cmd::run_audit,
            audit_cmd::watch_tick,
            audit_cmd::set_breach_consent,
            audit_cmd::breach_consent,
            audit_cmd::security_report_tick,
        ])
        .run(tauri::generate_context!())
        .expect("błąd uruchomienia KeyStead");
}
