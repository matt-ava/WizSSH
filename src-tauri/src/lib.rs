pub mod audit;
pub mod core;
pub mod docker;
pub mod hooks;
pub mod ipc;
pub mod mcp;
pub mod monitor;
pub mod policy;
pub mod security;
pub mod snapshots;
pub mod ssh;
pub mod storage;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::Manager;
use tokio::sync::{Mutex, RwLock};

use audit::SqliteAuditSink;
use ipc::{
    add_bookmark, add_fast_auto_approve_rule, cancel_transfer, check_session_health, delete_command_snippet, delete_saved_host,
    docker_container_action, docker_container_logs, docker_get_overview, evaluate_path_preview,
    evaluate_path_with_profile, evaluate_paths_batch, export_audit_filtered, export_audit_script,
    export_policy_bundle, forget_known_host, get_app_info, get_context_actions, get_mcp_info,
    get_saved_host_secret, get_server_vitals, get_service_logs, get_shell_history,
    get_system_health, hide_ssh_host, import_policy_bundle, list_audit_events, list_bookmarks,
    list_command_snippets, list_file_snapshots, list_hidden_ssh_hosts, list_policy_presets,
    list_saved_hosts, list_sessions, list_ssh_config_hosts, ping_mcp_bridge, preview_diff,
    pty_close, pty_open, pty_resize, pty_write, query_audit_events, remove_bookmark,
    reset_policy_profile, resolve_hitl_approval, revoke_sudo, rollback_file_snapshot,
    rotate_mcp_token_cmd, save_command_snippet, save_host_profile, save_policy_profile,
    set_auto_approve, set_session_environment, set_sudo_password, sftp_chmod, sftp_download_file, sftp_list_dir,
    sftp_mkdir, sftp_read_file, sftp_read_file_safe, sftp_read_file_tail, sftp_remove, sftp_rename,
    sftp_save_file, sftp_upload_file, ssh_connect, ssh_disconnect, ssh_exec_command, ssh_folder_sizes,
    ssh_reconnect, ssh_search_files, toggle_break_glass, toggle_pin_path, trigger_hitl_demo,
    unhide_ssh_host,
    update_active_context, verify_audit_integrity, AppState, TauriUiEmitter,
};
use mcp::{start_mcp_server, DesktopApprovalChannel, McpContext};
use policy::LocalPolicyProvider;
use security::{
    ensure_private_dir, load_or_create_mcp_token, KnownHostsStore, OsKeyringProvider,
    SecretRedactor,
};
use snapshots::SnapshotStore;
use ssh::manager::SessionManager;
use storage::WorkspaceStorage;

fn app_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("WizSSH")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "wizssh=debug,info".into()),
        )
        .init();

    let data_dir = app_data_dir();
    let _ = ensure_private_dir(&data_dir);
    let policy_provider = Arc::new(
        LocalPolicyProvider::load_from_dir(Some(data_dir.join("policies")))
            .expect("failed to load policy presets"),
    );
    let known_hosts = Arc::new(KnownHostsStore::load(data_dir.join("known_hosts.json")));
    let sessions = Arc::new(SessionManager::new(known_hosts.clone()));
    let snapshots = Arc::new(
        SnapshotStore::open(data_dir.join("snapshots.db")).expect("failed to open snapshot store"),
    );
    let audit =
        Arc::new(SqliteAuditSink::open(data_dir.join("audit.db")).expect("failed to open audit db"));
    let storage = Arc::new(
        WorkspaceStorage::open(data_dir.join("workspace.db"))
            .expect("failed to open workspace db"),
    );
    let credentials = Arc::new(OsKeyringProvider::new("dev.wizssh.app"));
    let should_quit = Arc::new(AtomicBool::new(false));
    let tray_ready = Arc::new(AtomicBool::new(false));
    let should_quit_setup = should_quit.clone();
    let tray_ready_setup = tray_ready.clone();
    let should_quit_win = should_quit.clone();
    let tray_ready_win = tray_ready.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            let emitter: Arc<dyn mcp::UiEventEmitter> = Arc::new(TauriUiEmitter {
                app: app.handle().clone(),
            });
            let approval = Arc::new(DesktopApprovalChannel::new(emitter.clone()));
            let initial_token = tauri::async_runtime::block_on(load_or_create_mcp_token(
                credentials.as_ref(),
                &data_dir,
            ));
            let mcp_token = Arc::new(RwLock::new(initial_token));

            let mcp_ctx = Arc::new(McpContext {
                sessions: sessions.clone(),
                policies: policy_provider.clone(),
                audit: audit.clone(),
                snapshots: snapshots.clone(),
                storage: storage.clone(),
                credentials: credentials.clone(),
                approval: approval.clone(),
                redactor: Arc::new(SecretRedactor::new()),
                emitter: emitter.clone(),
                token: mcp_token.clone(),
            });

            let state = AppState {
                data_dir,
                policy_provider,
                sessions,
                known_hosts,
                snapshots,
                audit,
                approval,
                storage,
                credentials,
                emitter,
                mcp_token,
                mcp_info: RwLock::new(None),
                active_transfers: Arc::new(Mutex::new(HashMap::new())),
            };
            app.manage(state);

            // System tray so closing the window hides WizSSH instead of killing active SSH sessions & local MCP
            let show_item = MenuItem::with_id(app, "show", "Show WizSSH", true, None::<&str>);
            let mcp_item = MenuItem::with_id(
                app,
                "mcp_status",
                "Local MCP: 127.0.0.1:38471",
                false,
                None::<&str>,
            );
            let sep_item = PredefinedMenuItem::separator(app);
            let quit_item = MenuItem::with_id(app, "quit", "Quit WizSSH", true, None::<&str>);
            if let (Ok(show_i), Ok(mcp_i), Ok(sep_i), Ok(quit_i)) =
                (show_item, mcp_item, sep_item, quit_item)
            {
                if let Ok(menu) = Menu::with_items(app, &[&show_i, &mcp_i, &sep_i, &quit_i]) {
                    let mut tray_builder = TrayIconBuilder::with_id("wizssh-tray")
                        .tooltip("WizSSH — Local SSH & MCP Firewall")
                        .menu(&menu)
                        .show_menu_on_left_click(false)
                        .on_menu_event(move |app_handle, event| match event.id().as_ref() {
                            "show" => {
                                if let Some(win) = app_handle.get_webview_window("main") {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                            "quit" => {
                                should_quit_setup.store(true, Ordering::SeqCst);
                                let sessions = app_handle.state::<AppState>().sessions.clone();
                                tauri::async_runtime::block_on(async move {
                                    sessions.disconnect_all().await;
                                });
                                app_handle.exit(0);
                            }
                            _ => {}
                        })
                        .on_tray_icon_event(|tray, event| {
                            if let TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            } = event
                            {
                                if let Some(win) = tray.app_handle().get_webview_window("main") {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                        });
                    if let Some(icon) = app.default_window_icon() {
                        tray_builder = tray_builder.icon(icon.clone());
                    }
                    match tray_builder.build(app) {
                        Ok(_) => {
                            tray_ready_setup.store(true, Ordering::SeqCst);
                        }
                        Err(e) => {
                            tracing::warn!("System tray unavailable; close will exit normally: {e}");
                        }
                    }
                }
            }

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                match start_mcp_server(mcp_ctx, 38471).await {
                    Ok(info) => {
                        tracing::info!("Local MCP server listening at {}", info.url);
                        let st = handle.state::<AppState>();
                        *st.mcp_info.write().await = Some(info);
                    }
                    Err(e) => {
                        tracing::error!("Failed to start local MCP server: {e}");
                    }
                }
            });

            Ok(())
        })
        .on_window_event(move |window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                if !should_quit_win.load(Ordering::SeqCst) && tray_ready_win.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                    tracing::info!("Window hidden to system tray; SSH sessions and local MCP server remain active.");
                } else {
                    let sessions = window.state::<AppState>().sessions.clone();
                    tauri::async_runtime::block_on(async move {
                        sessions.disconnect_all().await;
                    });
                }
            }
            tauri::WindowEvent::Focused(true) => {
                let _ = window.request_user_attention(None);
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            get_mcp_info,
            rotate_mcp_token_cmd,
            ping_mcp_bridge,
            list_policy_presets,
            save_policy_profile,
            reset_policy_profile,
            export_policy_bundle,
            import_policy_bundle,
            evaluate_path_preview,
            evaluate_paths_batch,
            evaluate_path_with_profile,
            list_ssh_config_hosts,
            forget_known_host,
            ssh_connect,
            ssh_reconnect,
            check_session_health,
            ssh_disconnect,
            list_sessions,
            set_session_environment,
            toggle_break_glass,
            set_auto_approve,
            add_fast_auto_approve_rule,
            set_sudo_password,
            revoke_sudo,
            update_active_context,
            toggle_pin_path,
            sftp_list_dir,
            sftp_read_file,
            sftp_read_file_safe,
            sftp_read_file_tail,
            preview_diff,
            sftp_save_file,
            list_file_snapshots,
            rollback_file_snapshot,
            sftp_mkdir,
            sftp_rename,
            sftp_remove,
            sftp_chmod,
            cancel_transfer,
            sftp_upload_file,
            sftp_download_file,
            ssh_exec_command,
            ssh_search_files,
            ssh_folder_sizes,
            get_server_vitals,
            get_system_health,
            get_service_logs,
            docker_get_overview,
            docker_container_logs,
            docker_container_action,
            get_context_actions,
            list_audit_events,
            export_audit_script,
            query_audit_events,
            verify_audit_integrity,
            export_audit_filtered,
            resolve_hitl_approval,
            pty_open,
            pty_close,
            pty_write,
            pty_resize,
            list_saved_hosts,
            save_host_profile,
            get_saved_host_secret,
            delete_saved_host,
            list_bookmarks,
            add_bookmark,
            remove_bookmark,
            list_hidden_ssh_hosts,
            hide_ssh_host,
            unhide_ssh_host,
            get_shell_history,
            list_command_snippets,
            save_command_snippet,
            delete_command_snippet,
            trigger_hitl_demo
        ])
        .run(tauri::generate_context!())
        .expect("error while running WizSSH application");
}
