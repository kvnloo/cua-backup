// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use cua_driver_core::desktop_state::desktop;
use cua_driver_core::os_backend::{Answer, Refusal};
use serde_json::Value;
use std::path::PathBuf;

pub(super) async fn launch(launch: cua_driver_core::os_backend::Launch) -> Result<Answer, Refusal> {
    // Every lease and demotion below belongs to this launch: a driver
    // activation after this point is not undone.
    let watch = cua_driver_core::desktop_state::UndoWatch::arm();
    let cua_driver_core::os_backend::Launch {
        bundle_id,
        name,
        urls,
        webkit_inspector_port,
        creates_new_instance,
        additional_arguments,
        ..
    } = launch;
    let mut located = None;
    let mut response_bundle_id = bundle_id.clone();
    let response_requested_name = name.clone();
    let urls: Vec<_> = urls.into_iter().map(normalize_launch_url).collect();
    if additional_arguments
        .iter()
        .any(|argument| argument == super::check_permissions::PERMISSIONS_HOST_REQUEST_ARG)
    {
        return Err(protected_host_launch_refusal());
    }
    if bundle_id.is_none() && name.is_none() {
        return Err(Refusal::failed(
            "Provide either bundle_id or name to identify the app to launch.",
        ));
    }
    if bundle_id.as_deref().is_some_and(is_cua_driver_bundle_id) {
        return Err(protected_host_launch_refusal());
    }
    if let Some(ref bid) = bundle_id {
        if crate::apps::resolve_bundle_id_to_locator(bid).is_none() {
            return Err(launch_refusal(
                "APP_NOT_INSTALLED",
                format!("No installed macOS app found for bundle_id '{bid}'."),
                serde_json::json!({ "bundle_id": bid }),
            ));
        }
    } else if let Some(n) = name.as_deref() {
        let locator = crate::apps::locate_by_name(n).map_err(|miss| name_miss_refusal(n, &miss))?;
        response_bundle_id = locator.bundle_id();
        if response_bundle_id
            .as_deref()
            .is_some_and(is_cua_driver_bundle_id)
        {
            return Err(protected_host_launch_refusal());
        }
        located = Some(locator);
    }
    preflight_file_urls(&urls)?;

    // Build env dict for webkit inspector.
    let mut env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(port) = webkit_inspector_port {
        env.insert(
            "WEBKIT_INSPECTOR_SERVER".to_string(),
            format!("127.0.0.1:{port}"),
        );
        env.insert("TAURI_WEBVIEW_AUTOMATION".to_string(), "1".to_string());
    }

    let port_summary = {
        let mut s = String::new();
        if let Some(port) = webkit_inspector_port {
            s.push_str(&format!("\nWebKit inspector available on port {port}."));
        }
        s
    };

    // Guard synchronous activations before LaunchServices reports the pid.
    let prior_frontmost = crate::key_focus_guard::KEY_FOCUS.prior();
    let activation_cursor = prior_frontmost
        .map(|_| crate::key_focus_guard::KEY_FOCUS.activation_cursor())
        .unwrap_or(0);
    let finder_folder_handoff = response_bundle_id.as_deref().is_some_and(|bundle_id| {
        additional_arguments.is_empty()
            && env.is_empty()
            && !creates_new_instance
            && crate::apps::finder_folder_handoff(bundle_id, &urls)
    });

    // Finder's synchronous folder-open selector must be allowed to activate
    // long enough to perform the request. Use the ordinary targeted
    // post-launch guard to restore the prior foreground app immediately.
    let wildcard_lease = prior_frontmost
        .filter(|_| !finder_folder_handoff)
        .and_then(|prior| {
            crate::key_focus_guard::KEY_FOCUS.suppress(
                None,
                None,
                prior,
                "launch_app.pre",
                watch.clone(),
            )
        });

    // Opening files can trigger a second activation after startup.
    let slow_launch_path = !urls.is_empty()
        || !additional_arguments.is_empty()
        || !env.is_empty()
        || creates_new_instance;

    // Move the launch closure inputs into spawn_blocking. The blocking task
    // returns `(outcome, app_identity, windows, is_cold_chromium)`. Suppression
    // upgrade happens AFTER the blocking call returns (back on the async
    // runtime), handing quiet launches straight to the background watchdog.
    let no_handoff = !slow_launch_path;
    let launch_result = cua_driver_core::desktop_state::spawn_blocking(move || {
        let outcome = if no_handoff {
            if let Some(ref bid) = bundle_id {
                crate::apps::launch_app_outcome(bid)?
            } else {
                let located = located.expect("a name resolves before launch");
                crate::apps::launch_located_outcome(located)?
            }
        } else {
            let pre_pids = (!finder_folder_handoff && !creates_new_instance).then(|| {
                crate::apps::all_pids()
                    .into_iter()
                    .collect::<std::collections::HashSet<i32>>()
            });
            let pid = if let Some(ref bid) = bundle_id {
                crate::apps::launch_with_urls_by_bundle(
                    bid,
                    &urls,
                    &additional_arguments,
                    &env,
                    creates_new_instance,
                )?
            } else {
                let located = located.expect("a name resolves before launch");
                crate::apps::launch_with_urls_located(
                    located,
                    &urls,
                    &additional_arguments,
                    &env,
                    creates_new_instance,
                )?
            };
            let cold_launched = !finder_folder_handoff
                && (creates_new_instance
                    || pre_pids.is_none_or(|pids| pids.is_empty() || !pids.contains(&pid)));
            crate::apps::nsworkspace::OpenOutcome {
                pid,
                reused_running: false,
                cold_launched,
            }
        };

        let pid = outcome.pid;
        let windows = resolve_windows_for_pid(pid, outcome.reused_running);
        let app_identity = crate::apps::app_identity_for_pid(pid);
        let is_cold_chromium = !outcome.reused_running
            && outcome.cold_launched
            && !finder_folder_handoff
            && crate::apps::bundles_chromium_runtime(pid);

        Ok::<_, anyhow::Error>((outcome, app_identity, windows, is_cold_chromium))
    })
    .await;

    let self_activation_suppressed = match (&launch_result, prior_frontmost) {
        (Ok(Ok((outcome, _, _, is_cold_chromium))), Some(prior))
            if outcome.pid != prior && watch.is_armed() =>
        {
            Some(
                protect_launch(
                    outcome.pid,
                    prior,
                    watch,
                    wildcard_lease,
                    slow_launch_path,
                    outcome.reused_running,
                    *is_cold_chromium,
                    activation_cursor,
                )
                .await,
            )
        }
        _ => None,
    };

    match launch_result {
        Ok(Ok((outcome, app_identity, windows, _))) => {
            let pid = outcome.pid;
            let (app_name, bid) = response_identity(
                app_identity.as_ref(),
                response_bundle_id.as_deref(),
                response_requested_name.as_deref(),
            );

            // The app can exit during the window poll or the focus guard.
            Ok(launched(Launched {
                pid,
                running: crate::apps::process_exists(pid).is_ok(),
                app_name,
                bundle_id: bid,
                port_summary,
                windows,
                self_activation_suppressed,
            }))
        }
        Ok(Err(e)) => Err(launch_failure(&e)),
        Err(e) => Err(Refusal::task(e)),
    }
}

/// What a launch LaunchServices accepted came to.
struct Launched {
    pid: i32,
    running: bool,
    app_name: String,
    bundle_id: String,
    port_summary: String,
    windows: Vec<crate::windows::WindowInfo>,
    self_activation_suppressed: Option<bool>,
}

fn launched(launched: Launched) -> Answer {
    let Launched {
        pid,
        running,
        app_name,
        bundle_id: bid,
        port_summary,
        mut windows,
        self_activation_suppressed,
    } = launched;
    let mut summary = format!("Launched {app_name} (pid {pid}) in background.{port_summary}");
    if !running {
        windows.clear();
        summary = format!(
            "Launched {app_name}, but its process has already exited. {}",
            cua_driver_core::os_backend::LAUNCH_EXITED
        );
    } else if windows.is_empty() {
        summary.push(' ');
        summary.push_str(cua_driver_core::os_backend::LAUNCH_WITHOUT_WINDOW);
    }

    if !windows.is_empty() {
        summary.push_str("\n\nWindows:");
        for w in &windows {
            let title = if w.title.is_empty() {
                "(no title)".to_owned()
            } else {
                format!("\"{}\"", w.title)
            };
            summary.push_str(&format!("\n- {title} [window_id: {}]", w.window_id));
        }
        summary.push_str(&format!(
            "\n→ Call get_window_state(pid: {pid}, window_id) to inspect."
        ));
    }

    let windows_json: Vec<Value> = windows
        .iter()
        .map(super::list_windows::window_record_json)
        .collect();

    let mut structured = serde_json::json!({
        "pid": pid,
        "bundle_id": bid,
        "name": app_name,
        "windows": windows_json,
        "launch_state": launch_state(true, running, !windows.is_empty()),
    });
    // Only emit `self_activation_suppressed` when the
    // belt-and-braces demotion check actually ran. `None`
    // means the launch didn't enter the focus-steal path
    // (no prior frontmost, or pid == prior) — surfacing
    // a stale `false` would be misleading.
    if let Some(suppressed) = self_activation_suppressed {
        structured["self_activation_suppressed"] = serde_json::Value::Bool(suppressed);
    }
    Answer::new(summary, structured)
}

fn is_cua_driver_bundle_id(bundle_id: &str) -> bool {
    matches!(bundle_id, "com.trycua.driver" | "com.trycua.driver.local")
}

fn protected_host_launch_refusal() -> Refusal {
    launch_refusal(
        "PROTECTED_HOST_ENTRYPOINT",
        "launch_app cannot launch Cua Driver's protected host; operating-system permission UI must originate outside the agent tool stream".to_owned(),
        serde_json::json!({}),
    )
}

// ── Blocking helpers ──────────────────────────────────────────────────────────

const FAST_SUPPRESS_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const SLOW_SUPPRESS_WAIT: std::time::Duration = std::time::Duration::from_millis(2500);
const FAST_WATCHDOG_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);
const REUSED_WATCHDOG_LIMIT: std::time::Duration = std::time::Duration::from_millis(500);
const SLOW_WATCHDOG_LIMIT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LaunchProtectionInput {
    reused_running: bool,
    slow: bool,
    is_frontmost: bool,
    saw_activation: bool,
    is_cold_chromium: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LaunchProtectionPlan {
    sync_wait: std::time::Duration,
    run_restore_loop: bool,
    spawn_watchdog: bool,
    watchdog_limit: std::time::Duration,
}

fn launch_protection_plan(input: LaunchProtectionInput) -> LaunchProtectionPlan {
    let is_cold_chromium = !input.reused_running && input.is_cold_chromium;
    if input.is_frontmost || input.saw_activation || is_cold_chromium {
        return LaunchProtectionPlan {
            sync_wait: if input.slow {
                SLOW_SUPPRESS_WAIT
            } else {
                FAST_SUPPRESS_WAIT
            },
            run_restore_loop: true,
            spawn_watchdog: input.slow,
            watchdog_limit: SLOW_WATCHDOG_LIMIT,
        };
    }
    LaunchProtectionPlan {
        sync_wait: std::time::Duration::ZERO,
        run_restore_loop: false,
        spawn_watchdog: true,
        watchdog_limit: if input.slow {
            SLOW_WATCHDOG_LIMIT
        } else if input.reused_running {
            REUSED_WATCHDOG_LIMIT
        } else {
            FAST_WATCHDOG_LIMIT
        },
    }
}

async fn protect_launch_with<SleepFut, RestoreFut, Lease>(
    plan: LaunchProtectionPlan,
    watch: &cua_driver_core::desktop_state::UndoWatch,
    post_lease: Option<Lease>,
    sleep_for: impl FnOnce(std::time::Duration) -> SleepFut,
    restore_and_check: impl FnOnce() -> RestoreFut,
    spawn_watchdog: impl FnOnce(std::time::Duration, Option<Lease>),
) -> bool
where
    SleepFut: std::future::Future<Output = ()>,
    RestoreFut: std::future::Future<Output = bool>,
{
    if plan.run_restore_loop {
        if !plan.sync_wait.is_zero() {
            sleep_for(plan.sync_wait).await;
        }
        drop(post_lease);
        let suppressed = restore_and_check().await;
        if plan.spawn_watchdog && watch.is_armed() {
            spawn_watchdog(plan.watchdog_limit, None);
        }
        return suppressed;
    }
    if plan.spawn_watchdog && watch.is_armed() {
        spawn_watchdog(plan.watchdog_limit, post_lease);
    } else {
        drop(post_lease);
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn protect_launch(
    pid: i32,
    prior: i32,
    watch: cua_driver_core::desktop_state::UndoWatch,
    wildcard: Option<crate::focus::undo::SuppressionLease>,
    slow: bool,
    reused_running: bool,
    is_cold_chromium: bool,
    activation_cursor: u64,
) -> bool {
    use std::time::Duration;
    // Overlap the leases so no notification slips between them.
    let lease = crate::key_focus_guard::KEY_FOCUS.suppress(
        Some(pid),
        None,
        prior,
        "launch_app.post",
        watch.clone(),
    );
    drop(wildcard);
    let saw_activation =
        crate::key_focus_guard::KEY_FOCUS.saw_activation_since(pid, activation_cursor);
    let is_frontmost = crate::apps::frontmost_pid_fresh() == Some(pid);
    let plan = launch_protection_plan(LaunchProtectionInput {
        reused_running,
        slow,
        is_frontmost,
        saw_activation,
        is_cold_chromium,
    });
    protect_launch_with(
        plan,
        &watch,
        lease,
        // Electron may raise again 700–2000 ms after an open-file event.
        tokio::time::sleep,
        || async {
            for _ in 0..5 {
                if !watch.is_armed()
                    || crate::apps::frontmost_pid_fresh() != Some(pid)
                    || !watch.may_undo(crate::hid_activity::user_switched_recently)
                {
                    break;
                }
                crate::apps::reactivate_app(prior);
                // Until the front moved back; the focus change wakes the read.
                let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
                loop {
                    let before = desktop().snapshot();
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() || crate::apps::frontmost_pid_fresh() != Some(pid) {
                        break;
                    }
                    let tick = left.min(Duration::from_millis(50));
                    desktop().changed_since(before, tick).await;
                }
            }
            crate::apps::frontmost_pid_fresh() != Some(pid)
        },
        |limit, handoff_lease| {
            let watchdog_watch = watch.clone();
            // Overlap the watchdog lease with any handed-off post-launch lease
            // so late activations cannot slip through the transition.
            let watchdog_lease = crate::key_focus_guard::KEY_FOCUS.suppress(
                Some(pid),
                None,
                prior,
                "launch_app.watchdog",
                watchdog_watch.clone(),
            );
            drop(handoff_lease);
            tokio::spawn(async move {
                let _lease = watchdog_lease;
                let period = Duration::from_millis(250);
                watchdog_watch
                    .watch_launch(
                        period,
                        period,
                        limit,
                        || crate::apps::frontmost_pid_fresh() == Some(pid),
                        crate::hid_activity::user_switched_recently,
                        || {
                            crate::apps::reactivate_app(prior);
                            false
                        },
                    )
                    .await;
            });
        },
    )
    .await
}

fn snapshot_launch_windows(pid: i32) -> Vec<crate::windows::WindowInfo> {
    let mut found = crate::windows::pid_windows_with_space_snapshot(pid, false).windows;
    found.retain(|w| w.bounds.width > 1.0 && w.bounds.height > 1.0);
    crate::windows::prefer_layer0(&mut found);
    rank_launch_windows(&mut found);
    found
}

fn resolve_windows_for_pid_with(
    reused_running: bool,
    mut snapshot: impl FnMut() -> Vec<crate::windows::WindowInfo>,
) -> Vec<crate::windows::WindowInfo> {
    if reused_running {
        return snapshot();
    }
    use std::time::Duration;
    // Retry loop: LaunchServices returns before WindowServer has registered
    // the new windows. Poll up to 5x100ms.
    let deadline = std::time::Instant::now() + Duration::from_millis(400);
    desktop()
        .poll(deadline, Duration::from_millis(100), || {
            let found = snapshot();
            (!found.is_empty()).then_some(found)
        })
        .unwrap_or_default()
}

fn resolve_windows_for_pid(pid: i32, reused_running: bool) -> Vec<crate::windows::WindowInfo> {
    resolve_windows_for_pid_with(reused_running, || snapshot_launch_windows(pid))
}

fn rank_launch_windows(windows: &mut [crate::windows::WindowInfo]) {
    windows.sort_by_key(|window| std::cmp::Reverse(!window.title.trim().is_empty()));
}

/// A name that resolves to no app is `APP_NOT_INSTALLED`, one that fits
/// several equally well `APP_NAME_AMBIGUOUS`; both carry the closest names.
fn name_miss_refusal(name: &str, miss: &cua_driver_core::app_names::NameMiss) -> Refusal {
    launch_refusal(
        if miss.ambiguous {
            "APP_NAME_AMBIGUOUS"
        } else {
            "APP_NOT_INSTALLED"
        },
        crate::apps::name_miss_message(name, miss),
        serde_json::json!({ "name": name, "suggestions": miss.suggestions }),
    )
}

fn launch_refusal(code: &'static str, message: String, details: Value) -> Refusal {
    Refusal::reported(message, details).with("error", code)
}

fn launch_state(requested: bool, process_running: bool, window_ready: bool) -> serde_json::Value {
    serde_json::json!({
        "requested": requested,
        "process_running": process_running,
        "window_ready": window_ready,
    })
}

fn response_identity(
    app_identity: Option<&crate::apps::PidIdentity>,
    requested_bundle_id: Option<&str>,
    requested_name: Option<&str>,
) -> (String, String) {
    let bundle_id = app_identity
        .and_then(|app| app.bundle_id.as_deref())
        .filter(|value| !value.is_empty())
        .or(requested_bundle_id)
        .unwrap_or("?")
        .to_owned();

    let name = app_identity
        .and_then(|app| app.name.as_deref())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| requested_app_name(requested_name, requested_bundle_id));

    (name, bundle_id)
}

fn requested_app_name(requested_name: Option<&str>, requested_bundle_id: Option<&str>) -> String {
    if let Some(name) = requested_name.filter(|name| Some(*name) != requested_bundle_id) {
        let file_name = std::path::Path::new(name)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(name);
        return file_name
            .strip_suffix(".app")
            .unwrap_or(file_name)
            .to_owned();
    }

    requested_bundle_id
        .and_then(|bundle_id| bundle_id.rsplit('.').next())
        .filter(|name| !name.is_empty())
        .unwrap_or("?")
        .to_owned()
}

fn launch_failure(error: &anyhow::Error) -> Refusal {
    use crate::apps::nsworkspace::LaunchError;

    let (code, requested) = if let Some(launch_error) = error.downcast_ref::<LaunchError>() {
        match launch_error {
            LaunchError::Cocoa(_) => ("NSWORKSPACE_LAUNCH_FAILED", true),
            LaunchError::NoApp => ("LAUNCH_RESULT_MISSING", true),
            LaunchError::Timeout => ("LAUNCH_CALLBACK_TIMEOUT", true),
            LaunchError::BadUrl(_) => ("APP_URL_INVALID", false),
            // The clean launch process did not start or did not answer, so
            // no launch is known to have been requested.
            LaunchError::Helper(_) => ("LAUNCH_HELPER_FAILED", false),
        }
    } else {
        ("LAUNCH_FAILED", false)
    };

    launch_refusal(
        code,
        format!("Launch failed: {error:#}"),
        serde_json::json!({
            "launch_state": launch_state(requested, false, false),
        }),
    )
}

fn preflight_file_urls(urls: &[String]) -> Result<(), Refusal> {
    for raw in urls {
        let Some(path) = local_file_target(raw) else {
            continue;
        };
        if !path.exists() {
            return Err(launch_refusal(
                "FILE_NOT_FOUND",
                format!(
                    "Local launch_app url target does not exist: {}",
                    path.display()
                ),
                serde_json::json!({
                    "url": raw,
                    "path": path.display().to_string(),
                }),
            ));
        }
    }
    Ok(())
}

fn normalize_launch_url(raw: String) -> String {
    local_file_target(&raw)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or(raw)
}

fn local_file_target(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() {
        return Some(PathBuf::from(raw));
    }
    if let Some(rest) = raw.strip_prefix("file://") {
        let path = rest.strip_prefix("localhost").unwrap_or(rest);
        let decoded = percent_decode_path(path);
        return Some(expand_tilde(&decoded));
    }
    let looks_like_url = raw.contains(':') && !raw.starts_with('/') && !raw.starts_with('~');
    if looks_like_url {
        return None;
    }
    Some(expand_tilde(raw))
}

fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn percent_decode_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                decoded.push((high << 4) | low);
                i += 3;
                continue;
            }
        }

        decoded.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_cua_driver_bundle_id, launch_failure, launched, local_file_target, name_miss_refusal,
        normalize_launch_url, preflight_file_urls, rank_launch_windows, response_identity,
        Launched,
    };
    use cua_driver_core::app_names::NameMiss;
    use cua_driver_core::tool::Tool;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn a_name_two_apps_answer_to_is_refused_with_both() {
        let result = name_miss_refusal(
            "Adobe InDesign",
            &NameMiss {
                ambiguous: true,
                suggestions: vec!["Adobe InDesign 2025".into(), "Adobe InDesign 2026".into()],
            },
        );
        let structured = result.fields();
        assert_eq!(structured["error"], "APP_NAME_AMBIGUOUS");
        assert_eq!(
            structured["suggestions"],
            json!(["Adobe InDesign 2025", "Adobe InDesign 2026"])
        );

        let result = name_miss_refusal(
            "note",
            &NameMiss {
                ambiguous: false,
                suggestions: vec!["Keynote".into()],
            },
        );
        let structured = result.fields();
        assert_eq!(structured["error"], "APP_NOT_INSTALLED");
        assert_eq!(structured["suggestions"], json!(["Keynote"]));
    }

    /// #10334: `process_running` comes from the process, not from the launch
    /// request having been accepted.
    #[test]
    fn an_app_that_has_exited_is_not_reported_running() {
        let report = |pid, windows| {
            launched(Launched {
                pid,
                running: crate::apps::process_exists(pid).is_ok(),
                app_name: "ExitNow".into(),
                bundle_id: "com.example.ExitNow".into(),
                port_summary: String::new(),
                windows,
                self_activation_suppressed: None,
            })
        };
        // Gone before the call returned: LaunchServices still gives its pid.
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let exited = child.id() as i32;
        child.wait().unwrap();
        // Gone before LaunchServices answered: it reports -1.
        for pid in [-1, exited] {
            let result = report(pid, vec![window(7, "Gone", 300., 200.)]);
            let text = &result.summary;
            assert!(text.contains("already exited"), "{text}");
            let data = &result.facts;
            assert_eq!(data["launch_state"]["process_running"], false, "{pid}");
            assert_eq!(data["launch_state"]["window_ready"], false, "{pid}");
            assert_eq!(data["windows"], json!([]), "{pid}");
        }
        let alive = report(std::process::id() as i32, vec![]);
        let text = &alive.summary;
        assert!(text.contains("list_windows"), "{text}");
        let data = &alive.facts;
        assert_eq!(data["launch_state"]["process_running"], true);
        assert_eq!(data["launch_state"]["window_ready"], false);
    }

    fn window(window_id: u32, title: &str, width: f64, height: f64) -> crate::windows::WindowInfo {
        crate::windows::WindowInfo {
            window_id,
            pid: 42,
            app_name: "Calculator".to_owned(),
            title: title.to_owned(),
            bounds: crate::windows::WindowBounds {
                x: 0.0,
                y: 0.0,
                width,
                height,
            },
            layer: 0,
            z_index: Some(window_id as usize),
            is_on_screen: true,
            current_space_id: None,
            on_current_space: None,
            space_ids: None,
            kind: Default::default(),
        }
    }

    #[test]
    fn launch_windows_prefer_titled_document_windows_over_chrome_strips() {
        let mut windows = vec![
            window(10174, "", 1470.0, 33.0),
            window(10169, "", 1920.0, 30.0),
            window(10166, "Calculator", 674.0, 408.0),
        ];

        rank_launch_windows(&mut windows);

        assert_eq!(
            windows
                .iter()
                .map(|window| window.window_id)
                .collect::<Vec<_>>(),
            vec![10166, 10174, 10169]
        );
    }

    #[test]
    fn launch_window_ranking_preserves_window_server_order_within_groups() {
        let mut windows = vec![
            window(3, "New small document", 300.0, 200.0),
            window(2, "Old large document", 1200.0, 900.0),
            window(1, "", 1920.0, 30.0),
        ];

        rank_launch_windows(&mut windows);

        assert_eq!(
            windows
                .iter()
                .map(|window| window.window_id)
                .collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
    }

    #[test]
    fn local_file_target_treats_plain_paths_as_files() {
        assert_eq!(
            local_file_target("/tmp/does-not-exist.md"),
            Some(PathBuf::from("/tmp/does-not-exist.md"))
        );
        assert_eq!(
            local_file_target("relative/path.md"),
            Some(PathBuf::from("relative/path.md"))
        );
    }

    #[test]
    fn launch_url_normalization_expands_home_relative_paths() {
        let home = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set for macOS"));

        assert_eq!(
            PathBuf::from(normalize_launch_url("~/Desktop/BenchInbox".to_owned())),
            home.join("Desktop/BenchInbox")
        );
        assert_eq!(
            normalize_launch_url("https://example.com".to_owned()),
            "https://example.com"
        );
    }

    #[test]
    fn local_file_target_skips_remote_and_custom_schemes() {
        assert_eq!(local_file_target("https://example.com"), None);
        assert_eq!(local_file_target("about:blank"), None);
        assert_eq!(local_file_target("myapp://open/item"), None);
    }

    #[test]
    fn preflight_file_urls_returns_structured_file_not_found() {
        let missing = "/tmp/cua-driver-definitely-missing-file-for-test.md".to_string();
        let result = preflight_file_urls(&[missing]).expect_err("missing file should error");
        let structured = result.fields();
        assert_eq!(structured["error"], "FILE_NOT_FOUND");
        assert_eq!(
            structured["path"],
            "/tmp/cua-driver-definitely-missing-file-for-test.md"
        );
        assert!(structured.get("details").is_none());
    }

    #[test]
    fn local_file_target_percent_decodes_file_urls_before_path_checks() {
        assert_eq!(
            local_file_target("file:///tmp/My%20Doc.txt"),
            Some(PathBuf::from("/tmp/My Doc.txt"))
        );
        assert_eq!(
            local_file_target("file://localhost/tmp/%E2%9C%93.txt"),
            Some(PathBuf::from("/tmp/✓.txt"))
        );
    }

    #[test]
    fn recognizes_release_and_local_protected_host_bundle_ids() {
        assert!(is_cua_driver_bundle_id("com.trycua.driver"));
        assert!(is_cua_driver_bundle_id("com.trycua.driver.local"));
        assert!(!is_cua_driver_bundle_id("com.trycua.harness.tauri"));
    }

    #[test]
    fn launch_timeout_reports_requested_without_process_or_window() {
        let error = anyhow::Error::new(crate::apps::nsworkspace::LaunchError::Timeout)
            .context("Failed to launch com.example.App");
        let result = launch_failure(&error);
        let structured = result.fields();

        assert_eq!(structured["error"], "LAUNCH_CALLBACK_TIMEOUT");
        assert_eq!(structured["launch_state"]["requested"], true);
        assert_eq!(structured["launch_state"]["process_running"], false);
        assert_eq!(structured["launch_state"]["window_ready"], false);
    }

    #[test]
    fn invalid_url_reports_request_was_not_sent() {
        let error = anyhow::Error::new(crate::apps::nsworkspace::LaunchError::BadUrl(
            "bad url".to_owned(),
        ))
        .context("Failed to launch com.example.App");
        let result = launch_failure(&error);
        let structured = result.fields();

        assert_eq!(structured["error"], "APP_URL_INVALID");
        assert_eq!(structured["launch_state"]["requested"], false);
        assert_eq!(structured["launch_state"]["process_running"], false);
        assert_eq!(structured["launch_state"]["window_ready"], false);
    }

    #[test]
    fn launch_helper_failure_reports_request_was_not_sent() {
        let error = anyhow::Error::new(crate::apps::nsworkspace::LaunchError::Helper(
            "cannot start launch helper".to_owned(),
        ))
        .context("Failed to launch com.example.App");
        let result = launch_failure(&error);
        let structured = result.fields();

        assert_eq!(structured["error"], "LAUNCH_HELPER_FAILED");
        assert_eq!(structured["launch_state"]["requested"], false);
    }

    #[test]
    fn process_only_response_falls_back_to_requested_identity() {
        assert_eq!(
            response_identity(None, Some("com.apple.Safari"), None),
            ("Safari".to_owned(), "com.apple.Safari".to_owned())
        );
        assert_eq!(
            response_identity(
                None,
                Some("com.example.Editor"),
                Some("/Applications/Example Editor.app"),
            ),
            ("Example Editor".to_owned(), "com.example.Editor".to_owned())
        );
    }

    #[tokio::test]
    async fn launch_app_cannot_reach_private_permission_host_entrypoint() {
        let result = std::sync::Arc::new(crate::tools::ToolState::new(false, false, None))
            .tool(cua_driver_core::os_backend::Operation::Launch)
            .invoke(json!({
                "bundle_id": "com.example.not-installed",
                "additional_arguments": [
                    "__permissions-host-request",
                    "--result-file",
                    "/tmp/cua-driver-permissions-forged.json"
                ]
            }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.structured_content.as_ref().unwrap()["error"],
            "PROTECTED_HOST_ENTRYPOINT"
        );

        let result = std::sync::Arc::new(crate::tools::ToolState::new(false, false, None))
            .tool(cua_driver_core::os_backend::Operation::Launch)
            .invoke(json!({ "bundle_id": "com.trycua.driver" }))
            .await;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.structured_content.as_ref().unwrap()["error"],
            "PROTECTED_HOST_ENTRYPOINT"
        );
    }

    #[test]
    fn launch_protection_plan_skips_sync_wait_only_when_quiet_and_not_cold_chromium() {
        use super::{
            launch_protection_plan, LaunchProtectionInput, LaunchProtectionPlan,
            FAST_SUPPRESS_WAIT, FAST_WATCHDOG_LIMIT, REUSED_WATCHDOG_LIMIT, SLOW_SUPPRESS_WAIT,
            SLOW_WATCHDOG_LIMIT,
        };
        use std::time::Duration;

        // Already-running reuse without activation skips sleep and hands off to watchdog.
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: true,
                slow: false,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: false,
            }),
            LaunchProtectionPlan {
                sync_wait: Duration::ZERO,
                run_restore_loop: false,
                spawn_watchdog: true,
                watchdog_limit: REUSED_WATCHDOG_LIMIT,
            }
        );

        // Even if is_cold_chromium were set alongside reused_running, reuse does not sleep.
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: true,
                slow: false,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: true,
            })
            .sync_wait,
            Duration::ZERO
        );

        // Clean cold non-Chromium launch skips 500 ms sleep and spawns background watchdog.
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: false,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: false,
            }),
            LaunchProtectionPlan {
                sync_wait: Duration::ZERO,
                run_restore_loop: false,
                spawn_watchdog: true,
                watchdog_limit: FAST_WATCHDOG_LIMIT,
            }
        );

        // Clean slow/Finder folder handoff skips 2500 ms sleep and spawns 8 s watchdog.
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: true,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: false,
            }),
            LaunchProtectionPlan {
                sync_wait: Duration::ZERO,
                run_restore_loop: false,
                spawn_watchdog: true,
                watchdog_limit: SLOW_WATCHDOG_LIMIT,
            }
        );

        // Observed activation preserves sync suppression window (fast and slow).
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: false,
                is_frontmost: false,
                saw_activation: true,
                is_cold_chromium: false,
            }),
            LaunchProtectionPlan {
                sync_wait: FAST_SUPPRESS_WAIT,
                run_restore_loop: true,
                spawn_watchdog: false,
                watchdog_limit: SLOW_WATCHDOG_LIMIT,
            }
        );
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: true,
                is_frontmost: true,
                saw_activation: false,
                is_cold_chromium: false,
            }),
            LaunchProtectionPlan {
                sync_wait: SLOW_SUPPRESS_WAIT,
                run_restore_loop: true,
                spawn_watchdog: true,
                watchdog_limit: SLOW_WATCHDOG_LIMIT,
            }
        );

        // Cold Chromium/Electron launch keeps sync suppression even without activation.
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: false,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: true,
            }),
            LaunchProtectionPlan {
                sync_wait: FAST_SUPPRESS_WAIT,
                run_restore_loop: true,
                spawn_watchdog: false,
                watchdog_limit: SLOW_WATCHDOG_LIMIT,
            }
        );
        assert_eq!(
            launch_protection_plan(LaunchProtectionInput {
                reused_running: false,
                slow: true,
                is_frontmost: false,
                saw_activation: false,
                is_cold_chromium: true,
            }),
            LaunchProtectionPlan {
                sync_wait: SLOW_SUPPRESS_WAIT,
                run_restore_loop: true,
                spawn_watchdog: true,
                watchdog_limit: SLOW_WATCHDOG_LIMIT,
            }
        );
    }

    #[tokio::test]
    async fn protect_launch_with_skips_sleep_and_hands_lease_to_watchdog_when_quiet() {
        use super::{
            launch_protection_plan, protect_launch_with, LaunchProtectionInput, SLOW_SUPPRESS_WAIT,
            SLOW_WATCHDOG_LIMIT,
        };
        use cua_driver_core::desktop_state::{DesktopState, UndoWatch};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let desktop: &'static DesktopState = Box::leak(Box::default());
        let watch = UndoWatch::arm_on(|| desktop);
        let plan = launch_protection_plan(LaunchProtectionInput {
            reused_running: false,
            slow: true,
            is_frontmost: false,
            saw_activation: false,
            is_cold_chromium: false,
        });
        let started = Instant::now();
        let slept = Arc::new(AtomicBool::new(false));
        let restored = Arc::new(AtomicBool::new(false));
        let mut watchdog = None;
        let suppressed = protect_launch_with(
            plan,
            &watch,
            Some("post-lease"),
            |_| {
                slept.store(true, Ordering::SeqCst);
                async {}
            },
            || {
                restored.store(true, Ordering::SeqCst);
                async { false }
            },
            |limit, lease| watchdog = Some((limit, lease)),
        )
        .await;
        assert!(suppressed);
        assert!(!slept.load(Ordering::SeqCst));
        assert!(!restored.load(Ordering::SeqCst));
        assert_eq!(watchdog, Some((SLOW_WATCHDOG_LIMIT, Some("post-lease"))));
        assert!(started.elapsed() < Duration::from_millis(200));

        // When disarmed, no watchdog is spawned.
        let disarmed = UndoWatch::arm_on(|| desktop);
        disarmed.leave();
        let mut spawned_when_disarmed = false;
        let _ = protect_launch_with(
            plan,
            &disarmed,
            Some("post-lease"),
            |_| async {},
            || async { true },
            |_, _| spawned_when_disarmed = true,
        )
        .await;
        assert!(!spawned_when_disarmed);

        // When activation occurred, sync wait duration and restore loop run.
        let active_plan = launch_protection_plan(LaunchProtectionInput {
            reused_running: false,
            slow: true,
            is_frontmost: true,
            saw_activation: true,
            is_cold_chromium: false,
        });
        let mut observed_wait = None;
        let mut restore_ran = false;
        let mut active_watchdog = None;
        let suppressed = protect_launch_with(
            active_plan,
            &watch,
            Some("post-lease"),
            |dur| {
                observed_wait = Some(dur);
                async {}
            },
            || {
                restore_ran = true;
                async { true }
            },
            |limit, lease| active_watchdog = Some((limit, lease)),
        )
        .await;
        assert!(suppressed);
        assert_eq!(observed_wait, Some(SLOW_SUPPRESS_WAIT));
        assert!(restore_ran);
        assert_eq!(active_watchdog, Some((SLOW_WATCHDOG_LIMIT, None)));
    }

    #[test]
    fn resolve_windows_for_pid_takes_single_snapshot_when_reused() {
        let mut calls = 0;
        let reused_empty = super::resolve_windows_for_pid_with(true, || {
            calls += 1;
            Vec::new()
        });
        assert!(reused_empty.is_empty());
        assert_eq!(calls, 1);

        let mut poll_calls = 0;
        let launched = super::resolve_windows_for_pid_with(false, || {
            poll_calls += 1;
            if poll_calls < 2 {
                Vec::new()
            } else {
                vec![window(7, "Ready", 400.0, 300.0)]
            }
        });
        assert_eq!(launched.len(), 1);
        assert_eq!(poll_calls, 2);
    }

    #[test]
    fn response_identity_prefers_single_pid_identity_over_requested_fallback() {
        let id = crate::apps::PidIdentity {
            name: Some("Safari Technology Preview".to_owned()),
            bundle_id: Some("com.apple.SafariTechnologyPreview".to_owned()),
        };
        assert_eq!(
            response_identity(Some(&id), Some("com.apple.Safari"), Some("Safari")),
            (
                "Safari Technology Preview".to_owned(),
                "com.apple.SafariTechnologyPreview".to_owned(),
            )
        );
    }

    #[tokio::test]
    async fn macos_registry_snapshot_running_pids_bypasses_list_apps() {
        use cua_driver_core::protocol::ToolResult;
        use cua_driver_core::tool::ToolDef;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingListApps {
            calls: Arc<AtomicUsize>,
            def: ToolDef,
        }

        #[async_trait::async_trait]
        impl Tool for CountingListApps {
            fn def(&self) -> &ToolDef {
                &self.def
            }
            async fn invoke(&self, _args: serde_json::Value) -> ToolResult {
                self.calls.fetch_add(1, Ordering::SeqCst);
                ToolResult::error("list_apps must not be called by snapshot_running_pids")
            }
        }

        let mut registry = crate::register_tools();
        let list_apps_calls = Arc::new(AtomicUsize::new(0));
        registry.register(Box::new(CountingListApps {
            calls: list_apps_calls.clone(),
            def: ToolDef {
                name: "list_apps".to_owned(),
                description: "test".to_owned(),
                input_schema: json!({"type": "object"}),
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
        }));

        let snapshot = registry
            .snapshot_running_pids()
            .await
            .expect("macOS running_pids_resolver should return kernel PIDs");
        assert!(snapshot.contains(&(std::process::id() as i64)));
        assert_eq!(list_apps_calls.load(Ordering::SeqCst), 0);
    }
}
