// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use cua_driver_core::desktop_state::spawn_blocking;
use cua_driver_core::{
    action_record::{ActionTransport, EscalationKind, EvidenceKind},
    delivery::DeliveryMode,
    os_backend::{DeliveryOutcome, Refusal},
};
use libc;

use crate::ax::bindings::{copy_bool_attr, copy_string_attr, AXUIElementRef, Ax};
use crate::ax::exact_target::{
    addressed_or_focused, nearest_window_ancestor_bounded, owning_window_id_within,
    probe_focused_element_of_pid_within, read_role_within, window_has_sheet_child_within,
    window_id_checked_within, AxWindowId, FocusedProbe,
};
use crate::ax::responsiveness::AxIpcStop;
use crate::events::{AxSignal, AxWait};
use crate::key_focus_guard::{menu_would_raise, stacked};

use super::action_common::{input_refusal, run_guarded_with_snapshot, run_input};

const SLOW_PRESS_KEY_LOG_MS: u64 = 1_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
struct PressKeyTimings {
    popup_check: u64,
    menu_equiv: u64,
    gate: u64,
    toolkit_detect: u64,
    key_scope_enter: u64,
    cursor_pos: u64,
    watch_snap: u64,
    deliver: u64,
    watch_detect: u64,
    chromium_check: u64,
    key_scope_drop: u64,
    total: u64,
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn should_log_slow_press_key_timings(timings: &PressKeyTimings) -> bool {
    timings.total > SLOW_PRESS_KEY_LOG_MS
}

fn log_press_key_timings(
    pid: i32,
    window_id: Option<u32>,
    foreground: bool,
    desktop: bool,
    ok: bool,
    timings: &PressKeyTimings,
) {
    if should_log_slow_press_key_timings(timings) {
        let timings_json = serde_json::to_string(timings).unwrap_or_default();
        tracing::warn!(
            pid,
            window_id = ?window_id,
            foreground,
            desktop,
            ok,
            popup_check_ms = timings.popup_check,
            menu_equiv_ms = timings.menu_equiv,
            gate_ms = timings.gate,
            toolkit_detect_ms = timings.toolkit_detect,
            key_scope_enter_ms = timings.key_scope_enter,
            cursor_pos_ms = timings.cursor_pos,
            watch_snap_ms = timings.watch_snap,
            deliver_ms = timings.deliver,
            watch_detect_ms = timings.watch_detect,
            chromium_check_ms = timings.chromium_check,
            key_scope_drop_ms = timings.key_scope_drop,
            total_ms = timings.total,
            timings_ms = %timings_json,
            "press_key timing summary"
        );
    } else if tracing::enabled!(tracing::Level::DEBUG) {
        let timings_json = serde_json::to_string(timings).unwrap_or_default();
        tracing::debug!(
            pid,
            window_id = ?window_id,
            foreground,
            desktop,
            ok,
            popup_check_ms = timings.popup_check,
            menu_equiv_ms = timings.menu_equiv,
            gate_ms = timings.gate,
            toolkit_detect_ms = timings.toolkit_detect,
            key_scope_enter_ms = timings.key_scope_enter,
            cursor_pos_ms = timings.cursor_pos,
            watch_snap_ms = timings.watch_snap,
            deliver_ms = timings.deliver,
            watch_detect_ms = timings.watch_detect,
            chromium_check_ms = timings.chromium_check,
            key_scope_drop_ms = timings.key_scope_drop,
            total_ms = timings.total,
            timings_ms = %timings_json,
            "press_key timing summary"
        );
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AxKeyState {
    value: Option<String>,
    selected: Option<bool>,
}

fn validate_post_target(pid: i32) -> anyhow::Result<()> {
    // Both SLEventPostToPid and CGEventPostToPid are void APIs. A successful
    // call proves only that the request was accepted for posting, not that the
    // target consumed it. Reject the one positive pre-post failure oracle macOS
    // exposes: a process that no longer exists.
    crate::apps::process_exists(pid).map_err(|error| {
        anyhow::anyhow!("target pid {pid} is not available for event posting: {error}")
    })
}

fn read_native_ax_key_state(element_ptr: usize) -> Option<AxKeyState> {
    let element = element_ptr as AXUIElementRef;
    let state = AxKeyState {
        value: unsafe { copy_string_attr(element, "AXValue") },
        selected: unsafe { copy_bool_attr(element, "AXSelected") },
    };
    (state.value.is_some() || state.selected.is_some()).then_some(state)
}

fn dispatch_with_ax_oracle_with<E>(
    resolve_element: impl FnOnce() -> Option<E>,
    mut classify_web_area: impl FnMut(&E) -> super::type_text::WebAreaClassification,
    mut read_state: impl FnMut(&E) -> Option<AxKeyState>,
    dispatch: impl FnOnce() -> anyhow::Result<()>,
    poll: impl FnOnce(&mut dyn FnMut() -> bool) -> bool,
) -> anyhow::Result<bool> {
    use super::type_text::{web_readback_is_untrusted, WebAreaClassification};

    let element = resolve_element();
    // Hoist definitive `WebContent` / `NonWebContent` classifications across
    // the bounded 60 ms poll because the retained element handle does not
    // change. Keep re-checking `Incomplete` (e.g. a transient `AXRole` read
    // failure) so a later tick can still observe `WebContent` and suppress
    // untrusted shim readback.
    let mut cached_classification: Option<WebAreaClassification> = None;
    let mut is_untrusted = |el: &E| match cached_classification {
        Some(class) => web_readback_is_untrusted(class),
        None => {
            let class = classify_web_area(el);
            if matches!(
                class,
                WebAreaClassification::WebContent | WebAreaClassification::NonWebContent
            ) {
                cached_classification = Some(class);
            }
            web_readback_is_untrusted(class)
        }
    };
    let before = element
        .as_ref()
        .and_then(|el| (!is_untrusted(el)).then(|| read_state(el)).flatten());
    let result = dispatch();
    // Native controls normally publish their new value/selection on the next
    // run-loop turn. Read the exact retained element until it changes, so a
    // focus move cannot become false confirmation from a different control,
    // and give up after the bound.
    let changed = match (&before, element.as_ref()) {
        (Some(before), Some(el)) => {
            let mut check = || {
                !is_untrusted(el)
                    && read_state(el).is_some_and(|after| ax_state_changed(before, &after))
            };
            poll(&mut check)
        }
        _ => false,
    };
    result?;
    Ok(changed)
}

fn dispatch_with_ax_oracle(
    pid: i32,
    window_id: Option<u32>,
    explicit_element_ptr: Option<usize>,
    dispatch: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    dispatch_with_ax_oracle_cached(pid, window_id, explicit_element_ptr, None, dispatch)
}

fn dispatch_with_ax_oracle_cached(
    pid: i32,
    window_id: Option<u32>,
    explicit_element_ptr: Option<usize>,
    cached_focused: Option<Option<Ax>>,
    dispatch: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    let wait = AxWait::arm(pid, &[AxSignal::Value, AxSignal::Selection]);
    dispatch_with_ax_oracle_with(
        || match (explicit_element_ptr, cached_focused) {
            (None, Some(element)) => element,
            _ => addressed_or_focused(pid, window_id, explicit_element_ptr),
        },
        |el| super::type_text::classify_target_web_area(pid, Some(**el as usize), window_id),
        |el| read_native_ax_key_state(**el as usize),
        dispatch,
        |check| {
            wait.until(AX_ORACLE_WAIT, |_| check().then_some(()))
                .is_some()
        },
    )
}

/// Longest the oracle waits for the element to publish the key's effect.
const AX_ORACLE_WAIT: std::time::Duration = std::time::Duration::from_millis(60);

fn ax_state_changed(before: &AxKeyState, after: &AxKeyState) -> bool {
    matches!((&before.value, &after.value), (Some(before), Some(after)) if before != after)
        || matches!((before.selected, after.selected), (Some(before), Some(after)) if before != after)
}

/// The outcome of a posted key. `chromium` marks an unverifiable background key
/// for a Chromium or Electron app, which may drop it.
fn pressed(
    confirmed: bool,
    mode: DeliveryMode,
    chromium: bool,
    summary: String,
) -> DeliveryOutcome {
    let sent = DeliveryOutcome::sent(super::event_transport(mode), mode, summary);
    if confirmed {
        return sent.verified(
            EvidenceKind::AccessibilityReadback,
            "the same native AX element changed value or selection after the key post",
        );
    }
    let sent = sent.evidence(
        EvidenceKind::NativeApiResult,
        if mode.is_foreground() {
            "the key events were constructed and the foreground HID post was attempted"
        } else {
            "the key events were constructed and the PID-routed post was attempted"
        },
    );
    if !chromium {
        return sent;
    }
    sent.escalate(
        EscalationKind::RetryWithForegroundDelivery,
        super::CHROMIUM_BACKGROUND_KEY_NOTE,
    )
}

/// Whether a key press must first be checked against a covered popup: a
/// background press, addressed by element or to the window's focus (not the
/// pixel form, whose click is gated on its own), of a key that opens a popup
/// menu. Foreground presses are the caller's explicit choice and go through.
fn key_may_open_background_popup(
    foreground: bool,
    pixel_form: bool,
    key: &str,
    modifiers: &[&str],
) -> bool {
    !foreground && !pixel_form && crate::input::keyboard::opens_popup_menu(key, modifiers)
}

/// Whether the post-gate popup check should run for a window-addressed key.
/// Under a locked screen (`under_lock`) AX queries cannot read popups, and
/// foreground / pixel-form / non-popup keys do not require the check.
fn should_run_popup_check(
    foreground: bool,
    under_lock: bool,
    pixel_form: bool,
    key: &str,
    modifiers: &[&str],
) -> bool {
    !under_lock && key_may_open_background_popup(foreground, pixel_form, key, modifiers)
}

/// Whether `window_id` may involve an attached `AXSheet` based on the gate's
/// proof. When `gate` confirmed an exact top-level `AXWindow` membership and
/// the focused window is not a sheet of `window_id`, `popup_check` can skip the
/// `AXChildren` sheet scan on `AXWindow`.
fn target_may_have_sheets(
    ax_target_exact: bool,
    focused_window: Option<AxWindowId>,
    window_id: u32,
) -> bool {
    !ax_target_exact || focused_window.is_some_and(|w| w.own != w.root && w.is(window_id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PopupCheckObservation<E> {
    in_window: Option<E>,
    element_window: Option<u32>,
}

struct PopupCheckResult<E> {
    refusal: Option<Refusal>,
    /// Authoritative focused-element observation safe to seed into
    /// `ActionWindowSnapshot`. Always `None` for explicit `element_token`
    /// targets, unresolved probe errors, or unresolved window ancestry so a
    /// timed-out or incomplete probe never poisons downstream key-scope hints.
    observed: Option<PopupCheckObservation<E>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct PopupElementDetails {
    current: String,
    label: String,
}

unsafe fn read_popup_details_within(
    element: AXUIElementRef,
    deadline: Option<std::time::Instant>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> PopupElementDetails {
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
        || deadline.is_some_and(|d| std::time::Instant::now() >= d)
    {
        return PopupElementDetails::default();
    }
    let [value, title, description] = crate::ax::batch::copy_string_attrs_within_cancellable(
        element,
        ["AXValue", "AXTitle", "AXDescription"],
        deadline,
        cancel,
    )
    .0;
    let label = match title {
        Some(title) if !title.is_empty() => title,
        _ => description.unwrap_or_default(),
    };
    PopupElementDetails {
        current: value.unwrap_or_default(),
        label,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PopupWorkerStop {
    WindowServerTimeout,
    Ax(AxIpcStop),
}

type CachedFocusedElement = (Option<Ax>, Option<u32>, crate::windows::FocusedElementStamp);
type PopupWorkerSuccess = (
    Option<Refusal>,
    crate::windows::OnScreenWindows,
    Option<CachedFocusedElement>,
);

trait PopupCheckOps {
    type Element: Clone;

    fn probe_focused(&mut self) -> Result<FocusedProbe<Self::Element>, AxIpcStop>;
    fn read_role(&mut self, element: &Self::Element) -> Result<Option<String>, AxIpcStop>;
    #[allow(clippy::type_complexity)]
    fn read_role_and_window(
        &mut self,
        element: &Self::Element,
    ) -> Result<(Option<String>, Option<Self::Element>), AxIpcStop>;
    fn window_id(&mut self, window: &Self::Element) -> Result<Option<u32>, AxIpcStop>;
    fn owning_window_id(&mut self, window: &Self::Element)
        -> Result<Option<AxWindowId>, AxIpcStop>;
    fn window_has_sheet_child(&mut self, window: &Self::Element) -> Result<bool, AxIpcStop>;
    fn nearest_window_ancestor(
        &mut self,
        element: &Self::Element,
    ) -> Result<Option<AxWindowId>, AxIpcStop>;
    fn popup_menu_is_open(&mut self, element: &Self::Element) -> Result<bool, AxIpcStop>;
    fn menu_would_raise(&mut self) -> bool;
    fn is_page_drawn_dropdown(&mut self, element: &Self::Element) -> bool;
    fn read_popup_details(&mut self, element: &Self::Element) -> PopupElementDetails;
}

struct LivePopupCheckOps<'a> {
    pid: i32,
    deadline: std::time::Instant,
    cancel: &'a std::sync::atomic::AtomicBool,
    would_raise: bool,
}

impl PopupCheckOps for LivePopupCheckOps<'_> {
    type Element = Ax;

    fn probe_focused(&mut self) -> Result<FocusedProbe<Self::Element>, AxIpcStop> {
        probe_focused_element_of_pid_within(self.pid, Some(self.deadline), Some(self.cancel))
    }

    fn read_role(&mut self, element: &Self::Element) -> Result<Option<String>, AxIpcStop> {
        unsafe { read_role_within(**element, Some(self.deadline), Some(self.cancel)) }
    }

    fn read_role_and_window(
        &mut self,
        element: &Self::Element,
    ) -> Result<(Option<String>, Option<Self::Element>), AxIpcStop> {
        unsafe {
            crate::ax::batch::read_role_and_window_within(
                **element,
                Some(self.deadline),
                Some(self.cancel),
            )
        }
    }

    fn window_id(&mut self, window: &Self::Element) -> Result<Option<u32>, AxIpcStop> {
        unsafe { window_id_checked_within(**window, Some(self.deadline), Some(self.cancel)) }
    }

    fn owning_window_id(
        &mut self,
        window: &Self::Element,
    ) -> Result<Option<AxWindowId>, AxIpcStop> {
        unsafe { owning_window_id_within(**window, Some(self.deadline), Some(self.cancel)) }
    }

    fn window_has_sheet_child(&mut self, window: &Self::Element) -> Result<bool, AxIpcStop> {
        unsafe { window_has_sheet_child_within(**window, Some(self.deadline), Some(self.cancel)) }
    }

    fn nearest_window_ancestor(
        &mut self,
        element: &Self::Element,
    ) -> Result<Option<AxWindowId>, AxIpcStop> {
        unsafe {
            nearest_window_ancestor_bounded(**element, Some(self.deadline), Some(self.cancel))
        }
    }

    fn popup_menu_is_open(&mut self, element: &Self::Element) -> Result<bool, AxIpcStop> {
        super::popup::popup_menu_is_open_within(**element, Some(self.deadline), Some(self.cancel))
    }

    fn menu_would_raise(&mut self) -> bool {
        self.would_raise
    }

    fn is_page_drawn_dropdown(&mut self, element: &Self::Element) -> bool {
        super::popup::is_page_drawn_dropdown_within(
            self.pid,
            **element,
            Some(self.deadline),
            Some(self.cancel),
        )
    }

    fn read_popup_details(&mut self, element: &Self::Element) -> PopupElementDetails {
        unsafe { read_popup_details_within(**element, Some(self.deadline), Some(self.cancel)) }
    }
}

fn resolve_popup_window_with<O: PopupCheckOps>(
    element: &O::Element,
    ax_window: Option<&O::Element>,
    target_window_id: u32,
    window_has_sheets: bool,
    ops: &mut O,
) -> Result<Option<AxWindowId>, AxIpcStop> {
    if let Some(window) = ax_window {
        let raw_id = ops.window_id(window)?;
        let mut resolved = match raw_id {
            Some(id) if id == target_window_id && !window_has_sheets => {
                // `gate` confirmed an exact top-level window with no active
                // sheet on it, so `AXWindow`'s CGWindowID is already exact.
                return Ok(Some(AxWindowId::window(id)));
            }
            Some(id) if !window_has_sheets => {
                if ops.read_role(window)?.as_deref() == Some("AXSheet") {
                    ops.owning_window_id(window)?
                } else {
                    Some(AxWindowId::window(id))
                }
            }
            _ => ops.owning_window_id(window)?,
        };
        if window_has_sheets && ops.window_has_sheet_child(window)? {
            resolved = ops.nearest_window_ancestor(element)?.or(resolved);
        }
        if resolved.is_some() {
            return Ok(resolved);
        }
    }
    ops.nearest_window_ancestor(element)
}

/// Refusal for a key that would open the menu of a closed popup button in a
/// window another app covers. The popup is the addressed element, or without
/// an `element_token` the window's focused element. A web menu button draws its
/// menu in the page, which raises nothing, so its keys are sent.
///
/// Batches `["AXRole", "AXWindow"]` in one IPC, short-circuits on every
/// non-`AXPopUpButton` before touching `AXChildren` or popup state, skips
/// `copy_children(window)` when `window_has_sheets` is `false`, and propagates
/// [`AxIpcStop`] rather than swallowing timeouts as absence.
fn popup_key_refusal_with<O: PopupCheckOps>(
    pid: i32,
    window_id: u32,
    element_index: Option<usize>,
    explicit_element: Option<O::Element>,
    window_has_sheets: bool,
    doing: &str,
    ops: &mut O,
) -> Result<PopupCheckResult<O::Element>, AxIpcStop> {
    let (element, observed) = match explicit_element {
        Some(element) => {
            if ops.read_role(&element)?.as_deref() != Some("AXPopUpButton") {
                return Ok(PopupCheckResult {
                    refusal: None,
                    observed: None,
                });
            }
            (Some(element), None)
        }
        None => match ops.probe_focused()? {
            FocusedProbe::Absent => {
                return Ok(PopupCheckResult {
                    refusal: None,
                    observed: Some(PopupCheckObservation {
                        in_window: None,
                        element_window: None,
                    }),
                });
            }
            FocusedProbe::Unresolved => {
                return Ok(PopupCheckResult {
                    refusal: None,
                    observed: None,
                });
            }
            FocusedProbe::Element(element) => {
                let (role, ax_window) = ops.read_role_and_window(&element)?;
                if role.as_deref() != Some("AXPopUpButton") {
                    let observed = match ax_window {
                        Some(window) => match ops.window_id(&window)? {
                            Some(wid) if wid == window_id => Some(PopupCheckObservation {
                                in_window: Some(element),
                                element_window: Some(wid),
                            }),
                            // Leave `observed = None` when `wid != window_id` rather
                            // than caching `in_window = None`: even when
                            // `window_has_sheets` is `false`, `AXWindow` may be an
                            // attached `AXSheet` with its own CGWindowID, and caching
                            // `in_window = None` would cause
                            // `dispatch_with_ax_oracle_cached` to skip AX confirmation.
                            _ => None,
                        },
                        None => None,
                    };
                    return Ok(PopupCheckResult {
                        refusal: None,
                        observed,
                    });
                }

                let resolved_window = resolve_popup_window_with(
                    &element,
                    ax_window.as_ref(),
                    window_id,
                    window_has_sheets,
                    ops,
                )?;
                let observed = resolved_window.map(|window| PopupCheckObservation {
                    in_window: window.is(window_id).then(|| element.clone()),
                    element_window: Some(window.own),
                });
                let in_window = resolved_window
                    .is_some_and(|w| w.is(window_id))
                    .then_some(element);
                (in_window, observed)
            }
        },
    };

    let refusal = match element {
        Some(element)
            if !ops.popup_menu_is_open(&element)?
                && ops.menu_would_raise()
                && !ops.is_page_drawn_dropdown(&element) =>
        {
            let details = ops.read_popup_details(&element);
            let target = match element_index {
                Some(_) => {
                    super::menu_raise::describe(element_index, "AXPopUpButton", &details.label)
                }
                None => format!("the focused AXPopUpButton \"{}\"", details.label),
            };
            Some(super::menu_raise::refusal(
                pid,
                window_id,
                &target,
                super::menu_raise::Menu::PopupOpen,
                doing,
                Some(&details.current),
            ))
        }
        _ => None,
    };

    Ok(PopupCheckResult { refusal, observed })
}

fn build_cached_focused_observation<E>(
    pid: i32,
    connected: bool,
    epoch: u64,
    focus_obs: Option<(u64, u64)>,
    observed: Option<PopupCheckObservation<E>>,
) -> Option<(Option<E>, Option<u32>, crate::windows::FocusedElementStamp)> {
    let obs = observed?;
    let pid_u32 = u32::try_from(pid).ok()?;
    let (observer_generation, focus_epoch) = focus_obs?;
    connected.then_some((
        obs.in_window,
        obs.element_window,
        crate::windows::FocusedElementStamp {
            pid: pid_u32,
            observer_generation,
            epoch,
            focus_epoch,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_popup_worker_with<O: PopupCheckOps, S>(
    pid: i32,
    window_id: u32,
    element_index: Option<usize>,
    window_has_sheets: bool,
    doing: &str,
    menu_would_raise: impl FnOnce() -> bool,
    after_windowserver_expired: impl FnOnce() -> bool,
    enter_ax_phase: impl FnOnce() -> (Option<O::Element>, S),
    ops: &mut O,
) -> Result<(PopupCheckResult<O::Element>, Option<S>), PopupWorkerStop> {
    if !menu_would_raise() {
        return Ok((
            PopupCheckResult {
                refusal: None,
                observed: None,
            },
            None,
        ));
    }
    if after_windowserver_expired() {
        return Err(PopupWorkerStop::WindowServerTimeout);
    }
    let (explicit_element, stamp_state) = enter_ax_phase();
    let result = popup_key_refusal_with(
        pid,
        window_id,
        element_index,
        explicit_element,
        window_has_sheets,
        doing,
        ops,
    )
    .map_err(PopupWorkerStop::Ax)?;
    Ok((result, Some(stamp_state)))
}

fn popup_check_stop_refusal(pid: i32, window_id: u32, stop: AxIpcStop) -> Refusal {
    use cua_driver_core::background_input::{refusal_codes, BackgroundRefusal};
    let reason = match stop {
        AxIpcStop::AppUnresponsive => format!(
            "accessibility check for pid {pid} window {window_id} stopped answering before verifying popup state; refusing fail-closed without sending input"
        ),
        AxIpcStop::Timeout => format!(
            "accessibility check for pid {pid} window {window_id} timed out within the {:.1} s background gate deadline; refusing fail-closed without sending input",
            super::GATE_HARD_DEADLINE.as_secs_f64()
        ),
    };
    super::background_refusal(
        pid,
        window_id,
        &BackgroundRefusal {
            code: refusal_codes::APP_UNRESPONSIVE,
            reason,
            advice: None,
        },
    )
}

fn apply_popup_check_outcome(
    action_snapshot: &mut crate::windows::ActionWindowSnapshot,
    pid: i32,
    window_id: u32,
    outcome: Result<Result<PopupWorkerSuccess, PopupWorkerStop>, super::GateRunError>,
) -> Result<(), Refusal> {
    match outcome {
        Ok(Ok((refusal, windows, cached))) => {
            *action_snapshot.on_screen_mut() = windows;
            if let Some(refusal) = refusal {
                return Err(refusal);
            }
            if let Some((in_window, element_window, stamp)) = cached {
                action_snapshot.seed_focused_element(window_id, in_window, element_window, stamp);
            }
            Ok(())
        }
        Ok(Err(PopupWorkerStop::WindowServerTimeout)) => Err(super::gate_run_error_to_refusal(
            pid,
            window_id,
            super::GateRunError::TimedOut {
                phase: crate::ax::exact_target::GATE_PHASE_WINDOWSERVER,
                saw_unresponsive: false,
            },
        )),
        Ok(Err(PopupWorkerStop::Ax(stop))) => Err(popup_check_stop_refusal(pid, window_id, stop)),
        Err(err) => Err(super::gate_run_error_to_refusal(pid, window_id, err)),
    }
}

async fn run_after_gate_popup_check_with<F, Fut>(
    pid: i32,
    window_id: u32,
    gate_outcome: super::SnapshotGateOutcome,
    gate_deadline: std::time::Instant,
    now: std::time::Instant,
    run_popup: F,
) -> Result<(), Refusal>
where
    F: FnOnce(std::time::Duration, bool) -> Fut,
    Fut: std::future::Future<Output = Result<(), Refusal>>,
{
    if gate_outcome.under_lock {
        return Ok(());
    }
    let remaining_hard = gate_deadline.saturating_duration_since(now);
    if remaining_hard.is_zero() {
        return Err(popup_check_stop_refusal(pid, window_id, AxIpcStop::Timeout));
    }
    let window_has_sheets = target_may_have_sheets(
        gate_outcome.ax_target_exact,
        gate_outcome.focused_window,
        window_id,
    );
    run_popup(remaining_hard, window_has_sheets).await
}

#[cfg(test)]
fn should_clear_after_gate(
    has_snapshot: bool,
    elapsed: std::time::Duration,
    policy: cua_driver_core::background_retry::RetryPolicy,
) -> bool {
    has_snapshot && elapsed >= policy.unproven_pause.min(policy.unresponsive_pause)
}

fn should_route_background_menu_equivalent(
    foreground: bool,
    locked_input: bool,
    window_id: Option<u32>,
) -> bool {
    !foreground && !locked_input && window_id.is_some()
}

/// A background key for a sheet the Open and Save Panel Service draws goes to
/// that service, as on the foreground path; any other window takes it itself.
fn press_background_key_with_focused(
    pid: i32,
    wid: u32,
    key: &str,
    modifiers: &[&str],
    cached_focused: Option<AxWindowId>,
) -> anyhow::Result<()> {
    let Some(route) =
        crate::windows::PanelRoute::find_with_focused(pid, Some(wid), true, cached_focused)
    else {
        return crate::input::keyboard::press_key_direct(pid, key, modifiers);
    };
    if !crate::input::keyboard::press_key_while(route.recipient, key, modifiers, || {
        route.holds(pid, Some(wid))
    })? {
        anyhow::bail!("the panel closed before the key was sent, so nothing was sent");
    }
    Ok(())
}

fn delivery_failed(error: anyhow::Error) -> Refusal {
    if let Some(refusal) = input_refusal(&error) {
        return refusal;
    }
    let message = format!(
        "press_key delivery failed: {error}. Read the window with get_window_state before \
         sending the key again"
    );
    let fields = serde_json::json!({ "message": message });
    Refusal::other("delivery_failed", message, fields)
}

fn is_paste_combo(modifiers: &[String], key: &str) -> bool {
    key.eq_ignore_ascii_case("v")
        && modifiers.iter().any(|m| {
            matches!(
                m.to_ascii_lowercase().as_str(),
                "cmd" | "command" | "meta" | "super"
            )
        })
}

fn screen_sharing_modifier_delivery_error(
    is_screen_sharing: bool,
    has_modifiers: bool,
    foreground: bool,
    window_id: Option<u32>,
) -> Option<Refusal> {
    if !is_screen_sharing || !has_modifiers || (foreground && window_id.is_some()) {
        return None;
    }
    Some(Refusal::other(
        "SCREEN_SHARING_REQUIRES_FOREGROUND_HID",
        "Screen Sharing modifier hotkeys require delivery_mode:\"foreground\" and window_id \
             so Cua Driver can deliver physical modifier transitions safely.",
        serde_json::json!({"effect": "refused", "escalation": {
            "recommended": "foreground",
            "reason": "Screen Sharing does not forward modifier state from background \
                       PID-routed base-key events.",
            "requires": ["window_id"]
        }}),
    ))
}

impl super::backend::Native {
    pub(super) async fn deliver_press_key(
        &self,
        input: cua_driver_core::os_backend::Input<Self, cua_driver_core::os_backend::Key>,
    ) -> Result<DeliveryOutcome, Refusal> {
        let call_started = std::time::Instant::now();
        let desktop = input.desktop;
        let pid = input.pid as i32;
        let foreground = input.call.delivery.is_foreground();
        let mut logged_window_id = input.window_id.and_then(|wid| u32::try_from(wid).ok());
        let mut timings = PressKeyTimings::default();
        let mut key_scope: Option<crate::input::skylight::WindowKeyScope> = None;
        let result = self
            .deliver_press_key_inner(input, &mut logged_window_id, &mut key_scope, &mut timings)
            .await;
        if let Some(scope) = key_scope.take() {
            let drop_started = std::time::Instant::now();
            scope.release_async().await;
            timings.key_scope_drop = elapsed_ms(drop_started);
        }
        timings.total = elapsed_ms(call_started);
        log_press_key_timings(
            pid,
            logged_window_id,
            foreground,
            desktop,
            result.is_ok(),
            &timings,
        );
        result
    }

    async fn deliver_press_key_inner(
        &self,
        input: cua_driver_core::os_backend::Input<Self, cua_driver_core::os_backend::Key>,
        logged_window_id: &mut Option<u32>,
        key_scope: &mut Option<crate::input::skylight::WindowKeyScope>,
        timings: &mut PressKeyTimings,
    ) -> Result<DeliveryOutcome, Refusal> {
        let cua_driver_core::os_backend::Input {
            call,
            action,
            desktop,
            pid,
            window_id,
            element: resolved,
            point,
        } = input;
        let cua_driver_core::os_backend::Key {
            key,
            modifiers,
            locked: locked_input,
        } = action;
        if desktop {
            let key_for_input = key.clone();
            let cursor_started = std::time::Instant::now();
            super::cursor_tools::position_desktop_keyboard_cursor(&self.state, &call).await;
            timings.cursor_pos = elapsed_ms(cursor_started);
            let prompt = call.prompt;
            let deliver_started = std::time::Instant::now();
            crate::input::skylight::invalidate_primed_key_windows();
            let pressed = run_input("desktop press_key", move || {
                let modifiers: Vec<&str> = modifiers.iter().map(String::as_str).collect();
                crate::input::keyboard::press_key_global(prompt, &key_for_input, &modifiers)
            })
            .await;
            timings.deliver = elapsed_ms(deliver_started);
            crate::input::skylight::invalidate_primed_key_windows();
            crate::apps::invalidate_frontmost_pid_cache();
            pressed?;
            return Ok(DeliveryOutcome::untargeted(
                ActionTransport::MacosCgEventHid,
                format!("Pressed '{key}' on the desktop."),
            ));
        }
        let pid = pid as i32;
        let delivery_mode = call.delivery;
        let mut modifiers = modifiers;
        let key_raw = key;
        let (element_index, window_id, pre_focus_guard) = resolved.into_parts(window_id);
        let window_id = super::native_window_id(window_id)?;
        *logged_window_id = window_id;

        if let Err(error) = validate_post_target(pid) {
            return Err(delivery_failed(error));
        }

        // Remap "+" / "plus" → "=" + Shift (same physical key on US layout).
        let key = if key_raw == "+" || key_raw == "plus" {
            if !modifiers.iter().any(|m| m.eq_ignore_ascii_case("shift")) {
                modifiers.push("shift".to_string());
            }
            "=".to_string()
        } else {
            key_raw.clone()
        };
        let display_key = key_raw.clone();
        // delivery_mode gates the raise: background (default) never fronts the
        // window (auth-envelope post, even with window_id); foreground is the
        // explicit NSMenu-activation rung. Matches click/type_text.

        let fg = delivery_mode.is_foreground();

        // Argument-shape errors are reported before any gating or retained
        // lookups: a malformed call must fail the same way regardless of
        // background-target state.
        if !modifiers.is_empty() && !(fg && window_id.is_some()) {
            if let Some(error) = screen_sharing_modifier_delivery_error(
                crate::input::keyboard::is_screen_sharing_pid(pid),
                true,
                fg,
                window_id,
            ) {
                return Err(error);
            }
        }
        let pre_focus_ptr: Option<usize> = pre_focus_guard.as_ref().map(|g| g.as_ptr());
        let mut action_snapshot = crate::windows::ActionWindowSnapshot::default();
        let mut allow_cached_window = !fg && !locked_input && point.is_none();

        // ── Menu key equivalents in a background app (#7892) ──
        // Background key events never reach a native app's menu key
        // equivalents (cmd+a Select All in TextEdit). Such a
        // combo runs its menu item through accessibility, or is refused when
        // macOS keeps the item disabled. The route takes its own lease, so it
        // runs before the gate below.
        if should_route_background_menu_equivalent(fg, locked_input, window_id) {
            if let Some(wid) = window_id {
                let menu_started = std::time::Instant::now();
                if super::menu_equivalent::Combo::parse(&modifiers, &key).is_some() {
                    // Menu-equivalent lookup walks AX menus and may acquire a
                    // key scope or run focus_by_pixel; discard any earlier
                    // snapshot before entering it.
                    action_snapshot.invalidate_after_mutation();
                    allow_cached_window = false;
                    crate::windows::invalidate_window_description_cache();
                }
                let chord_display = super::menu_equivalent::format_chord_display(&modifiers, &key);
                let dispatch = super::menu_equivalent::try_run_background_menu_equivalent(
                    super::menu_equivalent::BackgroundMenuTarget {
                        state: &self.state,
                        call: &call,
                        pid,
                        window_id: wid,
                        modifiers: &modifiers,
                        key: &key,
                        key_display: chord_display,
                        point,
                        element_guard: pre_focus_guard.clone(),
                        element_index,
                    },
                    move |ptr| {
                        crate::input::ax_actions::with_confirmed_key_focus(
                            pid,
                            Some(ptr),
                            crate::input::ax_actions::focus_element,
                            |target| {
                                crate::input::ax_actions::element_has_keyboard_focus(pid, target)
                            },
                            || Ok(()),
                        )
                        .map_err(delivery_failed)
                    },
                )
                .await;
                timings.menu_equiv = elapsed_ms(menu_started);
                match dispatch {
                    super::menu_equivalent::BackgroundMenuDispatch::Handled(result) => {
                        crate::apps::invalidate_frontmost_pid_cache();
                        return result;
                    }
                    super::menu_equivalent::BackgroundMenuDispatch::FallThrough(scope) => {
                        if scope.is_some() {
                            action_snapshot.invalidate_after_mutation();
                            allow_cached_window = false;
                            crate::windows::invalidate_window_description_cache();
                            crate::apps::invalidate_frontmost_pid_cache();
                        }
                        *key_scope = scope;
                    }
                }
            }
        }

        // ── Exact-target background gate (macOS background input v1) ──
        // A window-addressed background key is process-scoped transport: it
        // must prove exact delivery to the requested window (fresh AXWindows
        // membership, not minimized/hidden, no competing same-pid keyboard
        // destination, proven element ancestry) BEFORE anything is sent —
        // including the px focus click. delivery_mode:"foreground" stays the
        // caller's explicit last resort and is not gated here.
        if !fg && point.is_none() && element_index.is_none() && is_paste_combo(&modifiers, &key) {
            action_snapshot.on_screen_mut().clear();
            allow_cached_window = false;
            if let Some(wid) = window_id {
                let chrome = spawn_blocking(move || {
                    super::type_text::is_browser_pid(pid)
                        && super::type_text::window_focus_is_browser_chrome_field(pid, wid)
                })
                .await
                .unwrap_or(false);
                if chrome {
                    return Err(Refusal::other(
                        "paste_target_is_browser_chrome",
                        "press_key: the browser's focused field is its own address/search bar, \
                         not a page field, so the paste was not sent. Focus the page field \
                         first (type_text with x,y, or a snapshot element_token), or use \
                         browser_cdp with Input.insertText for page text.",
                        serde_json::json!({"delivered": false}),
                    ));
                }
            }
        }

        let (gate_outcome, gate_deadline) = match window_id.filter(|_| !fg) {
            Some(wid) => {
                let gate_started = std::time::Instant::now();
                let gate_deadline = gate_started + super::GATE_HARD_DEADLINE;
                let action = super::window_keyboard_action(
                    cua_driver_core::background_input::BackgroundAction::GenericKey,
                );
                let gate = super::gate_from_snapshot_with_budget(
                    &mut action_snapshot,
                    pid,
                    wid,
                    pre_focus_ptr,
                    action,
                    locked_input,
                    allow_cached_window,
                    gate_started,
                )
                .await;
                timings.gate = elapsed_ms(gate_started);
                (gate?, Some(gate_deadline))
            }
            None => (super::SnapshotGateOutcome::default(), None),
        };
        let under_lock = gate_outcome.under_lock;

        // An arrow, Space or Return on a closed popup button opens its menu,
        // and in a window another app covers that raises the window above the
        // user's. Run after the background gate so unresponsive apps fail once,
        // locked-screen presses skip AX probing, both steps share one
        // `GATE_HARD_DEADLINE` budget, and `popup_check` can skip scanning
        // `AXChildren` when the gate confirmed an exact sheet-free window.
        if let Some(wid) = window_id {
            let modifier_refs: Vec<&str> = modifiers.iter().map(String::as_str).collect();
            if should_run_popup_check(fg, under_lock, point.is_some(), &key, &modifier_refs) {
                let popup_started = std::time::Instant::now();
                let deadline = gate_deadline.unwrap_or(popup_started + super::GATE_HARD_DEADLINE);
                let snapshot_ref = &mut action_snapshot;
                let target_ref = &pre_focus_guard;
                let doing = format!("pressing \"{display_key}\"");
                let popup_result = run_after_gate_popup_check_with(
                    pid,
                    wid,
                    gate_outcome,
                    deadline,
                    popup_started,
                    |remaining_hard, window_has_sheets| async move {
                        let target = target_ref.clone();
                        let mut windows = std::mem::take(snapshot_ref.on_screen_mut());
                        let outcome = super::run_gate_bounded(
                            pid,
                            remaining_hard,
                            move |cancel, phase, saw_unresponsive| {
                                use std::sync::atomic::Ordering;
                                let _keep_target = &target;
                                phase.store(
                                    crate::ax::exact_target::GATE_PHASE_WINDOWSERVER,
                                    Ordering::Release,
                                );
                                let cancel_ws = cancel.as_ref();
                                let mut ops = LivePopupCheckOps {
                                    pid,
                                    deadline,
                                    cancel: cancel.as_ref(),
                                    would_raise: true,
                                };
                                let result = run_popup_worker_with(
                                    pid,
                                    wid,
                                    element_index,
                                    window_has_sheets,
                                    &doing,
                                    || menu_would_raise(pid, wid, Some(&mut windows)),
                                    || {
                                        cancel_ws.load(Ordering::Acquire)
                                            || std::time::Instant::now() >= deadline
                                    },
                                    || {
                                        phase.store(
                                            crate::ax::exact_target::GATE_PHASE_AX,
                                            Ordering::Release,
                                        );
                                        let snap_before =
                                            cua_driver_core::desktop_state::desktop().snapshot();
                                        let focus_obs_before = u32::try_from(pid).ok().and_then(
                                            crate::events::active_focused_element_observer_state,
                                        );
                                        let explicit = target.as_ref().and_then(|guard| unsafe {
                                            Ax::retain(guard.as_ptr() as AXUIElementRef)
                                        });
                                        (
                                            explicit,
                                            (
                                                snap_before.connected,
                                                snap_before.epoch,
                                                focus_obs_before,
                                            ),
                                        )
                                    },
                                    &mut ops,
                                );
                                match result {
                                    Ok((checked, stamp_state)) => {
                                        let cached = stamp_state.and_then(
                                            |(connected, epoch, focus_obs)| {
                                                build_cached_focused_observation(
                                                    pid,
                                                    connected,
                                                    epoch,
                                                    focus_obs,
                                                    checked.observed,
                                                )
                                            },
                                        );
                                        Ok((checked.refusal, windows, cached))
                                    }
                                    Err(stop) => {
                                        if stop == PopupWorkerStop::Ax(AxIpcStop::AppUnresponsive) {
                                            saw_unresponsive.store(true, Ordering::Release);
                                        }
                                        Err(stop)
                                    }
                                }
                            },
                        )
                        .await;
                        apply_popup_check_outcome(snapshot_ref, pid, wid, outcome)
                    },
                )
                .await;
                timings.popup_check = elapsed_ms(popup_started);
                popup_result?;
            }
        }

        // The addressed window must be the app's confirmed key window before
        // any key (or focus click) goes out; otherwise refuse (window_not_key).
        // Under a lock it cannot be confirmed, and the caller accepted that.
        if key_scope.is_none() {
            let hints = match window_id.filter(|_| !fg && !under_lock) {
                Some(wid) => super::KeyScopeHints {
                    focused_window: action_snapshot.cached_focused_window_with_epoch(),
                    focused_element_window: action_snapshot
                        .cached_focused_element_window_with_stamp(pid, wid),
                    on_screen: action_snapshot
                        .on_screen()
                        .as_deref()
                        .is_some()
                        .then(|| action_snapshot.on_screen().clone()),
                },
                None => super::KeyScopeHints::default(),
            };
            let (scope, scope_timings) =
                super::acquire_key_scope_with_hints(pid, window_id, fg || under_lock, hints)
                    .await?;
            timings.toolkit_detect = scope_timings.toolkit_detect_ms;
            timings.key_scope_enter = scope_timings.key_scope_enter_ms;
            *key_scope = scope;
        }
        if key_scope
            .as_ref()
            .is_some_and(|scope| scope.mutated_focus())
        {
            action_snapshot.clear_focus_after_scope_mutation();
        }

        if let (true, Some(wid), Some(_)) = (under_lock, window_id, point) {
            return Err(super::locked_pixel_refusal(pid, wid));
        }

        // px form: pixel-click to focus, then the key goes to the focused element.
        // Reuses click's translation + delivery_mode; after it, deliver via the
        // plain background path (the focus-click already handled fronting if fg).
        let px_focus = point.is_some();
        if let Some(point) = point {
            action_snapshot.invalidate_after_mutation();
            super::focus_by_pixel(
                &self.state,
                cua_driver_core::os_backend::FocusClick {
                    pid: pid as u32,
                    window_id: window_id.map(u64::from),
                    point,
                    parent: &call,
                    native: false,
                },
                fg,
                None,
            )
            .await?;
        }

        // Validate window existence and ownership before moving the cursor,
        // snapshotting windows, or entering foreground HID activation so a
        // closed window fails fast instead of waiting on focus settle.
        if fg && !px_focus {
            action_snapshot.on_screen_mut().clear();
            if let Some(wid) = window_id {
                match spawn_blocking(move || {
                    crate::input::skylight::check_window_owner(pid as libc::pid_t, wid)
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => return Err(error.refusal()),
                    Err(error) => {
                        return Err(delivery_failed(anyhow::anyhow!(
                            "window ownership check task failed: {error}"
                        )));
                    }
                }
            }
        }

        // The px form's focus click already moved the cursor. Otherwise place
        // a named session's cursor on the element, or its remembered position,
        // or the window centre, so a keyboard-first session stays visible.
        if !px_focus {
            let cursor_started = std::time::Instant::now();
            let known_bounds = window_id
                .and_then(|wid| action_snapshot.cached_window_description(wid))
                .map(|w| w.bounds.clone());
            super::cursor_tools::position_keyboard_cursor_with_bounds(
                &self.state,
                &call,
                window_id,
                pre_focus_guard.as_ref(),
                known_bounds,
            )
            .await;
            timings.cursor_pos = elapsed_ms(cursor_started);
        }

        // ── Focus-suppression wrap (Swift WindowChangeDetector + FocusGuard) ──
        // Single-key presses can fire autocomplete (Return on a search
        // box opens a results popover) or trigger menu shortcuts that
        // open windows.
        //
        // The AX focus_element() pre-write also runs inside the closure
        // so any reflex activations it triggers are caught by both the
        // wildcard snapshot suppressor and the targeted FocusGuard lease.
        // Run `prior_front()` and `WindowChangeDetector::snapshot_with_windows`
        // off the Tokio async worker because both can issue synchronous
        // WindowServer IPCs.
        let watch_started = std::time::Instant::now();
        let snap_result = spawn_blocking(move || {
            let prior_front = action_snapshot.prior_front();
            let watch_snapshot =
                crate::window_change_detector::WindowChangeDetector::snapshot_with_windows(
                    prior_front,
                    action_snapshot.on_screen_mut(),
                );
            (action_snapshot, prior_front, watch_snapshot)
        })
        .await;
        timings.watch_snap = elapsed_ms(watch_started);
        let (action_snapshot, prior_front, watch_snapshot) = match snap_result {
            Ok(tuple) => tuple,
            Err(error) => {
                return Err(delivery_failed(anyhow::anyhow!(
                    "window-change snapshot task failed: {error}"
                )));
            }
        };
        let stack = action_snapshot.on_screen().as_deref().map(stacked);
        let reuse_cached_focus = !fg && !px_focus && !under_lock && pre_focus_guard.is_none();
        let cached_focused_window = reuse_cached_focus
            .then(|| action_snapshot.cached_focused_window_with_epoch())
            .flatten();
        let cached_focused_element = reuse_cached_focus
            .then(|| {
                window_id.and_then(|wid| {
                    action_snapshot.cached_focused_element_in_window_with_stamp(pid, wid)
                })
            })
            .flatten();
        let prompt = call.prompt;
        let (result, changes, guarded_timings) = run_guarded_with_snapshot(
            (!fg).then_some(pid),
            prior_front,
            "press_key.CGEvent",
            watch_snapshot,
            stack,
            move || {
                let pre_focus_ptr = pre_focus_guard.as_ref().map(|guard| guard.as_ptr());
                let m: Vec<&str> = modifiers.iter().map(String::as_str).collect();
                // Foreground rung: keep the exact target frontmost through a genuine
                // physical HID key down/up pair, then restore. PID-routed events without the
                // authentication envelope reach NSMenu, but Chromium/Electron may
                // silently discard them even while frontmost; the guarded HID route
                // is accepted by both. Skipped when px-focus already handled the
                // target-specific foreground transition.
                if fg && !px_focus {
                    cua_driver_core::desktop_state::desktop().note_activation();
                    let wid = window_id.ok_or_else(|| {
                        anyhow::anyhow!("delivery_mode=foreground requires window_id for press_key")
                    })?;
                    // A sheet the Open and Save Panel Service draws takes its
                    // keys in that process; the HID queue only reaches the
                    // app that owns the frame.
                    if let Some(route) = crate::windows::PanelRoute::find(pid, Some(wid), true) {
                        return dispatch_with_ax_oracle(pid, window_id, pre_focus_ptr, || {
                            if crate::input::keyboard::press_key_while(
                                route.recipient,
                                &key,
                                &m,
                                || route.holds(pid, Some(wid)),
                            )? {
                                Ok(())
                            } else {
                                anyhow::bail!(
                                    "the panel closed before the key was sent, so nothing was sent"
                                )
                            }
                        });
                    }
                    return dispatch_with_ax_oracle(pid, window_id, pre_focus_ptr, || {
                        crate::input::skylight::with_foreground_hid_activation_verified_owner(
                            pid as libc::pid_t,
                            wid,
                            || {
                                // Activation may replace the first responder; confirm inside the HID guard.
                                crate::input::ax_actions::with_confirmed_key_focus(
                                    pid,
                                    pre_focus_ptr,
                                    crate::input::ax_actions::focus_element,
                                    |target| {
                                        crate::input::ax_actions::element_has_keyboard_focus(
                                            pid, target,
                                        )
                                    },
                                    || {
                                        crate::input::keyboard::press_key_bare_global(
                                            prompt, pid, &key, &m,
                                        )
                                    },
                                )
                            },
                        )
                    });
                }
                // locked_input under a lock: the key alone, only while the
                // gate still holds, with nothing read back.
                if let Some(wid) = window_id.filter(|_| under_lock) {
                    if !crate::input::keyboard::press_key_while(pid, &key, &m, || {
                        super::locked_keys_may_send(pid, wid)
                    })? {
                        anyhow::bail!("{}", super::LOCKED_KEYS_STOPPED);
                    }
                    return Ok(false);
                }
                // Re-validate cached intra-request AX focus observations after
                // hopping onto the blocking worker thread.
                let desktop_snap = cua_driver_core::desktop_state::desktop().snapshot();
                let focus_obs = u32::try_from(pid)
                    .ok()
                    .and_then(crate::events::active_focused_element_observer_state);
                let valid_focused_element = cached_focused_element.and_then(|(el, stamp)| {
                    stamp
                        .matches(pid, desktop_snap.connected, desktop_snap.epoch, focus_obs)
                        .then_some(el)
                });
                let valid_focused_window = cached_focused_window.and_then(|(win, epoch)| {
                    (desktop_snap.connected && desktop_snap.epoch == epoch).then_some(win)
                });
                // background (default): auth-envelope post, no raise.
                dispatch_with_ax_oracle_cached(
                    pid,
                    window_id,
                    pre_focus_ptr,
                    valid_focused_element,
                    || {
                        crate::input::ax_actions::with_confirmed_key_focus(
                            pid,
                            pre_focus_ptr,
                            crate::input::ax_actions::focus_element,
                            |target| {
                                crate::input::ax_actions::element_has_keyboard_focus(pid, target)
                            },
                            || match window_id {
                                Some(wid) if !fg && !locked_input => {
                                    press_background_key_with_focused(
                                        pid,
                                        wid,
                                        &key,
                                        &m,
                                        valid_focused_window,
                                    )
                                }
                                _ => crate::input::keyboard::press_key(pid, &key, &m),
                            },
                        )
                    },
                )
            },
        )
        .await;
        timings.deliver = guarded_timings.deliver_ms;
        timings.watch_detect = guarded_timings.watch_detect_ms;

        let confirmed = result.map_err(delivery_failed)?;
        let label = if fg {
            " (delivery_mode:foreground)"
        } else {
            ""
        };
        let chromium = if !fg && !confirmed && !under_lock {
            let chromium_started = std::time::Instant::now();
            let is_chromium = spawn_blocking(move || super::type_text::is_chromium_embedder(pid))
                .await
                .unwrap_or(false);
            timings.chromium_check = elapsed_ms(chromium_started);
            is_chromium
        } else {
            false
        };
        let note = if under_lock {
            super::UNDER_LOCK_NOTE.to_owned()
        } else if chromium {
            format!(" {}", super::CHROMIUM_BACKGROUND_KEY_NOTE)
        } else {
            String::new()
        };
        let summary = format!("✅ Pressed {display_key} on pid {pid}{label}.{note}");
        Ok(changes.after(pressed(confirmed, delivery_mode, chromium, summary)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paste_combo_detection() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_paste_combo(&m(&["cmd"]), "v"));
        assert!(is_paste_combo(&m(&["Command", "shift"]), "V"));
        assert!(!is_paste_combo(&m(&["ctrl"]), "v"));
        assert!(!is_paste_combo(&m(&["cmd"]), "c"));
    }

    #[test]
    fn screen_sharing_modifier_hotkeys_fail_closed_without_foreground_window() {
        for (foreground, window_id) in [(false, None), (false, Some(7)), (true, None)] {
            let result = screen_sharing_modifier_delivery_error(true, true, foreground, window_id)
                .expect("unsafe Screen Sharing modifier route must be refused");
            let structured = result.fields();
            assert_eq!(structured["code"], "SCREEN_SHARING_REQUIRES_FOREGROUND_HID");
            assert_eq!(structured["effect"], "refused");
            assert_eq!(structured["escalation"]["recommended"], "foreground");
            assert_eq!(structured["escalation"]["requires"][0], "window_id");
        }
        assert!(screen_sharing_modifier_delivery_error(true, true, true, Some(7)).is_none());
        assert!(screen_sharing_modifier_delivery_error(true, false, false, None).is_none());
        assert!(screen_sharing_modifier_delivery_error(false, true, false, None).is_none());
    }

    #[test]
    fn targeted_key_requires_focus_readback_before_dispatch() {
        use std::cell::RefCell;
        let events = RefCell::new(Vec::new());
        let result = crate::input::ax_actions::with_confirmed_key_focus(
            0,
            Some(42),
            |target| {
                events.borrow_mut().push(("focus", target));
                Ok(())
            },
            |target| {
                events.borrow_mut().push(("verify", target));
                false
            },
            || {
                events.borrow_mut().push(("dispatch", 0));
                Ok(())
            },
        );
        let failure = delivery_failed(result.unwrap_err());
        assert_eq!(failure.fields()["code"], "target_focus_unconfirmed");
        assert_eq!(failure.fields()["effect"], "refused");
        let events = events.borrow();
        assert!(events.len() >= 4);
        for pair in events.chunks(2) {
            assert_eq!(pair, &[("focus", 42), ("verify", 42)]);
        }
    }

    #[test]
    fn targeted_key_retries_focus_before_dispatch() {
        use std::cell::RefCell;
        let events = RefCell::new(Vec::new());
        let mut checks = 0;
        crate::input::ax_actions::with_confirmed_key_focus(
            0,
            Some(42),
            |target| {
                events.borrow_mut().push(("focus", target));
                Ok(())
            },
            |target| {
                events.borrow_mut().push(("verify", target));
                checks += 1;
                checks == 2
            },
            || {
                events.borrow_mut().push(("dispatch", 0));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *events.borrow(),
            vec![
                ("focus", 42),
                ("verify", 42),
                ("focus", 42),
                ("verify", 42),
                ("dispatch", 0)
            ]
        );
    }

    #[test]
    fn confirmed_target_dispatches_once_and_window_keys_do_not_focus() {
        use std::cell::Cell;
        let sent = Cell::new(0);
        for target in [Some(42), None] {
            crate::input::ax_actions::with_confirmed_key_focus(
                0,
                target,
                |_| Ok(()),
                |_| true,
                || {
                    sent.set(sent.get() + 1);
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(sent.get(), 2);
        let failed = crate::input::ax_actions::with_confirmed_key_focus(
            0,
            Some(42),
            |_| anyhow::bail!("focus unavailable"),
            |_| panic!("must not confirm failed focus"),
            || -> anyhow::Result<()> { panic!("must not dispatch") },
        );
        assert_eq!(failed.unwrap_err().to_string(), "focus unavailable");
        crate::input::ax_actions::with_confirmed_key_focus(
            0,
            None,
            |_| panic!("window key has no element"),
            |_| panic!("window key has no element"),
            || Ok(()),
        )
        .unwrap();
    }

    #[test]
    fn only_a_background_key_to_a_chromium_app_recommends_foreground() {
        use cua_driver_contract::{ActionDeliveryMode, ActionEffect, ActionEscalationTarget};
        let public = |confirmed, mode, chromium| {
            let sent = pressed(confirmed, mode, chromium, String::new());
            sent.record.public_result().unwrap()
        };
        let sent = public(false, DeliveryMode::BackgroundPreferred, false);
        assert_eq!(sent.effect, ActionEffect::Unverifiable);
        assert_eq!(sent.delivery.unwrap().mode, ActionDeliveryMode::Background);
        assert!(sent.escalation.is_none());

        let confirmed = public(true, DeliveryMode::BackgroundPreferred, false);
        assert_eq!(confirmed.effect, ActionEffect::Confirmed);
        assert_eq!(confirmed.evidence.unwrap().len(), 1);
        assert!(confirmed.escalation.is_none());

        let chromium = public(false, DeliveryMode::BackgroundPreferred, true);
        assert_eq!(chromium.effect, ActionEffect::Unverifiable);
        assert_eq!(
            chromium.escalation.unwrap().target,
            ActionEscalationTarget::Foreground
        );
        let foreground = public(false, DeliveryMode::Foreground, false);
        assert_eq!(
            foreground.delivery.unwrap().mode,
            ActionDeliveryMode::Foreground
        );
    }

    #[test]
    fn definitely_dead_pid_is_a_typed_delivery_failure() {
        let child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("spawn short-lived child");
        let pid = child.id() as i32;
        let mut child = child;
        child.wait().expect("wait for child exit");
        let failure = delivery_failed(validate_post_target(pid).unwrap_err());
        assert_eq!(failure.fields()["code"], "delivery_failed");
    }

    #[test]
    fn keys_that_open_a_popup_menu_are_checked_only_in_the_background() {
        for key in ["down", "up", "space", " ", "return", "enter", "ArrowDown"] {
            assert!(
                super::key_may_open_background_popup(false, false, key, &[]),
                "{key}"
            );
            // Foreground stays the caller's explicit choice.
            assert!(
                !super::key_may_open_background_popup(true, false, key, &[]),
                "{key}"
            );
            // The pixel form's focus click is gated on its own.
            assert!(
                !super::key_may_open_background_popup(false, true, key, &[]),
                "{key}"
            );
        }
        // Letters type-select an item without opening the menu.
        for key in ["o", "f", "1", "tab", "escape", "left"] {
            assert!(
                !super::key_may_open_background_popup(false, false, key, &[]),
                "{key}"
            );
        }
        assert!(!super::key_may_open_background_popup(
            false,
            false,
            "down",
            &["cmd"]
        ));
    }

    #[test]
    fn background_menu_equivalent_gate_requires_background_unlocked_window_target() {
        assert!(should_route_background_menu_equivalent(
            false,
            false,
            Some(42)
        ));
        assert!(!should_route_background_menu_equivalent(
            true,
            false,
            Some(42)
        ));
        assert!(!should_route_background_menu_equivalent(
            false,
            true,
            Some(42)
        ));
        assert!(!should_route_background_menu_equivalent(false, false, None));
    }

    #[test]
    fn foreground_hid_press_key_fails_fast_with_window_not_found_on_dead_window() {
        let start = std::time::Instant::now();
        let err = crate::input::skylight::with_foreground_hid_activation(
            std::process::id() as libc::pid_t,
            0,
            || panic!("must not dispatch a key to a closed window"),
        )
        .unwrap_err();
        assert!(
            start.elapsed() < std::time::Duration::from_millis(200),
            "dead window must fail fast without waiting for focus settle"
        );
        let failure = delivery_failed(err);
        let structured = failure.fields();
        assert_eq!(structured["code"], "window_not_found");
        assert_eq!(structured["effect"], "refused");
        assert_eq!(structured["dispatched"], false);
        assert_eq!(structured["window_id"], 0);
        assert_eq!(
            structured["message"],
            "window_id 0 is closed, stale, or unknown"
        );

        let mismatch = delivery_failed(
            crate::input::skylight::check_window_owner_from(
                42,
                122,
                crate::windows::WindowOwner::ForeignPid {
                    owner_pid: 99,
                    owner_app_name: "Browser".into(),
                },
            )
            .unwrap_err()
            .into(),
        );
        let mismatch_structured = mismatch.fields();
        assert_eq!(mismatch_structured["code"], "window_pid_mismatch");
        assert_eq!(mismatch_structured["owner_pid"], 99);
        assert_eq!(mismatch_structured["window_id"], 122);
    }

    #[test]
    fn pre_key_snapshot_gate_clear_and_popup_reuse() {
        use cua_driver_core::background_retry::RetryPolicy;
        use std::time::Duration;

        let policy = RetryPolicy {
            unproven_regathers: 3,
            unproven_pause: Duration::from_millis(100),
            unproven_budget: Duration::from_millis(5_000),
            unresponsive_budget: Duration::from_millis(5_000),
            unresponsive_pause: Duration::from_millis(250),
        };
        assert!(!should_clear_after_gate(
            false,
            Duration::from_millis(500),
            policy
        ));
        assert!(!should_clear_after_gate(
            true,
            Duration::from_millis(99),
            policy
        ));
        assert!(should_clear_after_gate(
            true,
            Duration::from_millis(100),
            policy
        ));
        assert!(should_clear_after_gate(
            true,
            Duration::from_millis(250),
            policy
        ));

        let make_desc = |window_id, pid| crate::windows::WindowDescription {
            window_id,
            pid,
            app_name: "App".into(),
            title: "Win".into(),
            bounds: crate::windows::WindowBounds {
                x: 0.0,
                y: 0.0,
                width: 400.0,
                height: 300.0,
            },
            layer: 0,
            is_on_screen: true,
            alpha: 1.0,
        };
        let mut cache = crate::windows::OnScreenWindows::default();
        let mut captures = 0usize;
        let first = cache.get_or_capture_with(|| {
            captures += 1;
            vec![make_desc(1, 10), make_desc(2, 42)]
        });
        assert!(stacked(first).covered(42, 2));
        let reused = cache.as_deref().expect("cached");
        assert!(!stacked(reused).raised(42, 10));
        assert_eq!(captures, 1);

        // Clearing across a mutating boundary or gate retry forces a fresh read.
        cache.clear();
        assert!(cache.as_deref().is_none());
        let refreshed = cache.get_or_capture_with(|| {
            captures += 1;
            vec![make_desc(2, 42), make_desc(1, 10)]
        });
        assert!(stacked(refreshed).raised(42, 10));
        assert_eq!(captures, 2);
    }

    #[test]
    fn ax_oracle_checks_web_area_once_for_definitive_and_rechecks_incomplete() {
        use super::super::type_text::WebAreaClassification;
        use std::cell::Cell;

        // Native control: polled 5 times before value changes; classification runs once.
        let web_checks = Cell::new(0);
        let state_reads = Cell::new(0);
        let dispatched = Cell::new(false);
        let changed = dispatch_with_ax_oracle_with(
            || Some(99usize),
            |&el| {
                assert_eq!(el, 99);
                web_checks.set(web_checks.get() + 1);
                WebAreaClassification::NonWebContent
            },
            |_| {
                let n = state_reads.get();
                state_reads.set(n + 1);
                Some(AxKeyState {
                    value: Some(if n >= 5 { "after" } else { "before" }.into()),
                    selected: None,
                })
            },
            || {
                dispatched.set(true);
                Ok(())
            },
            |check| (0..10).any(|_| check()),
        )
        .expect("dispatch ok");
        assert!(dispatched.get());
        assert!(changed);
        assert_eq!(
            web_checks.get(),
            1,
            "definitive NonWebContent must be hoisted across poll ticks"
        );
        assert_eq!(state_reads.get(), 6, "1 initial read + 5 poll ticks");

        // Native control that never changes: classification still runs once across 12 ticks.
        let web_checks = Cell::new(0);
        let state_reads = Cell::new(0);
        let changed = dispatch_with_ax_oracle_with(
            || Some(7usize),
            |_| {
                web_checks.set(web_checks.get() + 1);
                WebAreaClassification::NonWebContent
            },
            |_| {
                state_reads.set(state_reads.get() + 1);
                Some(AxKeyState {
                    value: None,
                    selected: Some(false),
                })
            },
            || Ok(()),
            |check| {
                for _ in 0..12 {
                    if check() {
                        return true;
                    }
                }
                false
            },
        )
        .expect("dispatch ok");
        assert!(!changed);
        assert_eq!(web_checks.get(), 1);
        assert_eq!(state_reads.get(), 13);

        // Web area element: skips both `read_state` and `poll`, still dispatches.
        let web_checks = Cell::new(0);
        let changed = dispatch_with_ax_oracle_with(
            || Some(11usize),
            |_| {
                web_checks.set(web_checks.get() + 1);
                WebAreaClassification::WebContent
            },
            |_| panic!("must not read AX state for web area element"),
            || Ok(()),
            |_| panic!("must not poll AX state for web area element"),
        )
        .expect("dispatch ok");
        assert!(!changed);
        assert_eq!(web_checks.get(), 1);

        // Incomplete classification before dispatch is re-checked on poll ticks;
        // once a tick resolves to WebContent, it suppresses readback and is cached.
        let web_checks = Cell::new(0);
        let state_reads = Cell::new(0);
        let changed = dispatch_with_ax_oracle_with(
            || Some(12usize),
            |_| {
                let n = web_checks.get();
                web_checks.set(n + 1);
                if n < 2 {
                    WebAreaClassification::Incomplete
                } else {
                    WebAreaClassification::WebContent
                }
            },
            |_| {
                let n = state_reads.get();
                state_reads.set(n + 1);
                Some(AxKeyState {
                    value: Some(if n >= 2 { "shim-echo" } else { "before" }.into()),
                    selected: None,
                })
            },
            || Ok(()),
            |check| (0..6).any(|_| check()),
        )
        .expect("dispatch ok");
        assert!(!changed, "late WebContent must suppress untrusted readback");
        assert_eq!(web_checks.get(), 3, "before + tick 0 + tick 1 (cached)");
        assert_eq!(state_reads.get(), 2, "before + tick 0 only");

        // Incomplete -> NonWebContent caches NonWebContent for subsequent ticks.
        let web_checks = Cell::new(0);
        let state_reads = Cell::new(0);
        let changed = dispatch_with_ax_oracle_with(
            || Some(13usize),
            |_| {
                let n = web_checks.get();
                web_checks.set(n + 1);
                if n == 0 {
                    WebAreaClassification::Incomplete
                } else {
                    WebAreaClassification::NonWebContent
                }
            },
            |_| {
                let n = state_reads.get();
                state_reads.set(n + 1);
                Some(AxKeyState {
                    value: Some(if n >= 4 { "after" } else { "before" }.into()),
                    selected: None,
                })
            },
            || Ok(()),
            |check| (0..8).any(|_| check()),
        )
        .expect("dispatch ok");
        assert!(changed);
        assert_eq!(web_checks.get(), 2, "before (Incomplete) + tick 0 (cached)");

        // No focused element: skips web-area check, read_state, and poll.
        let changed = dispatch_with_ax_oracle_with::<usize>(
            || None,
            |_| panic!("must not check web area when no element is focused"),
            |_| panic!("must not read AX state when no element is focused"),
            || Ok(()),
            |_| panic!("must not poll when no element is focused"),
        )
        .expect("dispatch ok");
        assert!(!changed);
    }

    #[test]
    fn press_key_timings_threshold_and_serialization() {
        let fast = PressKeyTimings {
            popup_check: 1,
            menu_equiv: 2,
            gate: 3,
            toolkit_detect: 4,
            key_scope_enter: 5,
            cursor_pos: 6,
            watch_snap: 7,
            deliver: 8,
            watch_detect: 9,
            chromium_check: 10,
            key_scope_drop: 11,
            total: SLOW_PRESS_KEY_LOG_MS,
        };
        assert!(!should_log_slow_press_key_timings(&fast));
        let rendered = serde_json::to_value(fast).expect("serialize press_key timings");
        assert_eq!(rendered["popup_check"], 1);
        assert_eq!(rendered["menu_equiv"], 2);
        assert_eq!(rendered["gate"], 3);
        assert_eq!(rendered["toolkit_detect"], 4);
        assert_eq!(rendered["key_scope_enter"], 5);
        assert_eq!(rendered["cursor_pos"], 6);
        assert_eq!(rendered["watch_snap"], 7);
        assert_eq!(rendered["deliver"], 8);
        assert_eq!(rendered["watch_detect"], 9);
        assert_eq!(rendered["chromium_check"], 10);
        assert_eq!(rendered["key_scope_drop"], 11);
        assert_eq!(rendered["total"], SLOW_PRESS_KEY_LOG_MS);

        let slow = PressKeyTimings {
            total: SLOW_PRESS_KEY_LOG_MS + 1,
            ..PressKeyTimings::default()
        };
        assert!(should_log_slow_press_key_timings(&slow));
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FakeAxNode {
        id: u32,
        role: Option<&'static str>,
        window: Option<Box<FakeAxNode>>,
        window_id: Option<u32>,
        owning_window_id: Option<AxWindowId>,
        has_sheet_child: bool,
        nearest_ancestor: Option<AxWindowId>,
        value: &'static str,
        label: &'static str,
    }

    impl FakeAxNode {
        fn window(id: u32, wid: u32) -> Self {
            Self {
                id,
                role: Some("AXWindow"),
                window: None,
                window_id: Some(wid),
                owning_window_id: Some(AxWindowId::window(wid)),
                has_sheet_child: false,
                nearest_ancestor: None,
                value: "",
                label: "",
            }
        }

        fn element(id: u32, role: &'static str, window: FakeAxNode) -> Self {
            Self {
                id,
                role: Some(role),
                window: Some(Box::new(window)),
                window_id: None,
                owning_window_id: None,
                has_sheet_child: false,
                nearest_ancestor: None,
                value: "",
                label: "",
            }
        }
    }

    struct FakePopupOps {
        focused: Result<FocusedProbe<FakeAxNode>, AxIpcStop>,
        role_and_window_err: Option<AxIpcStop>,
        owning_window_id_err: Option<AxIpcStop>,
        sheet_child_err: Option<AxIpcStop>,
        nearest_ancestor_err: Option<AxIpcStop>,
        menu_open: Result<bool, AxIpcStop>,
        would_raise: bool,
        page_drawn: bool,
        probe_focused_calls: usize,
        read_role_calls: usize,
        role_and_window_calls: usize,
        window_id_calls: usize,
        owning_window_id_calls: usize,
        sheet_child_calls: usize,
        nearest_ancestor_calls: usize,
        menu_open_calls: usize,
        menu_would_raise_calls: usize,
        page_drawn_calls: usize,
    }

    impl FakePopupOps {
        fn new(focused: Result<FocusedProbe<FakeAxNode>, AxIpcStop>) -> Self {
            Self {
                focused,
                role_and_window_err: None,
                owning_window_id_err: None,
                sheet_child_err: None,
                nearest_ancestor_err: None,
                menu_open: Ok(false),
                would_raise: true,
                page_drawn: false,
                probe_focused_calls: 0,
                read_role_calls: 0,
                role_and_window_calls: 0,
                window_id_calls: 0,
                owning_window_id_calls: 0,
                sheet_child_calls: 0,
                nearest_ancestor_calls: 0,
                menu_open_calls: 0,
                menu_would_raise_calls: 0,
                page_drawn_calls: 0,
            }
        }
    }

    impl PopupCheckOps for FakePopupOps {
        type Element = FakeAxNode;

        fn probe_focused(&mut self) -> Result<FocusedProbe<Self::Element>, AxIpcStop> {
            self.probe_focused_calls += 1;
            self.focused.clone()
        }

        fn read_role(&mut self, element: &Self::Element) -> Result<Option<String>, AxIpcStop> {
            self.read_role_calls += 1;
            Ok(element.role.map(str::to_owned))
        }

        fn read_role_and_window(
            &mut self,
            element: &Self::Element,
        ) -> Result<(Option<String>, Option<Self::Element>), AxIpcStop> {
            self.role_and_window_calls += 1;
            if let Some(err) = self.role_and_window_err {
                return Err(err);
            }
            Ok((
                element.role.map(str::to_owned),
                element.window.as_deref().cloned(),
            ))
        }

        fn window_id(&mut self, window: &Self::Element) -> Result<Option<u32>, AxIpcStop> {
            self.window_id_calls += 1;
            Ok(window.window_id)
        }

        fn owning_window_id(
            &mut self,
            window: &Self::Element,
        ) -> Result<Option<AxWindowId>, AxIpcStop> {
            self.owning_window_id_calls += 1;
            if let Some(err) = self.owning_window_id_err {
                return Err(err);
            }
            Ok(window.owning_window_id)
        }

        fn window_has_sheet_child(&mut self, window: &Self::Element) -> Result<bool, AxIpcStop> {
            self.sheet_child_calls += 1;
            if let Some(err) = self.sheet_child_err {
                return Err(err);
            }
            Ok(window.has_sheet_child)
        }

        fn nearest_window_ancestor(
            &mut self,
            element: &Self::Element,
        ) -> Result<Option<AxWindowId>, AxIpcStop> {
            self.nearest_ancestor_calls += 1;
            if let Some(err) = self.nearest_ancestor_err {
                return Err(err);
            }
            Ok(element.nearest_ancestor)
        }

        fn popup_menu_is_open(&mut self, _element: &Self::Element) -> Result<bool, AxIpcStop> {
            self.menu_open_calls += 1;
            self.menu_open
        }

        fn menu_would_raise(&mut self) -> bool {
            self.menu_would_raise_calls += 1;
            self.would_raise
        }

        fn is_page_drawn_dropdown(&mut self, _element: &Self::Element) -> bool {
            self.page_drawn_calls += 1;
            self.page_drawn
        }

        fn read_popup_details(&mut self, element: &Self::Element) -> PopupElementDetails {
            PopupElementDetails {
                current: element.value.to_owned(),
                label: element.label.to_owned(),
            }
        }
    }

    #[test]
    fn popup_check_short_circuits_non_popup_without_reading_children() {
        let win = FakeAxNode::window(1, 7);
        let web_area = FakeAxNode::element(2, "AXWebArea", win.clone());
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(web_area.clone())));
        let result =
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
                .expect("ok");
        assert!(result.refusal.is_none());
        assert_eq!(ops.probe_focused_calls, 1);
        assert_eq!(ops.role_and_window_calls, 1);
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(ops.menu_open_calls, 0);
        assert_eq!(ops.menu_would_raise_calls, 0);
        assert_eq!(ops.page_drawn_calls, 0);
        assert_eq!(
            result.observed,
            Some(PopupCheckObservation {
                in_window: Some(web_area),
                element_window: Some(7),
            })
        );

        // Even when `window_has_sheets == true`, a non-popup skips `AXChildren`.
        let field = FakeAxNode::element(3, "AXTextField", win.clone());
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(field.clone())));
        let result =
            popup_key_refusal_with(42, 7, None, None, true, "pressing \"space\"", &mut ops)
                .expect("ok");
        assert!(result.refusal.is_none());
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(ops.menu_open_calls, 0);
        assert_eq!(
            result.observed,
            Some(PopupCheckObservation {
                in_window: Some(field.clone()),
                element_window: Some(7),
            })
        );

        // When targeting a sheet (9) while `AXWindow` reports parent (7) on a
        // non-popup, leave `observed` empty instead of caching `in_window = None`.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(field)));
        let result =
            popup_key_refusal_with(42, 9, None, None, true, "pressing \"space\"", &mut ops)
                .expect("ok");
        assert!(result.refusal.is_none());
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(result.observed, None);
    }

    #[test]
    fn popup_check_refuses_closed_popup_and_preserves_sheet_and_dropdown_parity() {
        let win = FakeAxNode::window(1, 7);
        let mut popup = FakeAxNode::element(2, "AXPopUpButton", win);
        popup.value = "Low";
        popup.label = "Priority";

        // Covered target window + closed AXPopUpButton + sheet-free -> refuses with 0 AXChildren reads.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        let result =
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"down\"", &mut ops)
                .expect("ok");
        let refusal = result.refusal.expect("must refuse closed popup");
        assert_eq!(refusal.fields()["code"], "background_unavailable");
        assert_eq!(
            refusal.fields()["reason"],
            super::super::menu_raise::POPUP_MENU_WOULD_RAISE
        );
        assert_eq!(refusal.fields()["current_value"], "Low");
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(ops.owning_window_id_calls, 0);

        // Already open popup -> allowed.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.menu_open = Ok(true);
        assert!(
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"down\"", &mut ops)
                .expect("ok")
                .refusal
                .is_none()
        );

        // Uncovered window (`menu_would_raise == false`) -> allowed.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.would_raise = false;
        assert!(
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"down\"", &mut ops)
                .expect("ok")
                .refusal
                .is_none()
        );

        // Chromium page-drawn dropdown (`aria-haspopup`) -> allowed.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.page_drawn = true;
        assert!(
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"down\"", &mut ops)
                .expect("ok")
                .refusal
                .is_none()
        );

        // Explicit element_token skips `probe_focused` and does not emit an observation.
        let mut ops = FakePopupOps::new(Err(AxIpcStop::AppUnresponsive));
        let explicit_res = popup_key_refusal_with(
            42,
            7,
            Some(3),
            Some(popup),
            false,
            "pressing \"return\"",
            &mut ops,
        )
        .expect("ok");
        assert_eq!(ops.probe_focused_calls, 0);
        assert!(explicit_res.observed.is_none());
        let refusal = explicit_res.refusal.expect("must refuse explicit popup");
        assert!(refusal
            .to_string()
            .contains("[3] AXPopUpButton \"Priority\""));

        // Sibling window popup -> allowed without reading `AXChildren`.
        let sibling_win = FakeAxNode::window(10, 99);
        let sibling_popup = FakeAxNode::element(11, "AXPopUpButton", sibling_win);
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(sibling_popup)));
        let res = popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_none());
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(res.observed.unwrap().element_window, Some(99));

        // Popup whose `AXWindow` is itself an `AXSheet` attached to target window 7 -> refuses.
        let sheet_win = FakeAxNode {
            id: 20,
            role: Some("AXSheet"),
            window: None,
            window_id: Some(200),
            owning_window_id: Some(AxWindowId::sheet(200, 7)),
            has_sheet_child: false,
            nearest_ancestor: None,
            value: "",
            label: "",
        };
        let sheet_popup = FakeAxNode::element(21, "AXPopUpButton", sheet_win);
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(sheet_popup)));
        let res = popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_some());
        assert_eq!(ops.sheet_child_calls, 0);
        assert_eq!(ops.owning_window_id_calls, 1);

        // Popup with `AXWindow = None` falls back to `nearest_window_ancestor`;
        // when unresolved it neither refuses nor poisons `observed` with `None`.
        let mut windowless = FakeAxNode {
            id: 30,
            role: Some("AXPopUpButton"),
            window: None,
            window_id: None,
            owning_window_id: None,
            has_sheet_child: false,
            nearest_ancestor: Some(AxWindowId::sheet(200, 7)),
            value: "",
            label: "Save As",
        };
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(windowless.clone())));
        let res = popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_some());
        assert_eq!(ops.nearest_ancestor_calls, 1);

        windowless.nearest_ancestor = None;
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(windowless)));
        let res = popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_none());
        assert_eq!(res.observed, None);
    }

    #[test]
    fn popup_check_sheet_flag_controls_children_walk_and_sheet_safety() {
        // Parent window 7 hosts attached sheet 200. AppKit reports `AXWindow` as 7.
        let mut parent = FakeAxNode::window(1, 7);
        parent.has_sheet_child = true;
        let mut popup_in_sheet = FakeAxNode::element(2, "AXPopUpButton", parent.clone());
        popup_in_sheet.nearest_ancestor = Some(AxWindowId::sheet(200, 7));

        // Targeting sheet 200 with `window_has_sheets = true` walks children and refuses.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup_in_sheet.clone())));
        let res = popup_key_refusal_with(42, 200, None, None, true, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_some());
        assert_eq!(ops.sheet_child_calls, 1);
        assert_eq!(ops.nearest_ancestor_calls, 1);
        assert_eq!(res.observed.unwrap().element_window, Some(200));

        // Targeting sheet 200 when popup actually lives in parent 7 (outside sheet) -> allowed.
        let mut popup_in_parent = FakeAxNode::element(3, "AXPopUpButton", parent);
        popup_in_parent.nearest_ancestor = Some(AxWindowId::window(7));
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup_in_parent)));
        let res = popup_key_refusal_with(42, 200, None, None, true, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_none());
        assert_eq!(ops.sheet_child_calls, 1);

        // Targeting parent 7: `window_has_sheets = false` skips `AXChildren`, while
        // `window_has_sheets = true` runs it; both refuse the closed popup.
        let mut ops_no_sheet = FakePopupOps::new(Ok(FocusedProbe::Element(popup_in_sheet.clone())));
        let res_no_sheet = popup_key_refusal_with(
            42,
            7,
            None,
            None,
            false,
            "pressing \"space\"",
            &mut ops_no_sheet,
        )
        .expect("ok");
        assert!(res_no_sheet.refusal.is_some());
        assert_eq!(ops_no_sheet.sheet_child_calls, 0);

        let mut ops_with_sheet = FakePopupOps::new(Ok(FocusedProbe::Element(popup_in_sheet)));
        let res_with_sheet = popup_key_refusal_with(
            42,
            7,
            None,
            None,
            true,
            "pressing \"space\"",
            &mut ops_with_sheet,
        )
        .expect("ok");
        assert!(res_with_sheet.refusal.is_some());
        assert_eq!(ops_with_sheet.sheet_child_calls, 1);

        // `target_may_have_sheets` matches gate exact-window and focused-sheet proofs.
        assert!(!target_may_have_sheets(
            true,
            Some(AxWindowId::window(7)),
            7
        ));
        assert!(!target_may_have_sheets(true, None, 7));
        assert!(target_may_have_sheets(
            true,
            Some(AxWindowId::sheet(200, 7)),
            7
        ));
        assert!(!target_may_have_sheets(
            true,
            Some(AxWindowId::sheet(200, 99)),
            7
        ));
        assert!(target_may_have_sheets(
            false,
            Some(AxWindowId::window(7)),
            200
        ));
    }

    #[test]
    fn popup_check_timeout_and_errors_never_poison_action_snapshot() {
        use crate::ax::bindings::{
            kAXErrorAPIDisabled, kAXErrorAttributeUnsupported, kAXErrorCannotComplete,
            kAXErrorFailure, kAXErrorNoValue,
        };
        use crate::ax::exact_target::classify_focused_attr_read;
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        let now = Instant::now();
        let future = now + Duration::from_secs(5);
        let past = now - Duration::from_millis(5);
        let active = AtomicBool::new(false);
        let cancelled = AtomicBool::new(true);

        assert_eq!(
            classify_focused_attr_read::<u32>(
                Ok(Some(11)),
                Duration::ZERO,
                2.0,
                Some(future),
                Some(&active),
                now
            ),
            Ok(FocusedProbe::Element(11))
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorNoValue),
                Duration::ZERO,
                2.0,
                Some(future),
                Some(&active),
                now
            ),
            Ok(FocusedProbe::Absent)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorAttributeUnsupported),
                Duration::ZERO,
                2.0,
                Some(future),
                Some(&active),
                now
            ),
            Ok(FocusedProbe::Absent)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Ok(None),
                Duration::ZERO,
                2.0,
                Some(past),
                Some(&active),
                now
            ),
            Err(AxIpcStop::Timeout)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorCannotComplete),
                Duration::from_millis(1_600),
                2.0,
                Some(future),
                Some(&active),
                now
            ),
            Err(AxIpcStop::AppUnresponsive)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorCannotComplete),
                Duration::from_millis(200),
                0.25,
                Some(future),
                Some(&active),
                now
            ),
            Err(AxIpcStop::Timeout)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorCannotComplete),
                Duration::from_millis(1),
                2.0,
                Some(past),
                Some(&active),
                now
            ),
            Err(AxIpcStop::Timeout)
        );
        assert_eq!(
            classify_focused_attr_read::<u32>(
                Err(kAXErrorCannotComplete),
                Duration::from_millis(1),
                2.0,
                Some(future),
                Some(&cancelled),
                now
            ),
            Err(AxIpcStop::Timeout)
        );
        for err in [kAXErrorCannotComplete, kAXErrorFailure, kAXErrorAPIDisabled] {
            assert_eq!(
                classify_focused_attr_read::<u32>(
                    Err(err),
                    Duration::from_millis(1),
                    2.0,
                    Some(future),
                    Some(&active),
                    now
                ),
                Ok(FocusedProbe::Unresolved),
                "fast non-absent error {err} must not be treated as authoritative absence"
            );
        }

        // `ActionWindowSnapshot` stays empty on `AppUnresponsive`, `Timeout`, and `Unresolved`,
        // and fails closed cleanly on `AppUnresponsive` / `Timeout`.
        let stamp = crate::windows::FocusedElementStamp {
            pid: 42,
            observer_generation: 1,
            epoch: 10,
            focus_epoch: 5,
        };
        for stop in [AxIpcStop::AppUnresponsive, AxIpcStop::Timeout] {
            let mut snapshot = crate::windows::ActionWindowSnapshot::default();
            let err =
                apply_popup_check_outcome(&mut snapshot, 42, 7, Ok(Err(PopupWorkerStop::Ax(stop))))
                    .expect_err("must fail closed");
            assert_eq!(err.fields()["code"], "app_unresponsive");
            assert_eq!(err.fields()["effect"], "refused");
            assert!(err.fields().get("escalation").is_none());
            assert!(
                !err.fields()["reason"].as_str().unwrap().contains("  "),
                "no double spaces"
            );
            assert_eq!(
                snapshot.cached_focused_element_window_at(42, 7, true, 10, Some((1, 5))),
                None
            );
        }

        // `Unresolved` does not call `seed_focused_element`.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Unresolved));
        let unresolved =
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
                .expect("ok");
        assert!(unresolved.refusal.is_none());
        assert!(unresolved.observed.is_none());
        let mut snapshot = crate::windows::ActionWindowSnapshot::default();
        let cached = build_cached_focused_observation::<Ax>(42, true, 10, Some((1, 5)), None);
        apply_popup_check_outcome(
            &mut snapshot,
            42,
            7,
            Ok(Ok((
                None,
                crate::windows::OnScreenWindows::default(),
                cached,
            ))),
        )
        .expect("ok");
        assert_eq!(
            snapshot.cached_focused_element_window_at(42, 7, true, 10, Some((1, 5))),
            None
        );

        // Authoritative `Absent` DOES seed `Some(None)`.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Absent));
        let absent =
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
                .expect("ok");
        assert!(absent.refusal.is_none());
        assert_eq!(
            absent.observed,
            Some(PopupCheckObservation {
                in_window: None,
                element_window: None,
            })
        );
        let cached = build_cached_focused_observation::<Ax>(
            42,
            true,
            10,
            Some((1, 5)),
            Some(PopupCheckObservation {
                in_window: None,
                element_window: None,
            }),
        );
        apply_popup_check_outcome(
            &mut snapshot,
            42,
            7,
            Ok(Ok((
                None,
                crate::windows::OnScreenWindows::default(),
                cached,
            ))),
        )
        .expect("ok");
        assert_eq!(
            snapshot.cached_focused_element_window_at(42, 7, true, 10, Some((1, 5))),
            Some((None, stamp))
        );

        // Authoritative `Element` seeds its window id.
        let mut snapshot = crate::windows::ActionWindowSnapshot::default();
        let self_ax = Ax::app(std::process::id() as i32).expect("self AXUIElement");
        let cached = build_cached_focused_observation(
            42,
            true,
            10,
            Some((1, 5)),
            Some(PopupCheckObservation {
                in_window: Some(self_ax),
                element_window: Some(7),
            }),
        );
        apply_popup_check_outcome(
            &mut snapshot,
            42,
            7,
            Ok(Ok((
                None,
                crate::windows::OnScreenWindows::default(),
                cached,
            ))),
        )
        .expect("ok");
        assert_eq!(
            snapshot.cached_focused_element_window_at(42, 7, true, 10, Some((1, 5))),
            Some((Some(7), stamp))
        );

        // `AxIpcStop` returned by batched attribute read, sheet child scan, or
        // open-menu check propagates out without yielding a cached observation.
        let mut parent = FakeAxNode::window(1, 7);
        parent.has_sheet_child = true;
        let popup = FakeAxNode::element(2, "AXPopUpButton", parent);

        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.role_and_window_err = Some(AxIpcStop::Timeout);
        assert!(matches!(
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops),
            Err(AxIpcStop::Timeout)
        ));

        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.sheet_child_err = Some(AxIpcStop::AppUnresponsive);
        assert!(matches!(
            popup_key_refusal_with(42, 7, None, None, true, "pressing \"space\"", &mut ops),
            Err(AxIpcStop::AppUnresponsive)
        ));

        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.menu_open = Err(AxIpcStop::Timeout);
        assert!(matches!(
            popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops),
            Err(AxIpcStop::Timeout)
        ));

        // `AppUnresponsive` from `owning_window_id` and `nearest_window_ancestor`
        // propagates fail-closed instead of collapsing to `Ok(None)`.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup.clone())));
        ops.owning_window_id_err = Some(AxIpcStop::AppUnresponsive);
        assert!(matches!(
            popup_key_refusal_with(42, 7, None, None, true, "pressing \"space\"", &mut ops),
            Err(AxIpcStop::AppUnresponsive)
        ));

        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(popup)));
        ops.nearest_ancestor_err = Some(AxIpcStop::AppUnresponsive);
        assert!(matches!(
            popup_key_refusal_with(42, 7, None, None, true, "pressing \"space\"", &mut ops),
            Err(AxIpcStop::AppUnresponsive)
        ));
    }

    #[test]
    fn non_popup_with_mismatched_ax_window_leaves_observed_none_and_details_respect_cancel() {
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        // Focused text field whose `AXWindow` is an attached `AXSheet` (wid 200)
        // while targeting parent window 7 with `window_has_sheets == false`.
        let sheet = FakeAxNode {
            id: 20,
            role: Some("AXSheet"),
            window: None,
            window_id: Some(200),
            owning_window_id: Some(AxWindowId::sheet(200, 7)),
            has_sheet_child: false,
            nearest_ancestor: None,
            value: "",
            label: "",
        };
        let sheet_field = FakeAxNode::element(21, "AXTextField", sheet);
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Element(sheet_field)));
        let res = popup_key_refusal_with(42, 7, None, None, false, "pressing \"space\"", &mut ops)
            .expect("ok");
        assert!(res.refusal.is_none());
        assert_eq!(res.observed, None);
        assert_eq!(ops.sheet_child_calls, 0);

        // `ActionWindowSnapshot` stays unseeded (not `Some(None)`), so
        // `dispatch_with_ax_oracle_cached` still confirms AX changes on the
        // attached sheet keystroke.
        let mut snapshot = crate::windows::ActionWindowSnapshot::default();
        let cached = build_cached_focused_observation::<Ax>(42, true, 10, Some((1, 5)), None);
        assert!(cached.is_none());
        apply_popup_check_outcome(
            &mut snapshot,
            42,
            7,
            Ok(Ok((
                res.refusal,
                crate::windows::OnScreenWindows::default(),
                cached,
            ))),
        )
        .expect("ok");
        assert_eq!(
            snapshot.cached_focused_element_window_at(42, 7, true, 10, Some((1, 5))),
            None
        );

        // `read_popup_details_within` short-circuits immediately when cancelled or expired.
        let app = Ax::app(std::process::id() as i32).expect("self AXUIElement");
        let cancelled = AtomicBool::new(true);
        let active = AtomicBool::new(false);
        let future = Instant::now() + Duration::from_secs(5);
        let expired = Instant::now() - Duration::from_millis(10);
        assert_eq!(
            unsafe { read_popup_details_within(*app, Some(future), Some(&cancelled)) },
            PopupElementDetails::default()
        );
        assert_eq!(
            unsafe { read_popup_details_within(*app, Some(expired), Some(&active)) },
            PopupElementDetails::default()
        );
    }

    #[tokio::test]
    async fn popup_check_shares_single_gate_deadline_and_skips_when_ineligible() {
        use std::cell::Cell;
        use std::time::{Duration, Instant};

        assert!(should_run_popup_check(false, false, false, "space", &[]));
        assert!(!should_run_popup_check(false, true, false, "space", &[]));
        assert!(!should_run_popup_check(true, false, false, "space", &[]));
        assert!(!should_run_popup_check(false, false, true, "space", &[]));
        assert!(!should_run_popup_check(false, false, false, "a", &[]));
        assert!(!should_run_popup_check(
            false,
            false,
            false,
            "space",
            &["cmd"]
        ));

        let gate_started = Instant::now();
        let gate_deadline = gate_started + super::super::GATE_HARD_DEADLINE;
        assert_eq!(
            super::super::GATE_HARD_DEADLINE,
            Duration::from_millis(5_500)
        );

        // 1. After gate consumes 3.0 s, popup_check receives only the remaining 2.5 s.
        let observed_remaining = Cell::new(None);
        let observed_sheets = Cell::new(None);
        run_after_gate_popup_check_with(
            42,
            7,
            super::super::SnapshotGateOutcome {
                under_lock: false,
                ax_target_exact: true,
                focused_window: Some(AxWindowId::window(7)),
            },
            gate_deadline,
            gate_started + Duration::from_secs(3),
            |remaining, has_sheets| {
                observed_remaining.set(Some(remaining));
                observed_sheets.set(Some(has_sheets));
                async { Ok(()) }
            },
        )
        .await
        .expect("ok");
        assert_eq!(observed_remaining.get(), Some(Duration::from_millis(2_500)));
        assert_eq!(observed_sheets.get(), Some(false));

        // 2. Exhausted shared deadline fails closed immediately without invoking popup_check.
        let called = Cell::new(false);
        let err = run_after_gate_popup_check_with(
            42,
            7,
            super::super::SnapshotGateOutcome {
                under_lock: false,
                ax_target_exact: true,
                focused_window: Some(AxWindowId::window(7)),
            },
            gate_deadline,
            gate_deadline + Duration::from_millis(1),
            |_, _| {
                called.set(true);
                async { Ok(()) }
            },
        )
        .await
        .expect_err("must fail closed when budget is exhausted");
        assert!(!called.get());
        assert_eq!(err.fields()["code"], "app_unresponsive");

        // 3. Under-lock gate outcome skips popup_check entirely (even with zero remaining budget).
        let called = Cell::new(false);
        run_after_gate_popup_check_with(
            42,
            7,
            super::super::SnapshotGateOutcome {
                under_lock: true,
                ax_target_exact: false,
                focused_window: None,
            },
            gate_deadline,
            gate_deadline + Duration::from_millis(1),
            |_, _| {
                called.set(true);
                async { Ok(()) }
            },
        )
        .await
        .expect("under-lock press skips popup_check");
        assert!(!called.get());

        // 4. `menu_would_raise == false` (frontmost or uncovered) skips AX probe entirely.
        let mut ops = FakePopupOps::new(Err(AxIpcStop::AppUnresponsive));
        let (res, stamp) = run_popup_worker_with(
            42,
            7,
            None,
            false,
            "pressing \"space\"",
            || false,
            || false,
            || panic!("must not enter AX phase when menu would not raise"),
            &mut ops,
        )
        .expect("ok");
        assert!(res.refusal.is_none());
        assert!(res.observed.is_none());
        assert_eq!(stamp, Option::<()>::None);
        assert_eq!(ops.probe_focused_calls, 0);

        // 5. WindowServer expiry between `menu_would_raise` and AX phase maps to `windowserver_busy`.
        let mut ops = FakePopupOps::new(Ok(FocusedProbe::Absent));
        let stop = run_popup_worker_with(
            42,
            7,
            None,
            false,
            "pressing \"space\"",
            || true,
            || true,
            || -> (Option<FakeAxNode>, ()) { panic!("must not enter AX phase after expiry") },
            &mut ops,
        )
        .err()
        .expect("must stop");
        assert_eq!(stop, PopupWorkerStop::WindowServerTimeout);
        let mut snapshot = crate::windows::ActionWindowSnapshot::default();
        let refusal = apply_popup_check_outcome(&mut snapshot, 42, 7, Ok(Err(stop)))
            .expect_err("must refuse");
        assert_eq!(refusal.fields()["code"], super::super::WINDOWSERVER_BUSY);
    }
}
