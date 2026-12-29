use firewall_ipc::{
    format_bytes, format_rate, AppTrafficRow, AppUsageSummary, AutoBlockedIpEntry, AutorunEntry,
    BlockedTrafficEvent, ClientRequest, ConnectionSnapshot, FirewallExclusion, FirewallRule,
    HistoryWindow, NetworkProfile, ProcessRow, RuleAction, RuleDirection, SecurityFinding,
    TrustLevel,
};
use lipos::prelude::widget::Rect;
use lipos::prelude::*;

use crate::graph::{build_history_bar_chart, build_realtime_bandwidth_graph};
use crate::i18n::{
    autorun_location_label, finding_badge_label, format_footer_tagline, hog_badge_label,
    rule_action_badge, rule_dir_badge, rule_kind_badge, tr, translate_backend_reason,
    translate_primary_remote, trust_badge_label, Lang, SetupChoice,
};
use crate::state::{AppSortCol, PendingConfirm, ProcSortCol, UiAction, UiState};
use crate::theme::palette;

fn t(state: &UiState, pick: fn(&'static crate::i18n::Strings) -> &'static str) -> Computed<String> {
    state.lang.map(move |l| pick(tr(*l)).to_string())
}

/// Build the complete Lipos declarative widget tree for Tete.
pub fn build_root_ui(state: &UiState) -> impl IntoNode {
    let top_bar = build_top_bar(state);
    let confirm_banner = build_confirm_banner(state);
    let setup_card = build_setup_prompt(state);
    let temporary_banner = build_temporary_run_banner(state);
    let threat_banner = build_threat_warning_banner(state);
    let alert_banner = build_alert_banner(state);

    let live_tab = build_live_monitor_tab(state);
    let rules_tab = build_rules_tab(state);
    let history_tab = build_history_tab(state);
    let security_tab = build_security_tab(state);
    let processes_tab = build_processes_tab(state);
    let startup_tab = build_startup_tab(state);

    let tabs = TabWidget::new(&state.active_tab)
        .tab(t(state, |s| s.tab_live_monitor), live_tab)
        .tab(t(state, |s| s.tab_firewall_rules), rules_tab)
        .tab(t(state, |s| s.tab_traffic_history), history_tab)
        .tab(&state.security_tab_label, security_tab)
        .tab(t(state, |s| s.tab_processes), processes_tab)
        .tab(t(state, |s| s.tab_startup), startup_tab);

    let footer = Decoration::new(
        FlexBox::row()
            .width(Length::Fill)
            .align_items(AlignItems::Center)
            .justify(Justify::SpaceBetween)
            .child(
                Text::new(&state.status_banner)
                    .font_size(12.0)
                    .color(palette::TEXT_SECONDARY),
            )
            .child(
                Text::new(
                    state
                        .lang
                        .zip(&state.storage_mode)
                        .map(|(l, m)| format_footer_tagline(*l, *m).to_string()),
                )
                .font_size(12.0)
                .color(palette::TEXT_MUTED),
            ),
    )
    .padding(8.0)
    .background(palette::BG_SURFACE)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    Decoration::new(
        FlexBox::column()
            .width(Length::Fill)
            .height(Length::Fill)
            .gap(0.0)
            .child(top_bar)
            .child(confirm_banner)
            .child(setup_card)
            .child(temporary_banner)
            .child(threat_banner)
            .child(alert_banner)
            .flex_child(tabs, 1.0)
            .child(footer),
    )
    .background(palette::BG_WINDOW)
}

/// Render a crisp 24×24 state-colored 4E shield-and-`T` brand mark inside the top bar.
fn build_brand_shield_mark(state: &UiState) -> Drawing {
    let wfp_active = state.is_wfp_active.clone();
    let alert_mode = state.alert_mode.clone();
    let lockdown_mode = state.lockdown_mode.clone();

    Drawing::new(move |cx, bounds| {
        let side = bounds.w.min(bounds.h);
        if side < 8.0 {
            return;
        }
        let ox = bounds.x + (bounds.w - side) * 0.5;
        let oy = bounds.y + (bounds.h - side) * 0.5;
        let center_x = ox + side * 0.5;
        let max_half = side * 0.39;
        let border_t = (side / 13.0).max(1.6);

        let (border_col, core_col) = if *lockdown_mode.get() {
            (palette::CORAL_BLOCK, palette::CORAL_BLOCK)
        } else if !*wfp_active.get() || *alert_mode.get() {
            (palette::AMBER_ALERT, palette::AMBER_ALERT)
        } else {
            (palette::CYAN_RX, palette::EMERALD_TX)
        };
        let obsidian = Color::rgb(11, 19, 36);

        let rows = side.round().max(8.0) as usize;
        let denom = (rows - 1) as f32;
        let row_h = (side / rows as f32).max(1.0);
        for row in 0..rows {
            let fy = row as f32 / denom;
            if !(0.12..=0.96).contains(&fy) {
                continue;
            }
            let half_w = if fy < 0.55 {
                max_half
            } else {
                max_half * (1.0 - (fy - 0.55) / 0.42).max(0.0)
            };
            if half_w <= 0.25 {
                continue;
            }
            let ry = oy + fy * side;
            cx.canvas.fill_rect(
                Rect::new(center_x - half_w, ry, half_w * 2.0, row_h + 0.35),
                border_col,
            );
            let inner_half = half_w - border_t;
            if fy >= 0.19 && inner_half > 0.25 {
                cx.canvas.fill_rect(
                    Rect::new(center_x - inner_half, ry, inner_half * 2.0, row_h + 0.35),
                    obsidian,
                );
            }
        }

        // 4E inner "T" monogram.
        let bar_half = side * 0.22;
        let bar_y = oy + side * 0.27;
        let bar_h = (side * 0.12).max(2.0);
        cx.canvas.fill_rect(
            Rect::new(center_x - bar_half, bar_y, bar_half * 2.0, bar_h),
            core_col,
        );

        let stem_half = (side * 0.075).max(1.2);
        let stem_y = oy + side * 0.36;
        let stem_h = (side * 0.36).max(3.0);
        cx.canvas.fill_rect(
            Rect::new(center_x - stem_half, stem_y, stem_half * 2.0, stem_h),
            core_col,
        );
    })
    .width(24.0)
    .height(24.0)
    .redraw(&state.is_wfp_active)
    .redraw(&state.alert_mode)
    .redraw(&state.lockdown_mode)
}

fn build_top_bar(state: &UiState) -> impl IntoNode {
    let status_pill = Decoration::new(
        Text::new(&state.service_status)
            .font_size(12.0)
            .font_weight(FontWeight::SemiBold)
            .color(state.is_wfp_active.map(|active| {
                if *active {
                    palette::EMERALD_TX
                } else {
                    palette::AMBER_ALERT
                }
            })),
    )
    .padding(6.0)
    .border_radius(6.0)
    .border_width(1.0)
    .border_color(state.is_wfp_active.map(|active| {
        if *active {
            palette::EMERALD_TX
        } else {
            palette::AMBER_ALERT
        }
    }))
    .background(state.is_wfp_active.map(|active| {
        if *active {
            Paint::Solid(palette::EMERALD_BG)
        } else {
            Paint::Solid(palette::AMBER_BG)
        }
    }));

    let elevate_btn = When::new(
        state
            .is_wfp_active
            .zip(&state.is_managed_restricted)
            .map(|(active, restricted)| !*active && !*restricted),
        Button::new(t(state, |s| s.btn_elevate_wfp))
            .font_size(12.0)
            .on_clicked({
                let s = state.clone();
                move || s.emit(UiAction::ElevateService)
            }),
    );

    let managed_badge = When::new(
        &state.is_managed_restricted,
        Decoration::new(
            Text::new(t(state, |s| s.badge_managed_user))
                .font_size(11.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::AMBER_ALERT),
        )
        .padding(5.0)
        .border_radius(6.0)
        .border_width(1.0)
        .border_color(palette::AMBER_ALERT)
        .background(palette::AMBER_BG),
    );

    let admin_badge = When::new(
        state
            .managed_mode
            .zip(&state.is_managed_restricted)
            .map(|(managed, restricted)| *managed && !*restricted),
        Decoration::new(
            Text::new(t(state, |s| s.badge_admin_role))
                .font_size(11.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::EMERALD_TX),
        )
        .padding(5.0)
        .border_radius(6.0)
        .border_width(1.0)
        .border_color(palette::EMERALD_TX)
        .background(palette::EMERALD_BG),
    );

    let unlock_admin_btn = When::new(
        &state.is_managed_restricted,
        Button::new(t(state, |s| s.btn_unlock_admin))
            .font_size(12.0)
            .font_weight(FontWeight::SemiBold)
            .on_clicked({
                let s = state.clone();
                move || s.emit(UiAction::UnlockAdminConsole)
            }),
    );

    let admin_top_switches = When::new(
        state.is_managed_restricted.map(|r| !*r),
        FlexBox::row()
            .hug()
            .align_items(AlignItems::Center)
            .gap(10.0)
            .child(
                Switch::new(state.alert_mode.clone())
                    .label(t(state, |s| s.sw_alert_mode))
                    .on_toggled({
                        let s = state.clone();
                        move |enabled| {
                            let q = *s.quarantine_unknown.get();
                            s.emit(UiAction::SendRequest(ClientRequest::SetAlertMode {
                                enabled,
                                quarantine_unknown: q,
                            }));
                        }
                    }),
            )
            .child(
                Switch::new(state.lockdown_mode.clone())
                    .label(t(state, |s| s.sw_lockdown))
                    .on_toggled({
                        let s = state.clone();
                        move |enabled| {
                            if enabled {
                                s.request_confirm(PendingConfirm::EnableLockdown);
                            } else {
                                if matches!(
                                    *s.pending_confirm.get(),
                                    Some(PendingConfirm::EnableLockdown)
                                ) {
                                    s.pending_confirm.set(None);
                                }
                                s.emit(UiAction::SendRequest(ClientRequest::SetLockdown {
                                    enabled: false,
                                }));
                            }
                        }
                    }),
            ),
    );

    let lang_picker =
        Dropdown::new(state.lang_dropdown.clone(), Lang::dropdown_items()).width(142.0);

    let profile_badge = Decoration::new(
        Text::new(
            state
                .security_profile
                .zip(&state.lang)
                .map(|(p, l)| crate::i18n::profile_label(*l, *p).to_string()),
        )
        .font_size(11.0)
        .font_weight(FontWeight::SemiBold)
        .color(state.security_profile.map(|p| match p {
            firewall_ipc::SecurityProfile::Dev => palette::CYAN_RX,
            firewall_ipc::SecurityProfile::Home => palette::EMERALD_TX,
            firewall_ipc::SecurityProfile::Enterprise => palette::CORAL_BLOCK,
            firewall_ipc::SecurityProfile::Custom => palette::TEXT_PRIMARY,
        })),
    )
    .padding(5.0)
    .border_radius(6.0)
    .border_width(1.0)
    .border_color(state.security_profile.map(|p| match p {
        firewall_ipc::SecurityProfile::Dev => palette::CYAN_RX,
        firewall_ipc::SecurityProfile::Home => palette::EMERALD_TX,
        firewall_ipc::SecurityProfile::Enterprise => palette::CORAL_BLOCK,
        firewall_ipc::SecurityProfile::Custom => palette::BORDER_SUBTLE,
    }))
    .background(palette::BG_SURFACE);

    Decoration::new(
        FlexBox::row()
            .width(Length::Fill)
            .align_items(AlignItems::Center)
            .justify(Justify::SpaceBetween)
            .gap(12.0)
            .child(
                FlexBox::row()
                    .hug()
                    .align_items(AlignItems::Center)
                    .gap(10.0)
                    .child(build_brand_shield_mark(state))
                    .child(
                        Text::new(t(state, |s| s.brand_title))
                            .font_size(16.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::TEXT_PRIMARY),
                    )
                    .child(
                        Text::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .font_size(11.0)
                            .color(palette::TEXT_MUTED),
                    )
                    .child(status_pill)
                    .child(profile_badge)
                    .child(managed_badge)
                    .child(admin_badge)
                    .child(elevate_btn),
            )
            .child(
                FlexBox::row()
                    .hug()
                    .align_items(AlignItems::Center)
                    .gap(14.0)
                    .child(
                        Text::new(&state.total_rx_text)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(14.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::CYAN_RX),
                    )
                    .child(
                        Text::new(&state.total_tx_text)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(14.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::EMERALD_TX),
                    )
                    .child(
                        Text::new(&state.active_summary_text)
                            .font_size(12.0)
                            .color(palette::TEXT_SECONDARY),
                    ),
            )
            .child(
                FlexBox::row()
                    .hug()
                    .align_items(AlignItems::Center)
                    .gap(10.0)
                    .child(admin_top_switches)
                    .child(unlock_admin_btn)
                    .child(lang_picker),
            ),
    )
    .padding(10.0)
    .background(palette::BG_SURFACE)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE)
}

/// First-run card of a portable copy: install as a service, or run until closed.
fn build_setup_prompt(state: &UiState) -> impl IntoNode {
    let install_btn = Button::new(t(state, |s| s.btn_setup_install))
        .font_size(13.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.choose_setup(SetupChoice::Install)
        });
    let temporary_btn = Button::new(t(state, |s| s.btn_setup_temporary))
        .font_size(13.0)
        .on_clicked({
            let s = state.clone();
            move || s.choose_setup(SetupChoice::Temporary)
        });

    When::new(
        state.show_setup_prompt.clone(),
        Decoration::new(
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .gap(16.0)
                .child(
                    Text::new(tete_core::banner::LOGO_4E_PLAIN)
                        .font_family(FontFamily::Named("mono".into()))
                        .font_size(9.5)
                        .color(palette::CYAN_RX),
                )
                .child(
                    FlexBox::column()
                        .width(Length::Fill)
                        .gap(8.0)
                        .child(
                            Text::new(t(state, |s| s.setup_title))
                                .font_size(15.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::TEXT_PRIMARY),
                        )
                        .child(
                            Text::new(t(state, |s| s.setup_body))
                                .font_size(12.0)
                                .color(palette::TEXT_SECONDARY),
                        )
                        .child(
                            FlexBox::row()
                                .hug()
                                .gap(10.0)
                                .child(install_btn)
                                .child(temporary_btn),
                        ),
                ),
        )
        .padding(14.0)
        .background(palette::BG_ELEVATED)
        .border_width(1.0)
        .border_color(palette::CYAN_RX),
    )
}

/// Reminder that a temporary (portable) run stops protecting when Tete closes.
fn build_temporary_run_banner(state: &UiState) -> impl IntoNode {
    let install_btn = Button::new(t(state, |s| s.btn_install_now))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.choose_setup(SetupChoice::Install)
        });

    When::new(
        state.show_temporary_banner.clone(),
        Decoration::new(
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .justify(Justify::SpaceBetween)
                .gap(12.0)
                .flex_child(
                    Text::new(t(state, |s| s.temporary_run_banner))
                        .font_size(12.0)
                        .color(palette::AMBER_ALERT),
                    1.0,
                )
                .child(install_btn),
        )
        .padding(8.0)
        .background(palette::AMBER_BG)
        .border_width(1.0)
        .border_color(palette::AMBER_ALERT),
    )
}

fn build_threat_warning_banner(state: &UiState) -> impl IntoNode {
    let details_btn = Button::new(t(state, |s| s.btn_view_threats))
        .font_size(12.0)
        .on_clicked({
            let s = state.clone();
            move || s.jump_to_security_tab()
        });

    let block_btn = Button::new(&state.threat_warning_action_label)
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.block_active_threat_warning()
        });

    let dismiss_btn = Button::new(t(state, |s| s.btn_dismiss_warning))
        .font_size(12.0)
        .on_clicked({
            let s = state.clone();
            move || s.dismiss_threat_warning()
        });

    When::new(
        &state.has_threat_warning,
        Decoration::new(
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .justify(Justify::SpaceBetween)
                .gap(12.0)
                .flex_child(
                    FlexBox::column()
                        .hug()
                        .gap(2.0)
                        .child(
                            Text::new(&state.threat_warning_summary)
                                .font_size(13.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::CORAL_BLOCK),
                        )
                        .child(
                            Text::new(&state.threat_warning_detail)
                                .font_size(11.0)
                                .color(palette::TEXT_PRIMARY)
                                .overflow(TextOverflow::Elide),
                        ),
                    1.0,
                )
                .child(
                    FlexBox::row()
                        .hug()
                        .gap(8.0)
                        .child(details_btn)
                        .child(block_btn)
                        .child(dismiss_btn),
                ),
        )
        .padding(10.0)
        .background(palette::CORAL_BG)
        .border_width(1.0)
        .border_color(palette::CORAL_BLOCK),
    )
}

fn build_confirm_banner(state: &UiState) -> impl IntoNode {
    let confirm_btn = Button::new(t(state, |s| s.btn_confirm))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.confirm_pending()
        });
    let cancel_btn = Button::new(t(state, |s| s.btn_cancel))
        .font_size(12.0)
        .on_clicked({
            let s = state.clone();
            move || s.cancel_confirm()
        });
    When::new(
        state.has_pending_confirm.clone(),
        Decoration::new(
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .justify(Justify::SpaceBetween)
                .gap(12.0)
                .flex_child(
                    Text::new(state.confirm_prompt_text.clone())
                        .font_size(12.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::AMBER_ALERT),
                    1.0,
                )
                .child(
                    FlexBox::row()
                        .hug()
                        .gap(8.0)
                        .child(confirm_btn)
                        .child(cancel_btn),
                ),
        )
        .padding(8.0)
        .background(palette::AMBER_BG)
        .border_width(1.0)
        .border_color(palette::AMBER_ALERT),
    )
}

fn build_alert_banner(state: &UiState) -> impl IntoNode {
    let allow_once_btn = When::new(
        state.is_managed_restricted.map(|r| !*r),
        Button::new(t(state, |s| s.btn_allow_once))
            .font_size(12.0)
            .on_clicked({
                let s = state.clone();
                move || {
                    let id = *s.current_alert_id.get();
                    if id != 0 {
                        s.emit(UiAction::SendRequest(ClientRequest::ResolveAlert {
                            alert_id: id,
                            action: RuleAction::Allow,
                            remember: false,
                        }));
                    }
                }
            }),
    );

    let allow_btn = When::new(
        state.is_managed_restricted.map(|r| !*r),
        Button::new(t(state, |s| s.btn_allow_app))
            .font_size(12.0)
            .font_weight(FontWeight::SemiBold)
            .on_clicked({
                let s = state.clone();
                move || {
                    let id = *s.current_alert_id.get();
                    if id != 0 {
                        s.emit(UiAction::SendRequest(ClientRequest::ResolveAlert {
                            alert_id: id,
                            action: RuleAction::Allow,
                            remember: true,
                        }));
                    }
                }
            }),
    );

    let block_btn = Button::new(t(state, |s| s.btn_block_app))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || {
                let id = *s.current_alert_id.get();
                if id != 0 {
                    s.emit(UiAction::SendRequest(ClientRequest::ResolveAlert {
                        alert_id: id,
                        action: RuleAction::Block,
                        remember: true,
                    }));
                }
            }
        });

    When::new(
        &state.has_pending_alert,
        Decoration::new(
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .justify(Justify::SpaceBetween)
                .gap(12.0)
                .flex_child(
                    FlexBox::column()
                        .hug()
                        .gap(2.0)
                        .child(
                            Text::new(&state.current_alert_summary)
                                .font_size(13.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::AMBER_ALERT),
                        )
                        .child(
                            Text::new(&state.current_alert_detail)
                                .font_size(11.0)
                                .color(palette::TEXT_SECONDARY)
                                .overflow(TextOverflow::Elide),
                        ),
                    1.0,
                )
                .child(
                    FlexBox::row()
                        .hug()
                        .gap(8.0)
                        .child(allow_once_btn)
                        .child(allow_btn)
                        .child(block_btn),
                ),
        )
        .padding(10.0)
        .background(palette::AMBER_BG)
        .border_width(1.0)
        .border_color(palette::AMBER_ALERT),
    )
}

fn build_conn_table(state: &UiState, lang: Lang) -> TableView<ConnectionSnapshot> {
    let s = tr(lang);
    TableView::new(&state.connections_model)
        .current_row(state.selected_conn_row.clone())
        .column(
            TableColumn::new(s.col_proto, |c: &ConnectionSnapshot| {
                c.protocol.as_str().into()
            })
            .width(72.0),
        )
        .column(
            TableColumn::new(s.col_app, |c: &ConnectionSnapshot| c.app_name.clone()).width(150.0),
        )
        .column(TableColumn::new(s.col_pid, |c: &ConnectionSnapshot| c.pid.to_string()).width(64.0))
        .column(
            TableColumn::new(s.col_local, |c: &ConnectionSnapshot| {
                format!("{}:{}", c.local_addr, c.local_port)
            })
            .width(155.0),
        )
        .column(
            TableColumn::new(s.col_remote_ip, |c: &ConnectionSnapshot| {
                format!("{}:{}", c.remote_addr, c.remote_port)
            })
            .width(175.0),
        )
        .column(
            TableColumn::new(s.col_hostname, |c: &ConnectionSnapshot| {
                c.remote_hostname.clone().unwrap_or_else(|| "-".to_string())
            })
            .width(210.0),
        )
        .column(
            TableColumn::new(s.col_state, |c: &ConnectionSnapshot| c.state.clone()).width(110.0),
        )
}

fn build_live_monitor_tab(state: &UiState) -> impl IntoNode {
    let graph = build_realtime_bandwidth_graph(state.ring.clone(), &state.graph_tick, &state.lang);

    let search_box = TextEdit::new(&state.search_query)
        .placeholder(t(state, |s| s.search_placeholder))
        .on_edited({
            let s = state.clone();
            move |text| {
                s.search_query.set(text.to_string());
                s.rebuild_filtered_views();
            }
        });

    let sort_btn = |pick: fn(&'static crate::i18n::Strings) -> &'static str, col: AppSortCol| {
        let s = state.clone();
        Button::new(t(state, pick))
            .font_size(12.0)
            .on_clicked(move || {
                s.set_sort(col);
            })
    };

    let active_only_switch = Switch::new(state.filter_active_only.clone())
        .label(t(state, |s| s.sw_active_only))
        .on_toggled({
            let s = state.clone();
            move |_| s.rebuild_filtered_views()
        });

    let risky_only_switch = Switch::new(state.filter_risky_only.clone())
        .label(t(state, |s| s.sw_risky_only))
        .on_toggled({
            let s = state.clone();
            move |_| s.rebuild_filtered_views()
        });

    let toolbar = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .gap(8.0)
        .flex_child(search_box, 1.0)
        .child(active_only_switch)
        .child(risky_only_switch)
        .child(sort_btn(|s| s.sort_app, AppSortCol::Name))
        .child(sort_btn(|s| s.sort_risk, AppSortCol::Risk))
        .child(sort_btn(|s| s.sort_conns, AppSortCol::Connections))
        .child(sort_btn(|s| s.sort_down, AppSortCol::Download))
        .child(sort_btn(|s| s.sort_up, AppSortCol::Upload))
        .child(sort_btn(|s| s.sort_session, AppSortCol::SessionTotal))
        .child(sort_btn(|s| s.sort_rule, AppSortCol::Status));

    let state_for_rows = state.clone();
    let apps_list = ListView::rows(
        &state.apps_model,
        move |row: Signal<AppTrafficRow>, _idx| {
            let s_toggle = state_for_rows.clone();
            let s_inspect = state_for_rows.clone();
            let row_for_toggle = row.clone();
            let row_for_inspect = row.clone();
            let lang = state_for_rows.lang.clone();
            let restricted = state_for_rows.is_managed_restricted.clone();

            let toggle_label = row.zip(&lang).zip(&restricted).map(|((r, l), is_res)| {
                let s = tr(*l);
                if *is_res {
                    match r.rule_action {
                        Some(RuleAction::Block) => s.btn_locked_blocked.to_string(),
                        Some(RuleAction::Allow) => s.btn_locked_allow.to_string(),
                        None => s.btn_block_app_row.to_string(),
                    }
                } else {
                    match r.rule_action {
                        Some(RuleAction::Block) => s.btn_blocked_allow.to_string(),
                        Some(RuleAction::Allow) => s.btn_allowed_block.to_string(),
                        None => s.btn_block_app_row.to_string(),
                    }
                }
            });

            let trust_badge = Decoration::new(
                Text::new(
                    row.zip(&lang)
                        .map(|(r, l)| trust_badge_label(*l, r.trust_level).to_string()),
                )
                .font_size(10.0)
                .font_weight(FontWeight::SemiBold)
                .color(row.map(|r| match r.trust_level {
                    TrustLevel::SystemTrusted => palette::CYAN_RX,
                    TrustLevel::VerifiedPublisher => palette::EMERALD_TX,
                    TrustLevel::Unsigned | TrustLevel::Suspicious => palette::AMBER_ALERT,
                    TrustLevel::HighRisk => palette::CORAL_BLOCK,
                })),
            )
            .padding(4.0)
            .border_radius(4.0)
            .border_width(1.0)
            .border_color(row.map(|r| match r.trust_level {
                TrustLevel::SystemTrusted => palette::CYAN_RX,
                TrustLevel::VerifiedPublisher => palette::EMERALD_TX,
                TrustLevel::Unsigned | TrustLevel::Suspicious => palette::AMBER_ALERT,
                TrustLevel::HighRisk => palette::CORAL_BLOCK,
            }))
            .background(row.map(|r| match r.trust_level {
                TrustLevel::SystemTrusted | TrustLevel::VerifiedPublisher => {
                    Paint::Solid(palette::EMERALD_BG)
                }
                TrustLevel::Unsigned | TrustLevel::Suspicious => Paint::Solid(palette::AMBER_BG),
                TrustLevel::HighRisk => Paint::Solid(palette::CORAL_BG),
            }));

            let subtitle = row.zip(&lang).map(|(r, l)| {
                let s = tr(*l);
                let live = if r.rx_bps > 0 || r.tx_bps > 0 {
                    s.status_active
                } else {
                    s.status_idle
                };
                let parent_tag = r
                    .parent_name
                    .as_deref()
                    .map(|p| format!(" • {}: {p}", s.label_parent))
                    .unwrap_or_default();
                let sha_tag = r
                    .sha256_prefix
                    .as_deref()
                    .map(|h| format!(" • SHA256:{h}"))
                    .unwrap_or_default();
                let findings_tag = if r.active_findings.is_empty() {
                    String::new()
                } else {
                    let labels: Vec<&str> = r
                        .active_findings
                        .iter()
                        .take(3)
                        .map(|k| finding_badge_label(*l, *k))
                        .collect();
                    format!(" [{}]", labels.join(", "))
                };
                if let Some(first_reason) = r.risk_reasons.first() {
                    let translated = translate_backend_reason(*l, first_reason);
                    format!(
                        "{live}{findings_tag} • {} {} ({translated}){parent_tag} • {}",
                        s.label_risk, r.risk_score, r.app_path
                    )
                } else if let Some(ref pub_name) = r.publisher {
                    format!(
                        "{live}{findings_tag} • {pub_name}{parent_tag}{sha_tag} • {}",
                        r.app_path
                    )
                } else {
                    format!("{live}{findings_tag}{parent_tag}{sha_tag} • {}", r.app_path)
                }
            });

            let remote_text = row.zip(&lang).map(|(r, l)| {
                format!(
                    "{} • {}",
                    r.active_connections,
                    translate_primary_remote(*l, &r.primary_remote)
                )
            });

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .child(trust_badge)
                    .flex_child(
                        FlexBox::column()
                            .hug()
                            .gap(1.0)
                            .child(
                                Text::new(row.map(|r| r.app_name.clone()))
                                    .font_size(13.0)
                                    .font_weight(FontWeight::SemiBold)
                                    .color(palette::TEXT_PRIMARY)
                                    .overflow(TextOverflow::Elide),
                            )
                            .child(
                                Text::new(subtitle)
                                    .font_size(11.0)
                                    .color(row.map(|r| match r.trust_level {
                                        TrustLevel::HighRisk => palette::CORAL_BLOCK,
                                        TrustLevel::Suspicious => palette::AMBER_ALERT,
                                        _ => palette::TEXT_MUTED,
                                    }))
                                    .overflow(TextOverflow::Elide),
                            ),
                        2.4,
                    )
                    .flex_child(
                        Text::new(remote_text)
                            .font_size(12.0)
                            .color(palette::TEXT_SECONDARY)
                            .overflow(TextOverflow::Elide),
                        1.6,
                    )
                    .child(
                        Text::new(row.map(|r| format!("↓ {}", format_rate(r.rx_bps))))
                            .width(96.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .color(palette::CYAN_RX),
                    )
                    .child(
                        Text::new(row.map(|r| format!("↑ {}", format_rate(r.tx_bps))))
                            .width(96.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .color(palette::EMERALD_TX),
                    )
                    .child(
                        Text::new(row.map(|r| {
                            format_bytes(r.session_rx_bytes.saturating_add(r.session_tx_bytes))
                        }))
                        .width(78.0)
                        .font_family(FontFamily::Named("mono".into()))
                        .font_size(12.0)
                        .color(palette::TEXT_SECONDARY),
                    )
                    .child(
                        Button::new(lang.map(|l| tr(*l).btn_sockets.to_string()))
                            .font_size(11.0)
                            .on_clicked(move || {
                                let r = row_for_inspect.get().clone();
                                s_inspect.select_app(Some(r.app_path), Some(r.app_name));
                            }),
                    )
                    .child(
                        Button::new(toggle_label)
                            .font_size(12.0)
                            .font_weight(FontWeight::SemiBold)
                            .on_clicked(move || {
                                let r = row_for_toggle.get().clone();
                                if *s_toggle.is_managed_restricted.get() {
                                    if r.rule_action == Some(RuleAction::Block) {
                                        s_toggle.notify_admin_required();
                                        return;
                                    }
                                    s_toggle.emit(UiAction::SendRequest(
                                        ClientRequest::SetAppRule {
                                            app_path: r.app_path,
                                            app_name: r.app_name,
                                            action: RuleAction::Block,
                                            direction: RuleDirection::Both,
                                        },
                                    ));
                                    return;
                                }
                                let next_action = match r.rule_action {
                                    Some(RuleAction::Block) => RuleAction::Allow,
                                    _ => RuleAction::Block,
                                };
                                s_toggle.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
                                    app_path: r.app_path,
                                    app_name: r.app_name,
                                    action: next_action,
                                    direction: RuleDirection::Both,
                                }));
                            }),
                    ),
            )
            .padding(6.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(50.0);

    let conn_header = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .justify(Justify::SpaceBetween)
        .child(
            Text::new(&state.selected_app_label)
                .font_size(12.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::TEXT_SECONDARY),
        )
        .child(
            FlexBox::row()
                .hug()
                .gap(8.0)
                .child(
                    Button::new(t(state, |s| s.btn_clear_filter))
                        .font_size(11.0)
                        .on_clicked({
                            let s = state.clone();
                            move || s.select_app(None, None)
                        }),
                )
                .child(
                    Button::new(t(state, |s| s.btn_block_remote_ip))
                        .font_size(11.0)
                        .on_clicked({
                            let s = state.clone();
                            move || s.block_selected_connection_ip()
                        }),
                ),
        );

    let conn_table = When::new(
        state.lang.map(|l| *l == Lang::Vi),
        build_conn_table(state, Lang::Vi),
    )
    .otherwise(build_conn_table(state, Lang::En));

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(8.0)
        .child(graph)
        .child(toolbar)
        .flex_child(apps_list, 3.0)
        .child(conn_header)
        .flex_child(conn_table, 2.0)
}

fn build_rules_tab(state: &UiState) -> impl IntoNode {
    let kind_dd = When::new(
        state.lang.map(|l| *l == Lang::Vi),
        Dropdown::new(
            state.new_rule_kind.clone(),
            vec![
                tr(Lang::Vi).rule_kind_domain.into(),
                tr(Lang::Vi).rule_kind_ip.into(),
                tr(Lang::Vi).rule_kind_app.into(),
            ],
        )
        .width(136.0),
    )
    .otherwise(
        Dropdown::new(
            state.new_rule_kind.clone(),
            vec![
                tr(Lang::En).rule_kind_domain.into(),
                tr(Lang::En).rule_kind_ip.into(),
                tr(Lang::En).rule_kind_app.into(),
            ],
        )
        .width(136.0),
    );

    let dir_dd = When::new(
        state.lang.map(|l| *l == Lang::Vi),
        Dropdown::new(
            state.new_rule_dir.clone(),
            vec![
                tr(Lang::Vi).rule_dir_both.into(),
                tr(Lang::Vi).rule_dir_outbound.into(),
                tr(Lang::Vi).rule_dir_inbound.into(),
            ],
        )
        .width(116.0),
    )
    .otherwise(
        Dropdown::new(
            state.new_rule_dir.clone(),
            vec![
                tr(Lang::En).rule_dir_both.into(),
                tr(Lang::En).rule_dir_outbound.into(),
                tr(Lang::En).rule_dir_inbound.into(),
            ],
        )
        .width(116.0),
    );

    let target_input =
        TextEdit::new(&state.new_rule_target).placeholder(t(state, |s| s.rule_target_placeholder));

    let add_block = Button::new(t(state, |s| s.btn_add_block_rule))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.submit_new_rule(RuleAction::Block)
        });

    let add_allow = When::new(
        state.is_managed_restricted.map(|r| !*r),
        Button::new(t(state, |s| s.btn_add_allow_rule))
            .font_size(12.0)
            .on_clicked({
                let s = state.clone();
                move || s.submit_new_rule(RuleAction::Allow)
            }),
    );

    let port_input = TextEdit::new(&state.new_rule_port)
        .placeholder(t(state, |s| s.rule_port_placeholder))
        .width(68.0);
    let proto_dd = Dropdown::new(
        state.new_rule_proto.clone(),
        vec!["Any".into(), "TCP".into(), "UDP".into()],
    )
    .width(74.0);
    let duration_dd = Dropdown::new(
        state.new_rule_duration.clone(),
        vec!["Permanent".into(), "15 min".into(), "1 hour".into()],
    )
    .width(100.0);

    let creator_bar = Decoration::new(
        FlexBox::row()
            .width(Length::Fill)
            .align_items(AlignItems::Center)
            .gap(6.0)
            .child(kind_dd)
            .flex_child(target_input, 1.0)
            .child(port_input)
            .child(proto_dd)
            .child(duration_dd)
            .child(dir_dd)
            .child(add_block)
            .child(add_allow),
    )
    .padding(10.0)
    .background(palette::BG_SURFACE)
    .border_radius(8.0)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    let rules_toolbar = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .gap(8.0)
        .flex_child(
            TextEdit::new(&state.rule_search)
                .placeholder(t(state, |s| s.rule_search_placeholder))
                .on_edited({
                    let s = state.clone();
                    move |text| {
                        s.rule_search.set(text.to_string());
                        s.rebuild_rules_view();
                    }
                }),
            1.0,
        )
        .child(When::new(
            state.is_managed_restricted.map(|r| !*r),
            Switch::new(state.public_strict_enabled.clone())
                .label(t(state, |s| s.sw_public_strict))
                .on_toggled({
                    let s = state.clone();
                    move |strict| {
                        let profile = if strict {
                            NetworkProfile::PublicStrict
                        } else {
                            NetworkProfile::HomePrivate
                        };
                        s.network_profile.set(profile);
                        s.emit(UiAction::SendRequest(ClientRequest::SetNetworkProfile {
                            profile,
                        }));
                    }
                }),
        ))
        .child(
            Button::new(t(state, |s| s.btn_export_rules))
                .font_size(11.0)
                .on_clicked({
                    let s = state.clone();
                    move || s.emit(UiAction::SendRequest(ClientRequest::ExportRules))
                }),
        )
        .child(When::new(
            state.is_managed_restricted.map(|r| !*r),
            Button::new(t(state, |s| s.btn_import_rules))
                .font_size(11.0)
                .on_clicked({
                    let s = state.clone();
                    move || s.import_rules_from_export_file()
                }),
        ));

    let state_rules = state.clone();
    let rules_list = ListView::rows(
        &state.rules_model,
        move |rule: Signal<FirewallRule>, _idx| {
            let s_toggle = state_rules.clone();
            let s_del = state_rules.clone();
            let r_toggle = rule.clone();
            let r_del = rule.clone();
            let lang = state_rules.lang.clone();
            let can_manage = state_rules.is_managed_restricted.map(|r| !*r);

            let enabled_sig = Signal::new(rule.get().enabled);
            let en_sync = enabled_sig.clone();
            let r_sync = rule.clone();
            let rule_sync_sub = rule.subscribe(move || {
                let next = r_sync.get().enabled;
                if *en_sync.get() != next {
                    en_sync.set(next);
                }
            });

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(10.0)
                    .child(
                        Text::new(
                            rule.zip(&lang)
                                .map(|(r, l)| rule_kind_badge(*l, &r.target).to_string()),
                        )
                        .width(76.0)
                        .font_size(11.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::CYAN_RX),
                    )
                    .flex_child(
                        Text::new(rule.zip(&lang).map(|(r, l)| {
                            let lock = if r.locked_by_admin {
                                tr(*l).tag_admin_locked
                            } else {
                                ""
                            };
                            let scope = match (r.remote_port, r.protocol) {
                                (Some(p), Some(6)) => format!(":{p}/TCP"),
                                (Some(p), Some(17)) => format!(":{p}/UDP"),
                                (Some(p), _) => format!(":{p}"),
                                (None, Some(6)) => " [TCP]".into(),
                                (None, Some(17)) => " [UDP]".into(),
                                _ => String::new(),
                            };
                            let temp = if r.expires_at.is_some() {
                                " [temp]"
                            } else {
                                ""
                            };
                            let hits = if r.hit_count > 0 {
                                format!(" ({} hits)", r.hit_count)
                            } else {
                                String::new()
                            };
                            format!("{}{scope}{temp}{lock}{hits}", r.target.value_str())
                        }))
                        .font_size(13.0)
                        .color(palette::TEXT_PRIMARY)
                        .overflow(TextOverflow::Elide),
                        1.0,
                    )
                    .child(
                        Text::new(
                            rule.zip(&lang)
                                .map(|(r, l)| rule_dir_badge(*l, r.direction).to_string()),
                        )
                        .width(86.0)
                        .font_size(11.0)
                        .color(palette::TEXT_SECONDARY),
                    )
                    .child(
                        Text::new(
                            rule.zip(&lang)
                                .map(|(r, l)| rule_action_badge(*l, r.action).to_string()),
                        )
                        .width(76.0)
                        .font_size(12.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(rule.map(|r| match r.action {
                            RuleAction::Block => palette::CORAL_BLOCK,
                            RuleAction::Allow => palette::EMERALD_TX,
                        })),
                    )
                    .child(When::new(
                        can_manage,
                        FlexBox::row()
                            .hug()
                            .align_items(AlignItems::Center)
                            .gap(8.0)
                            .child(Switch::new(enabled_sig).on_toggled(move |on| {
                                let _keep_sync = &rule_sync_sub;
                                let current = r_toggle.get();
                                if current.enabled == on {
                                    return;
                                }
                                let id = current.id;
                                s_toggle.emit(UiAction::SendRequest(ClientRequest::ToggleRule {
                                    rule_id: id,
                                    enabled: on,
                                }));
                            }))
                            .child(
                                Button::new(lang.map(|l| tr(*l).btn_delete.to_string()))
                                    .font_size(12.0)
                                    .on_clicked(move || {
                                        let r = r_del.get().clone();
                                        s_del.request_confirm(PendingConfirm::DeleteRule {
                                            id: r.id,
                                            label: r.target.value_str().to_string(),
                                        });
                                    }),
                            ),
                    )),
            )
            .padding(8.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(46.0);

    let teardown_bar = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .justify(Justify::SpaceBetween)
        .child(
            Text::new(t(state, |s| s.wfp_dynamic_note))
                .font_size(12.0)
                .color(palette::TEXT_MUTED),
        )
        .child(When::new(
            state.is_managed_restricted.map(|r| !*r),
            Button::new(t(state, |s| s.btn_clean_teardown))
                .font_size(12.0)
                .on_clicked({
                    let s = state.clone();
                    move || s.request_confirm(PendingConfirm::PurgeWfp)
                }),
        ));

    let s_q = state.clone();
    let quarantined_list = ListView::rows(
        &state.quarantined_apps_model,
        move |app_sig: Signal<String>, _idx| {
            let s_unq = s_q.clone();
            let a_unq = app_sig.clone();
            let lang = s_q.lang.clone();
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .gap(8.0)
                .child(
                    Text::new("QUARANTINE")
                        .width(86.0)
                        .font_size(11.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::AMBER_ALERT),
                )
                .flex_child(
                    Text::new(app_sig)
                        .font_size(12.0)
                        .color(palette::TEXT_PRIMARY)
                        .overflow(TextOverflow::Elide),
                    1.0,
                )
                .child(
                    Button::new(lang.map(|l| tr(*l).btn_unquarantine.to_string()))
                        .font_size(11.0)
                        .on_clicked(move || {
                            s_unq.emit(UiAction::SendRequest(ClientRequest::UnquarantineApp {
                                app_path: a_unq.get().clone(),
                            }));
                        }),
                )
        },
    )
    .item_height(28.0);

    let s_ip = state.clone();
    let auto_ips_list = ListView::rows(
        &state.auto_blocked_ips_model,
        move |entry_sig: Signal<AutoBlockedIpEntry>, _idx| {
            let s_unb = s_ip.clone();
            let e_unb = entry_sig.clone();
            let lang = s_ip.lang.clone();
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .gap(8.0)
                .child(
                    Text::new("AUTO-IP")
                        .width(86.0)
                        .font_size(11.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::CORAL_BLOCK),
                )
                .flex_child(
                    Text::new(entry_sig.map(|e| format!("{} ({}s left)", e.ip, e.remaining_secs)))
                        .font_size(12.0)
                        .color(palette::TEXT_PRIMARY)
                        .overflow(TextOverflow::Elide),
                    1.0,
                )
                .child(
                    Button::new(lang.map(|l| tr(*l).btn_unblock_ip.to_string()))
                        .font_size(11.0)
                        .on_clicked(move || {
                            s_unb.emit(UiAction::SendRequest(ClientRequest::UnblockAutoIp {
                                ip: e_unb.get().ip.clone(),
                            }));
                        }),
                )
        },
    )
    .item_height(28.0);

    let s_drop = state.clone();
    let drops_list = ListView::rows(
        &state.drops_model,
        move |ev_sig: Signal<BlockedTrafficEvent>, _idx| {
            let s_allow = s_drop.clone();
            let e_allow = ev_sig.clone();
            let lang = s_drop.lang.clone();
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .gap(8.0)
                .flex_child(
                    Text::new(ev_sig.map(|d| {
                        format!(
                            "{} -> {}:{} ({})",
                            d.app_name, d.remote_addr, d.remote_port, d.reason
                        )
                    }))
                    .font_size(11.0)
                    .color(palette::TEXT_SECONDARY)
                    .overflow(TextOverflow::Elide),
                    1.0,
                )
                .child(When::new(
                    s_drop.is_managed_restricted.map(|r| !*r),
                    Button::new(lang.map(|l| tr(*l).btn_allow_app.to_string()))
                        .font_size(11.0)
                        .on_clicked(move || {
                            let d = e_allow.get().clone();
                            s_allow.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
                                app_path: d.app_path,
                                app_name: d.app_name,
                                action: RuleAction::Allow,
                                direction: RuleDirection::Both,
                            }));
                        }),
                ))
        },
    )
    .item_height(28.0);

    let drops_card = Decoration::new(
        FlexBox::column()
            .width(Length::Fill)
            .gap(6.0)
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .justify(Justify::SpaceBetween)
                    .child(
                        Text::new(t(state, |s| s.drops_card_title))
                            .font_size(11.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::CYAN_RX),
                    )
                    .child(
                        Button::new(t(state, |s| s.btn_clear_drops))
                            .font_size(11.0)
                            .on_clicked({
                                let s = state.clone();
                                move || s.clear_blocked_traffic()
                            }),
                    ),
            )
            .child(
                Decoration::new(
                    FlexBox::column()
                        .width(Length::Fill)
                        .height(56.0)
                        .flex_child(quarantined_list, 1.0),
                )
                .background(palette::BG_WINDOW),
            )
            .child(
                Decoration::new(
                    FlexBox::column()
                        .width(Length::Fill)
                        .height(56.0)
                        .flex_child(auto_ips_list, 1.0),
                )
                .background(palette::BG_WINDOW),
            )
            .child(
                Decoration::new(
                    FlexBox::column()
                        .width(Length::Fill)
                        .height(96.0)
                        .flex_child(drops_list, 1.0),
                )
                .background(palette::BG_WINDOW),
            ),
    )
    .padding(8.0)
    .background(palette::BG_SURFACE)
    .border_radius(8.0)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(10.0)
        .child(creator_bar)
        .child(rules_toolbar)
        .flex_child(rules_list, 1.0)
        .child(drops_card)
        .child(teardown_bar)
}

fn build_history_tab(state: &UiState) -> impl IntoNode {
    let win_btn = |pick: fn(&'static crate::i18n::Strings) -> &'static str,
                   window: HistoryWindow| {
        let s = state.clone();
        Button::new(t(state, pick))
            .font_size(12.0)
            .on_clicked(move || {
                s.emit(UiAction::SendRequest(ClientRequest::QueryHistory {
                    window,
                }));
            })
    };

    let controls = Decoration::new(
        FlexBox::row()
            .width(Length::Fill)
            .align_items(AlignItems::Center)
            .justify(Justify::SpaceBetween)
            .gap(10.0)
            .child(
                FlexBox::row()
                    .hug()
                    .gap(8.0)
                    .child(win_btn(|s| s.win_today, HistoryWindow::Today))
                    .child(win_btn(|s| s.win_7days, HistoryWindow::Days7))
                    .child(win_btn(|s| s.win_30days, HistoryWindow::Days30))
                    .child(
                        Button::new(t(state, |s| s.btn_refresh))
                            .font_size(12.0)
                            .on_clicked({
                                let s = state.clone();
                                move || {
                                    let w = *s.history_window.get();
                                    s.emit(UiAction::SendRequest(ClientRequest::QueryHistory {
                                        window: w,
                                    }));
                                }
                            }),
                    ),
            )
            .child(
                Text::new(&state.history_totals_text)
                    .font_family(FontFamily::Named("mono".into()))
                    .font_size(12.0)
                    .color(palette::TEXT_PRIMARY),
            ),
    )
    .padding(10.0)
    .background(palette::BG_SURFACE)
    .border_radius(8.0)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    let chart = build_history_bar_chart(
        state.history_buckets.clone(),
        &state.history_chart_tick,
        &state.lang,
    );

    let state_hist = state.clone();
    let ledger = ListView::rows(
        &state.history_apps_model,
        move |row: Signal<AppUsageSummary>, idx: Signal<i32>| {
            let s_block = state_hist.clone();
            let row_block = row.clone();
            let lang = state_hist.lang.clone();

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(10.0)
                    .child(
                        Text::new(idx.map(|i| format!("#{}", i + 1)))
                            .width(36.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .color(palette::TEXT_MUTED),
                    )
                    .flex_child(
                        FlexBox::column()
                            .hug()
                            .gap(1.0)
                            .child(
                                Text::new(row.map(|r| r.app_name.clone()))
                                    .font_size(13.0)
                                    .font_weight(FontWeight::SemiBold)
                                    .color(palette::TEXT_PRIMARY)
                                    .overflow(TextOverflow::Elide),
                            )
                            .child(
                                Text::new(row.map(|r| r.app_path.clone()))
                                    .font_size(11.0)
                                    .color(palette::TEXT_MUTED)
                                    .overflow(TextOverflow::Elide),
                            ),
                        1.0,
                    )
                    .child(
                        Text::new(row.map(|r| format!("↓ {}", format_bytes(r.rx_bytes))))
                            .width(105.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .color(palette::CYAN_RX),
                    )
                    .child(
                        Text::new(row.map(|r| format!("↑ {}", format_bytes(r.tx_bytes))))
                            .width(105.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .color(palette::EMERALD_TX),
                    )
                    .child(
                        Text::new(row.map(|r| format_bytes(r.total_bytes)))
                            .width(96.0)
                            .font_family(FontFamily::Named("mono".into()))
                            .font_size(12.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::TEXT_PRIMARY),
                    )
                    .child(
                        Button::new(row.zip(&lang).zip(&state_hist.is_managed_restricted).map(
                            |((r, l), is_res)| {
                                let s = tr(*l);
                                if *is_res && r.rule_action == Some(RuleAction::Block) {
                                    s.btn_locked_blocked.to_string()
                                } else {
                                    match r.rule_action {
                                        Some(RuleAction::Block) => s.btn_unblock.to_string(),
                                        _ => s.btn_block_app_row.to_string(),
                                    }
                                }
                            },
                        ))
                        .font_size(12.0)
                        .on_clicked(move || {
                            let r = row_block.get().clone();
                            if *s_block.is_managed_restricted.get() {
                                if r.rule_action == Some(RuleAction::Block) {
                                    s_block.notify_admin_required();
                                    return;
                                }
                                s_block.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
                                    app_path: r.app_path,
                                    app_name: r.app_name,
                                    action: RuleAction::Block,
                                    direction: RuleDirection::Both,
                                }));
                                return;
                            }
                            let action = match r.rule_action {
                                Some(RuleAction::Block) => RuleAction::Allow,
                                _ => RuleAction::Block,
                            };
                            s_block.emit(UiAction::SendRequest(ClientRequest::SetAppRule {
                                app_path: r.app_path,
                                app_name: r.app_name,
                                action,
                                direction: RuleDirection::Both,
                            }));
                        }),
                    ),
            )
            .padding(6.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(48.0);

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(10.0)
        .child(controls)
        .child(chart)
        .flex_child(ledger, 1.0)
}

fn build_security_tab(state: &UiState) -> impl IntoNode {
    let zero_leak_sw = Switch::new(state.zero_leak_whitelist.clone())
        .label(t(state, |s| s.sw_zero_leak))
        .on_toggled({
            let s = state.clone();
            move |_| s.send_protection_settings()
        });

    let doh_sw = Switch::new(state.block_doh_bypass.clone())
        .label(t(state, |s| s.sw_block_doh))
        .on_toggled({
            let s = state.clone();
            move |_| s.send_protection_settings()
        });

    let auto_block_sw = Switch::new(state.auto_block_threats.clone())
        .label(t(state, |s| s.sw_auto_block))
        .on_toggled({
            let s = state.clone();
            move |_| s.send_protection_settings()
        });

    let auto_block_heur_sw = Switch::new(state.auto_block_heuristics.clone())
        .label(t(state, |s| s.sw_auto_block_heuristics))
        .on_toggled({
            let s = state.clone();
            move |_| s.send_protection_settings()
        });

    let monitor_signed_sw = Switch::new(state.monitor_signed_apps.clone())
        .label(t(state, |s| s.sw_monitor_signed_apps))
        .on_toggled({
            let s = state.clone();
            move |_| s.send_protection_settings()
        });

    let managed_sw = Switch::new(state.managed_mode.clone())
        .label(t(state, |s| s.sw_managed_mode))
        .on_toggled({
            let s = state.clone();
            move |enabled| {
                s.emit(UiAction::SendRequest(ClientRequest::SetManagedMode {
                    enabled,
                }));
            }
        });

    let install_managed_btn = Button::new(t(state, |s| s.btn_install_managed))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.emit(UiAction::InstallManagedProtection)
        });

    let learning_btn = Button::new(state.learning_mode_active.zip(&state.lang).map(
        |(active, l)| {
            let st = tr(*l);
            if *active {
                st.btn_stop_learning.to_string()
            } else {
                st.btn_start_learning.to_string()
            }
        },
    ))
    .font_size(12.0)
    .on_clicked({
        let s = state.clone();
        move || s.toggle_learning_mode()
    });

    let make_profile_btn = |profile: firewall_ipc::SecurityProfile| {
        let s_click = state.clone();
        let label = state
            .security_profile
            .zip(&state.lang)
            .map(move |(cur, l)| {
                let text = crate::i18n::profile_label(*l, profile);
                if *cur == profile {
                    format!("● {text}")
                } else {
                    text.to_string()
                }
            });
        Button::new(label)
            .font_size(12.0)
            .font_weight(FontWeight::SemiBold)
            .on_clicked(move || s_click.select_security_profile(profile))
    };

    let profile_desc_text = state
        .security_profile
        .zip(&state.lang)
        .map(|(p, l)| crate::i18n::profile_desc(*l, *p).to_string());

    let os_edition_text = state.os_capabilities.map(|c| c.os_edition.clone());

    let show_applocker_note = state
        .security_profile
        .zip(&state.os_capabilities)
        .map(|(p, cap)| {
            *p == firewall_ipc::SecurityProfile::Enterprise
                && !cap.supports_applocker
                && !cap.supports_fanotify_exec
        });

    let toggle_custom_btn = Button::new(state.show_custom_shields.zip(&state.lang).map(
        |(shown, l)| {
            let st = tr(*l);
            if *shown {
                st.btn_hide_custom_shields.to_string()
            } else {
                st.btn_show_custom_shields.to_string()
            }
        },
    ))
    .font_size(12.0)
    .on_clicked({
        let s = state.clone();
        move || {
            let cur = *s.show_custom_shields.get();
            s.show_custom_shields.set(!cur);
        }
    });

    let custom_switches_section = When::new(
        &state.show_custom_shields,
        FlexBox::column()
            .width(Length::Fill)
            .gap(8.0)
            .child(
                Text::new(t(state, |s| s.shields_header))
                    .font_size(11.0)
                    .font_weight(FontWeight::SemiBold)
                    .color(palette::TEXT_MUTED),
            )
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(16.0)
                    .child(zero_leak_sw)
                    .child(doh_sw),
            )
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(16.0)
                    .child(auto_block_sw)
                    .child(auto_block_heur_sw),
            )
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(16.0)
                    .child(monitor_signed_sw)
                    .child(managed_sw),
            ),
    );

    let shields_card = When::new(
        state.is_managed_restricted.map(|r| !*r),
        Decoration::new(
            FlexBox::column()
                .width(Length::Fill)
                .gap(8.0)
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .justify(Justify::SpaceBetween)
                        .gap(8.0)
                        .child(
                            Text::new(t(state, |s| s.profile_header))
                                .font_size(12.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::CYAN_RX),
                        )
                        .child(
                            Text::new(os_edition_text)
                                .font_size(11.0)
                                .color(palette::TEXT_MUTED),
                        ),
                )
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .gap(8.0)
                        .child(make_profile_btn(firewall_ipc::SecurityProfile::Dev))
                        .child(make_profile_btn(firewall_ipc::SecurityProfile::Home))
                        .child(make_profile_btn(firewall_ipc::SecurityProfile::Enterprise))
                        .child(make_profile_btn(firewall_ipc::SecurityProfile::Custom)),
                )
                .child(
                    Text::new(profile_desc_text)
                        .font_size(11.0)
                        .color(palette::TEXT_SECONDARY),
                )
                .child(When::new(
                    show_applocker_note,
                    Text::new(t(state, |s| s.profile_home_applocker_note))
                        .font_size(11.0)
                        .color(palette::AMBER_ALERT),
                ))
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .justify(Justify::SpaceBetween)
                        .gap(12.0)
                        .child(toggle_custom_btn)
                        .child(
                            FlexBox::row()
                                .hug()
                                .gap(8.0)
                                .child(learning_btn)
                                .child(install_managed_btn),
                        ),
                )
                .child(custom_switches_section),
        )
        .padding(10.0)
        .background(palette::BG_SURFACE)
        .border_radius(8.0)
        .border_width(1.0)
        .border_color(palette::BORDER_SUBTLE),
    );

    let hardening_summary = state
        .hardening_status
        .zip(&state.os_capabilities)
        .zip(&state.lang)
        .map(|((st, caps), l)| crate::i18n::format_hardening_status(*l, st, caps));

    let preflight_line = state.hardening_status.map(|st| {
        if st.preflight_apps.is_empty() {
            String::new()
        } else {
            let preview: Vec<&str> = st
                .preflight_apps
                .iter()
                .take(6)
                .map(String::as_str)
                .collect();
            let extra = st.preflight_apps.len().saturating_sub(preview.len());
            if extra > 0 {
                format!("AppData EXEs: {} (+{extra} more)", preview.join(", "))
            } else {
                format!("AppData EXEs: {}", preview.join(", "))
            }
        }
    });
    let has_preflight = state
        .hardening_status
        .map(|st| !st.preflight_apps.is_empty());
    let has_hardening_backup = state.hardening_status.map(|st| st.has_backup);
    let show_wx_controls = state
        .os_capabilities
        .zip(&state.hardening_status)
        .map(|(caps, st)| {
            caps.supports_wx_data_lock
                || st.has_backup
                || st.level != firewall_ipc::HardeningLevel::Off
        });
    let show_applocker_controls = state.os_capabilities.map(|c| c.supports_applocker);
    let show_wdac_controls = state.os_capabilities.map(|c| c.supports_wdac);
    let show_enterprise_win_section =
        state
            .security_profile
            .zip(&state.os_capabilities)
            .map(|(p, c)| {
                (c.supports_applocker || c.supports_wdac)
                    && matches!(
                        *p,
                        firewall_ipc::SecurityProfile::Enterprise
                            | firewall_ipc::SecurityProfile::Custom
                    )
            });
    let show_linux_exec_controls = state.os_capabilities.map(|c| c.supports_fanotify_exec);
    let show_hardening_card = state
        .is_managed_restricted
        .zip(&state.security_profile)
        .zip(&state.show_custom_shields)
        .zip(&state.hardening_status)
        .map(|(((restricted, profile), shown), st)| {
            let active = st.level != firewall_ipc::HardeningLevel::Off
                || st.has_backup
                || st.applocker_mode != firewall_ipc::EnterprisePolicyMode::Off
                || st.wdac_mode != firewall_ipc::EnterprisePolicyMode::Off
                || st.linux_exec_guard_mode != firewall_ipc::EnterprisePolicyMode::Off;
            !*restricted && (*profile != firewall_ipc::SecurityProfile::Dev || *shown || active)
        });

    let hardening_card = When::new(
        show_hardening_card,
        Decoration::new(
            FlexBox::column()
                .width(Length::Fill)
                .gap(6.0)
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .justify(Justify::SpaceBetween)
                        .gap(8.0)
                        .child(
                            Text::new(t(state, |s| s.hardening_header))
                                .font_size(12.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::EMERALD_TX),
                        )
                        .child(When::new(
                            show_wx_controls.clone(),
                            Switch::new(state.hardening_disable_wsh.clone())
                                .label(t(state, |s| s.sw_disable_wsh)),
                        )),
                )
                .child(
                    Text::new(hardening_summary)
                        .font_size(11.0)
                        .color(palette::TEXT_SECONDARY),
                )
                .child(When::new(
                    has_preflight,
                    Text::new(preflight_line)
                        .font_size(11.0)
                        .color(palette::AMBER_ALERT)
                        .overflow(TextOverflow::Elide),
                ))
                .child(When::new(
                    show_wx_controls,
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .gap(8.0)
                        .child(
                            Button::new(t(state, |s| s.btn_hardening_preflight))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || s.run_hardening_preflight()
                                }),
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_hardening_safe))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || {
                                        s.apply_hardening(
                                            firewall_ipc::HardeningLevel::SafeDataLock,
                                        )
                                    }
                                }),
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_hardening_strict))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || {
                                        s.apply_hardening(
                                            firewall_ipc::HardeningLevel::StrictWorkstation,
                                        )
                                    }
                                }),
                        )
                        .child(When::new(
                            has_hardening_backup.clone(),
                            Button::new(t(state, |s| s.btn_install_window))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || s.open_install_window(15)
                                }),
                        ))
                        .child(When::new(
                            has_hardening_backup,
                            Button::new(t(state, |s| s.btn_hardening_rollback))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || s.rollback_hardening()
                                }),
                        )),
                ))
                .child(When::new(
                    show_linux_exec_controls,
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .gap(6.0)
                        .child(
                            Text::new(t(state, |s| s.linux_exec_guard_label))
                                .font_size(11.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::CYAN_RX),
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_policy_audit))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || {
                                        s.apply_linux_exec_guard(
                                            firewall_ipc::EnterprisePolicyMode::Audit,
                                        )
                                    }
                                }),
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_policy_enforce))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || {
                                        s.apply_linux_exec_guard(
                                            firewall_ipc::EnterprisePolicyMode::Enforce,
                                        )
                                    }
                                }),
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_policy_off))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || {
                                        s.apply_linux_exec_guard(
                                            firewall_ipc::EnterprisePolicyMode::Off,
                                        )
                                    }
                                }),
                        ),
                ))
                .child(When::new(
                    show_enterprise_win_section,
                    FlexBox::column()
                        .width(Length::Fill)
                        .gap(6.0)
                        .child(
                            Text::new(t(state, |s| s.enterprise_policy_header))
                                .font_size(11.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::CYAN_RX),
                        )
                        .child(
                            FlexBox::row()
                                .width(Length::Fill)
                                .align_items(AlignItems::Center)
                                .gap(6.0)
                                .child(When::new(
                                    show_applocker_controls,
                                    FlexBox::row()
                                        .hug()
                                        .align_items(AlignItems::Center)
                                        .gap(6.0)
                                        .child(
                                            Text::new("AppLocker:")
                                                .font_size(11.0)
                                                .color(palette::TEXT_SECONDARY),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_audit))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_applocker_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Audit,
                                                        )
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_enforce))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_applocker_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Enforce,
                                                        )
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_off))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_applocker_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Off,
                                                        )
                                                    }
                                                }),
                                        ),
                                ))
                                .child(When::new(
                                    show_wdac_controls,
                                    FlexBox::row()
                                        .hug()
                                        .align_items(AlignItems::Center)
                                        .gap(6.0)
                                        .child(
                                            Text::new("WDAC:")
                                                .font_size(11.0)
                                                .color(palette::TEXT_SECONDARY),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_audit))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_wdac_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Audit,
                                                        )
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_enforce))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_wdac_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Enforce,
                                                        )
                                                    }
                                                }),
                                        )
                                        .child(
                                            Button::new(t(state, |s| s.btn_policy_off))
                                                .font_size(11.0)
                                                .on_clicked({
                                                    let s = state.clone();
                                                    move || {
                                                        s.apply_wdac_policy(
                                                            firewall_ipc::EnterprisePolicyMode::Off,
                                                        )
                                                    }
                                                }),
                                        ),
                                )),
                        )
                        .child(When::new(
                            state.hardening_status.map(|st| st.wdac_reboot_required),
                            Text::new(t(state, |s| s.wdac_reboot_notice))
                                .font_size(11.0)
                                .color(palette::AMBER_ALERT),
                        )),
                )),
        )
        .padding(10.0)
        .background(palette::BG_SURFACE)
        .border_radius(8.0)
        .border_width(1.0)
        .border_color(palette::BORDER_SUBTLE),
    );

    let ti_input = TextEdit::new(&state.new_threat_indicator)
        .placeholder(t(state, |s| s.ti_input_placeholder));

    let ti_import_btn = Button::new(t(state, |s| s.btn_import_ti))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.submit_threat_indicator()
        });

    let abusech_key = TextEdit::new(&state.abusech_key_input)
        .password(true)
        .placeholder(t(state, |s| s.abusech_key_placeholder));
    let update_feed_btn = Button::new(t(state, |s| s.btn_update_malware_feed))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.update_malware_feed()
        });
    let update_rules_btn = Button::new(t(state, |s| s.btn_update_rule_pack))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.update_rule_pack()
        });
    let check_updates_btn = Button::new(t(state, |s| s.btn_check_updates))
        .font_size(12.0)
        .on_clicked({
            let s = state.clone();
            move || s.check_for_updates()
        });

    let threat_intel_card = Decoration::new(
        FlexBox::column()
            .width(Length::Fill)
            .gap(8.0)
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .justify(Justify::SpaceBetween)
                    .child(
                        Text::new(&state.threat_intel_count_text)
                            .font_size(12.0)
                            .font_weight(FontWeight::SemiBold)
                            .color(palette::EMERALD_TX),
                    )
                    .child(
                        Text::new(t(state, |s| s.engines_summary))
                            .font_size(11.0)
                            .color(palette::TEXT_MUTED),
                    ),
            )
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .flex_child(ti_input, 1.0)
                    .child(ti_import_btn),
            )
            .child(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .flex_child(abusech_key, 1.0)
                    .child(update_feed_btn)
                    .child(update_rules_btn)
                    .child(check_updates_btn),
            ),
    )
    .padding(10.0)
    .background(palette::BG_SURFACE)
    .border_radius(8.0)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    let log_header = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .justify(Justify::SpaceBetween)
        .child(
            Text::new(&state.findings_count_text)
                .font_size(12.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::TEXT_SECONDARY),
        )
        .child(When::new(
            state.is_managed_restricted.map(|r| !*r),
            Button::new(t(state, |s| s.btn_clear_findings))
                .font_size(11.0)
                .on_clicked({
                    let s = state.clone();
                    move || s.clear_findings()
                }),
        ));

    let state_findings = state.clone();
    let findings_list = ListView::rows(
        &state.findings_model,
        move |row: Signal<SecurityFinding>, _idx| {
            let s_block = state_findings.clone();
            let s_insp = state_findings.clone();
            let row_block = row.clone();
            let row_insp = row.clone();
            let lang = state_findings.lang.clone();

            let badge = Decoration::new(
                Text::new(
                    row.zip(&lang)
                        .map(|(f, l)| finding_badge_label(*l, f.kind).to_string()),
                )
                .font_size(10.0)
                .font_weight(FontWeight::SemiBold)
                .color(row.map(|f| match f.severity {
                    TrustLevel::HighRisk => palette::CORAL_BLOCK,
                    _ => palette::AMBER_ALERT,
                })),
            )
            .padding(4.0)
            .border_radius(4.0)
            .border_width(1.0)
            .border_color(row.map(|f| match f.severity {
                TrustLevel::HighRisk => palette::CORAL_BLOCK,
                _ => palette::AMBER_ALERT,
            }))
            .background(row.map(|f| match f.severity {
                TrustLevel::HighRisk => Paint::Solid(palette::CORAL_BG),
                _ => Paint::Solid(palette::AMBER_BG),
            }));

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .child(badge)
                    .flex_child(
                        FlexBox::column()
                            .hug()
                            .gap(2.0)
                            .child(
                                Text::new(row.zip(&lang).map(|(f, l)| {
                                    let auto_tag = if f.auto_blocked {
                                        tr(*l).tag_auto_blocked
                                    } else {
                                        ""
                                    };
                                    format!(
                                        "{} (PID {}) -> {}{auto_tag}",
                                        f.app_name, f.pid, f.target
                                    )
                                }))
                                .font_size(13.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::TEXT_PRIMARY)
                                .overflow(TextOverflow::Elide),
                            )
                            .child(
                                Text::new(row.zip(&lang).map(|(f, l)| {
                                    let detail = translate_backend_reason(*l, &f.detail);
                                    format!("{detail} • {}", f.app_path)
                                }))
                                .font_size(11.0)
                                .color(palette::TEXT_SECONDARY)
                                .overflow(TextOverflow::Elide),
                            ),
                        1.0,
                    )
                    .child(
                        Button::new(lang.map(|l| tr(*l).btn_inspect.to_string()))
                            .font_size(11.0)
                            .on_clicked(move || {
                                s_insp.selected_finding.set(Some(row_insp.get().clone()));
                            }),
                    )
                    .child(
                        Button::new(row.zip(&lang).map(|(f, l)| {
                            let s = tr(*l);
                            if f.kind.is_inbound_ip_attack() {
                                s.btn_block_threat_ip.to_string()
                            } else if f.kind.is_l2_network_attack() {
                                s.sw_lockdown.to_string()
                            } else {
                                s.btn_block_app_row.to_string()
                            }
                        }))
                        .font_size(12.0)
                        .on_clicked(move || {
                            let f = row_block.get().clone();
                            s_block.block_finding(&f);
                        }),
                    ),
            )
            .padding(8.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(54.0);

    let detail_card = When::new(
        state.has_selected_finding.clone(),
        Decoration::new(
            FlexBox::column()
                .width(Length::Fill)
                .gap(4.0)
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .justify(Justify::SpaceBetween)
                        .flex_child(
                            Text::new(state.selected_finding_header.clone())
                                .font_size(12.0)
                                .font_weight(FontWeight::SemiBold)
                                .color(palette::CORAL_BLOCK)
                                .overflow(TextOverflow::Elide),
                            1.0,
                        )
                        .child(
                            FlexBox::row()
                                .hug()
                                .gap(6.0)
                                .child(When::new(
                                    state.is_managed_restricted.map(|r| !*r),
                                    Button::new(t(state, |s| s.btn_ignore_app))
                                        .font_size(11.0)
                                        .on_clicked({
                                            let s = state.clone();
                                            move || {
                                                if let Some(f) = s.selected_finding.get().clone() {
                                                    s.ignore_finding_app(&f);
                                                }
                                            }
                                        }),
                                ))
                                .child(
                                    Button::new(t(state, |s| s.btn_open_folder))
                                        .font_size(11.0)
                                        .on_clicked({
                                            let s = state.clone();
                                            move || {
                                                if let Some(f) = s.selected_finding.get().clone() {
                                                    let path = f.app_path.trim().to_string();
                                                    crate::platform::reveal_in_file_manager(
                                                        std::path::Path::new(&path),
                                                    );
                                                }
                                            }
                                        }),
                                )
                                .child(
                                    Button::new(t(state, |s| s.btn_close))
                                        .font_size(11.0)
                                        .on_clicked({
                                            let s = state.clone();
                                            move || s.selected_finding.set(None)
                                        }),
                                ),
                        ),
                )
                .child(
                    Text::new(state.selected_finding_meta.clone())
                        .font_size(11.0)
                        .color(palette::TEXT_MUTED),
                )
                .child(
                    Text::new(state.selected_finding_detail.clone())
                        .font_size(12.0)
                        .color(palette::TEXT_PRIMARY),
                ),
        )
        .padding(8.0)
        .background(palette::BG_ELEVATED)
        .border_radius(6.0)
        .border_width(1.0)
        .border_color(palette::CORAL_BLOCK),
    );

    let s_excl = state.clone();
    let exclusions_list = ListView::rows(
        &state.exclusions_model,
        move |ex_sig: Signal<FirewallExclusion>, _idx| {
            let s_rm = s_excl.clone();
            let e_rm = ex_sig.clone();
            let lang = s_excl.lang.clone();
            FlexBox::row()
                .width(Length::Fill)
                .align_items(AlignItems::Center)
                .gap(8.0)
                .child(
                    Text::new(ex_sig.map(|e| e.kind.as_str().to_uppercase()))
                        .width(108.0)
                        .font_size(10.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::CYAN_RX),
                )
                .flex_child(
                    Text::new(ex_sig.map(|e| e.pattern.clone()))
                        .font_size(11.0)
                        .color(palette::TEXT_PRIMARY)
                        .overflow(TextOverflow::Elide),
                    1.0,
                )
                .child(When::new(
                    s_excl.is_managed_restricted.map(|r| !*r),
                    Button::new(lang.map(|l| tr(*l).btn_remove.to_string()))
                        .font_size(10.0)
                        .on_clicked(move || {
                            let id = e_rm.get().id;
                            s_rm.emit(UiAction::SendRequest(ClientRequest::RemoveExclusion { id }));
                        }),
                ))
        },
    )
    .item_height(26.0);

    let exclusions_card = When::new(
        state.is_managed_restricted.map(|r| !*r),
        Decoration::new(
            FlexBox::column()
                .width(Length::Fill)
                .gap(6.0)
                .child(
                    Text::new(t(state, |s| s.exclusions_header))
                        .font_size(11.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::CYAN_RX),
                )
                .child(
                    FlexBox::row()
                        .width(Length::Fill)
                        .align_items(AlignItems::Center)
                        .gap(6.0)
                        .child(
                            Dropdown::new(
                                state.new_exclusion_kind.clone(),
                                vec![
                                    "app_path".into(),
                                    "folder_prefix".into(),
                                    "finding_kind".into(),
                                    "peer_ip".into(),
                                ],
                            )
                            .width(126.0),
                        )
                        .flex_child(
                            TextEdit::new(&state.new_exclusion_pattern)
                                .placeholder(t(state, |s| s.exclusion_placeholder)),
                            1.0,
                        )
                        .child(
                            Button::new(t(state, |s| s.btn_add_exclusion))
                                .font_size(11.0)
                                .on_clicked({
                                    let s = state.clone();
                                    move || s.submit_exclusion()
                                }),
                        ),
                )
                .child(
                    Decoration::new(
                        FlexBox::column()
                            .width(Length::Fill)
                            .height(64.0)
                            .flex_child(exclusions_list, 1.0),
                    )
                    .background(palette::BG_WINDOW),
                ),
        )
        .padding(8.0)
        .background(palette::BG_SURFACE)
        .border_radius(8.0)
        .border_width(1.0)
        .border_color(palette::BORDER_SUBTLE),
    );

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(10.0)
        .child(shields_card)
        .child(hardening_card)
        .child(threat_intel_card)
        .child(log_header)
        .child(detail_card)
        .flex_child(findings_list, 1.0)
        .child(exclusions_card)
}

fn trust_color(level: TrustLevel) -> Color {
    match level {
        TrustLevel::SystemTrusted => palette::CYAN_RX,
        TrustLevel::VerifiedPublisher => palette::EMERALD_TX,
        TrustLevel::Unsigned | TrustLevel::Suspicious => palette::AMBER_ALERT,
        TrustLevel::HighRisk => palette::CORAL_BLOCK,
    }
}

fn trust_bg(level: TrustLevel) -> Paint {
    match level {
        TrustLevel::SystemTrusted | TrustLevel::VerifiedPublisher => {
            Paint::Solid(palette::EMERALD_BG)
        }
        TrustLevel::Unsigned | TrustLevel::Suspicious => Paint::Solid(palette::AMBER_BG),
        TrustLevel::HighRisk => Paint::Solid(palette::CORAL_BG),
    }
}

/// Pill showing a trust level, driven by a row signal.
fn trust_pill<T: Clone + 'static>(
    row: &Signal<T>,
    lang: &Signal<Lang>,
    level_of: fn(&T) -> TrustLevel,
) -> impl IntoNode {
    Decoration::new(
        Text::new(
            row.zip(lang)
                .map(move |(r, l)| trust_badge_label(*l, level_of(r)).to_string()),
        )
        .font_size(10.0)
        .font_weight(FontWeight::SemiBold)
        .color(row.map(move |r| trust_color(level_of(r)))),
    )
    .padding(4.0)
    .border_radius(4.0)
    .border_width(1.0)
    .border_color(row.map(move |r| trust_color(level_of(r))))
    .background(row.map(move |r| trust_bg(level_of(r))))
}

/// One labelled gauge (caption + bar + value text).
fn resource_gauge(
    state: &UiState,
    pick: fn(&'static crate::i18n::Strings) -> &'static str,
    fraction: Computed<f32>,
    value: Computed<String>,
    color: Color,
) -> impl IntoNode {
    FlexBox::column()
        .width(Length::Fill)
        .gap(4.0)
        .child(
            FlexBox::row()
                .width(Length::Fill)
                .justify(Justify::SpaceBetween)
                .child(
                    Text::new(t(state, pick))
                        .font_size(11.0)
                        .font_weight(FontWeight::SemiBold)
                        .color(palette::TEXT_SECONDARY),
                )
                .child(
                    Text::new(value)
                        .font_size(11.0)
                        .font_family(FontFamily::Named("mono".into()))
                        .color(palette::TEXT_PRIMARY),
                ),
        )
        .child(ProgressBar::new(fraction).color(color))
}

fn build_processes_tab(state: &UiState) -> impl IntoNode {
    let sys = &state.system_resources;
    let ratio = |used: u64, total: u64| {
        if total == 0 {
            0.0
        } else {
            (used as f64 / total as f64) as f32
        }
    };
    let gauges = Decoration::new(
        FlexBox::row()
            .width(Length::Fill)
            .gap(16.0)
            .flex_child(
                resource_gauge(
                    state,
                    |s| s.res_cpu,
                    sys.map(|r| r.cpu_percent / 100.0),
                    sys.map(|r| format!("{:.0}% • {} CPU", r.cpu_percent, r.logical_cpus)),
                    palette::CYAN_RX,
                ),
                1.0,
            )
            .flex_child(
                resource_gauge(
                    state,
                    |s| s.res_memory,
                    sys.map(move |r| ratio(r.mem_used_bytes, r.mem_total_bytes)),
                    sys.map(|r| {
                        format!(
                            "{} / {}",
                            format_bytes(r.mem_used_bytes),
                            format_bytes(r.mem_total_bytes)
                        )
                    }),
                    palette::EMERALD_TX,
                ),
                1.0,
            )
            .flex_child(
                resource_gauge(
                    state,
                    |s| s.res_commit,
                    sys.map(move |r| ratio(r.commit_used_bytes, r.commit_limit_bytes)),
                    sys.map(|r| {
                        format!(
                            "{} / {}",
                            format_bytes(r.commit_used_bytes),
                            format_bytes(r.commit_limit_bytes)
                        )
                    }),
                    palette::AMBER_ALERT,
                ),
                1.0,
            )
            .flex_child(
                resource_gauge(
                    state,
                    |s| s.res_disk,
                    // Scale: 200 MB/s fills the bar.
                    sys.map(|r| {
                        ((r.io_read_bps + r.io_write_bps) as f64 / (200.0 * 1024.0 * 1024.0))
                            .min(1.0) as f32
                    }),
                    sys.map(|r| {
                        format!(
                            "R {} • W {}",
                            format_rate(r.io_read_bps),
                            format_rate(r.io_write_bps)
                        )
                    }),
                    palette::CORAL_BLOCK,
                ),
                1.0,
            ),
    )
    .padding(10.0)
    .background(palette::BG_SURFACE)
    .border_radius(8.0)
    .border_width(1.0)
    .border_color(palette::BORDER_SUBTLE);

    let search_box = TextEdit::new(&state.proc_search)
        .placeholder(t(state, |s| s.proc_search_placeholder))
        .on_edited({
            let s = state.clone();
            move |text| {
                s.proc_search.set(text.to_string());
                s.rebuild_process_view();
            }
        });
    let risky_sw = Switch::new(state.proc_risky_only.clone())
        .label(t(state, |s| s.sw_proc_risky))
        .on_toggled({
            let s = state.clone();
            move |_| s.rebuild_process_view()
        });
    let hogs_sw = Switch::new(state.proc_hogs_only.clone())
        .label(t(state, |s| s.sw_proc_hogs))
        .on_toggled({
            let s = state.clone();
            move |_| s.rebuild_process_view()
        });
    let sort_btn = |pick: fn(&'static crate::i18n::Strings) -> &'static str, col: ProcSortCol| {
        let s = state.clone();
        Button::new(t(state, pick))
            .font_size(12.0)
            .on_clicked(move || s.set_proc_sort(col))
    };
    let toolbar = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .gap(8.0)
        .flex_child(search_box, 1.0)
        .child(risky_sw)
        .child(hogs_sw)
        .child(sort_btn(|s| s.sort_cpu, ProcSortCol::Cpu))
        .child(sort_btn(|s| s.sort_memory, ProcSortCol::Memory))
        .child(sort_btn(|s| s.sort_disk, ProcSortCol::DiskIo))
        .child(sort_btn(|s| s.sort_risk, ProcSortCol::Risk))
        .child(sort_btn(|s| s.sort_app, ProcSortCol::Name));

    let st = state.clone();
    let list = ListView::rows(
        &state.processes_model,
        move |row: Signal<ProcessRow>, _idx| {
            let lang = st.lang.clone();
            let s_end = st.clone();
            let s_block = st.clone();
            let row_end = row.clone();
            let row_block = row.clone();

            let subtitle = row.zip(&lang).map(|(p, l)| {
                let s = tr(*l);
                let hogs: Vec<&str> = p.hogs.iter().map(|h| hog_badge_label(*l, *h)).collect();
                let hog_tag = if hogs.is_empty() {
                    String::new()
                } else {
                    format!("[{}] ", hogs.join(", "))
                };
                let parent = p
                    .parent_name
                    .as_deref()
                    .map(|n| format!(" • {}: {n}", s.label_parent))
                    .unwrap_or_default();
                match p.risk_reasons.first() {
                    Some(reason) => format!(
                        "{hog_tag}{} {} ({}){parent} • {}",
                        s.label_risk,
                        p.risk_score,
                        translate_backend_reason(*l, reason),
                        p.path
                    ),
                    None => {
                        let publisher = p
                            .publisher
                            .as_deref()
                            .map(|x| format!("{x} • "))
                            .unwrap_or_default();
                        format!("{hog_tag}{publisher}PID {}{parent} • {}", p.pid, p.path)
                    }
                }
            });

            let mono = |text: Computed<String>, width: f32, color: Color| {
                Text::new(text)
                    .width(width)
                    .font_family(FontFamily::Named("mono".into()))
                    .font_size(12.0)
                    .color(color)
            };

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .child(trust_pill(&row, &lang, |p: &ProcessRow| p.trust_level))
                    .flex_child(
                        FlexBox::column()
                            .hug()
                            .gap(1.0)
                            .child(
                                Text::new(row.map(|p| format!("{} ({})", p.name, p.pid)))
                                    .font_size(13.0)
                                    .font_weight(FontWeight::SemiBold)
                                    .color(palette::TEXT_PRIMARY)
                                    .overflow(TextOverflow::Elide),
                            )
                            .child(
                                Text::new(subtitle)
                                    .font_size(11.0)
                                    .color(row.map(|p| {
                                        if !p.hogs.is_empty()
                                            || p.trust_level == TrustLevel::Suspicious
                                        {
                                            palette::AMBER_ALERT
                                        } else if p.trust_level == TrustLevel::HighRisk {
                                            palette::CORAL_BLOCK
                                        } else {
                                            palette::TEXT_MUTED
                                        }
                                    }))
                                    .overflow(TextOverflow::Elide),
                            ),
                        1.0,
                    )
                    .child(mono(
                        row.map(|p| format!("{:5.1}%", p.cpu_percent)),
                        64.0,
                        palette::CYAN_RX,
                    ))
                    .child(mono(
                        row.map(|p| format_bytes(p.private_bytes)),
                        84.0,
                        palette::EMERALD_TX,
                    ))
                    .child(mono(
                        row.map(|p| format_rate(p.io_read_bps + p.io_write_bps)),
                        92.0,
                        palette::TEXT_SECONDARY,
                    ))
                    .child(mono(
                        row.zip(&lang)
                            .map(|(p, l)| format!("{} {}", p.handle_count, tr(*l).label_handles)),
                        96.0,
                        palette::TEXT_MUTED,
                    ))
                    .child(
                        Button::new(lang.map(|l| tr(*l).btn_block_net.to_string()))
                            .font_size(11.0)
                            .on_clicked(move || {
                                let p = row_block.get().clone();
                                s_block.block_process_network(&p);
                            }),
                    )
                    .child(
                        Button::new(lang.map(|l| tr(*l).btn_end_process.to_string()))
                            .font_size(11.0)
                            .font_weight(FontWeight::SemiBold)
                            .on_clicked(move || {
                                let p = row_end.get().clone();
                                if *s_end.is_managed_restricted.get() {
                                    s_end.notify_admin_required();
                                } else {
                                    s_end.request_confirm(PendingConfirm::EndProcess {
                                        pid: p.pid,
                                        create_time: p.create_time,
                                        name: p.name,
                                    });
                                }
                            }),
                    ),
            )
            .padding(6.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(50.0);

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(8.0)
        .child(gauges)
        .child(toolbar)
        .child(
            Text::new(&state.process_summary_text)
                .font_size(12.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::TEXT_SECONDARY),
        )
        .flex_child(list, 1.0)
}

fn build_startup_tab(state: &UiState) -> impl IntoNode {
    let scan_btn = Button::new(t(state, |s| s.btn_scan_autoruns))
        .font_size(12.0)
        .font_weight(FontWeight::SemiBold)
        .on_clicked({
            let s = state.clone();
            move || s.request_autoruns_scan()
        });
    let hide_ms_sw = Switch::new(state.autoruns_hide_microsoft.clone())
        .label(t(state, |s| s.sw_hide_microsoft))
        .on_toggled({
            let s = state.clone();
            move |_| s.rebuild_autoruns_view()
        });
    let header = FlexBox::row()
        .width(Length::Fill)
        .align_items(AlignItems::Center)
        .gap(12.0)
        .flex_child(
            Text::new(&state.autoruns_summary_text)
                .font_size(12.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::TEXT_SECONDARY)
                .overflow(TextOverflow::Elide),
            1.0,
        )
        .child(hide_ms_sw)
        .child(scan_btn);

    let st = state.clone();
    let list = ListView::rows(
        &state.autoruns_model,
        move |row: Signal<AutorunEntry>, _idx| {
            let lang = st.lang.clone();
            let loc_badge = Decoration::new(
                Text::new(
                    row.zip(&lang)
                        .map(|(e, l)| autorun_location_label(*l, e.location).to_string()),
                )
                .font_size(10.0)
                .font_weight(FontWeight::SemiBold)
                .color(palette::TEXT_SECONDARY),
            )
            .padding(4.0)
            .border_radius(4.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE);

            let title = row.zip(&lang).map(|(e, l)| {
                let s = tr(*l);
                let state_tag = if e.enabled {
                    String::new()
                } else {
                    format!(" [{}]", s.label_disabled)
                };
                let publisher = e
                    .publisher
                    .as_deref()
                    .map(|p| format!(" • {p}"))
                    .unwrap_or_default();
                format!("{}{publisher}{state_tag}", e.name)
            });
            let subtitle = row.zip(&lang).map(|(e, l)| {
                let s = tr(*l);
                let image = match (&e.image_path, e.image_exists) {
                    (Some(p), true) => p.clone(),
                    (Some(p), false) => format!("{p} ({})", s.label_missing_file),
                    (None, _) => e.command.clone(),
                };
                match e.risk_reasons.first() {
                    Some(reason) => format!(
                        "{} {} ({}) • {image}",
                        s.label_risk,
                        e.risk_score,
                        translate_backend_reason(*l, reason)
                    ),
                    None => format!("{image} • {}", e.source),
                }
            });

            Decoration::new(
                FlexBox::row()
                    .width(Length::Fill)
                    .align_items(AlignItems::Center)
                    .gap(8.0)
                    .child(trust_pill(&row, &lang, |e: &AutorunEntry| e.trust_level))
                    .child(loc_badge)
                    .flex_child(
                        FlexBox::column()
                            .hug()
                            .gap(1.0)
                            .child(
                                Text::new(title)
                                    .font_size(13.0)
                                    .font_weight(FontWeight::SemiBold)
                                    .color(palette::TEXT_PRIMARY)
                                    .overflow(TextOverflow::Elide),
                            )
                            .child(
                                Text::new(subtitle)
                                    .font_size(11.0)
                                    .color(row.map(|e| match e.trust_level {
                                        TrustLevel::HighRisk => palette::CORAL_BLOCK,
                                        TrustLevel::Suspicious => palette::AMBER_ALERT,
                                        _ => palette::TEXT_MUTED,
                                    }))
                                    .overflow(TextOverflow::Elide),
                            ),
                        1.0,
                    ),
            )
            .padding(6.0)
            .background(palette::BG_SURFACE)
            .border_radius(6.0)
            .border_width(1.0)
            .border_color(palette::BORDER_SUBTLE)
        },
    )
    .item_height(50.0);

    FlexBox::column()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10.0)
        .gap(8.0)
        .child(header)
        .flex_child(list, 1.0)
}
