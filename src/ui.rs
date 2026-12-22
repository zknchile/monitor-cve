use crate::{
    Monitor,
    catalog::{Period, Provider, SeverityFilter, System},
    feed::Advisory,
    mac_appearance::{
        GlassNavigation, HEADER_HEIGHT, HEADER_INSET, NEW_BADGE_COLOR, NEW_BADGE_TEXT, Palette,
        Panel, attach_window_material, severity_badge_color,
    },
    mac_controls::{Action, ControlFrame, Controls},
    mark_visible_advisories_read,
    notifications::History,
    refresh, startup, toggle_severity, toggle_system,
};
use chrono::Local;
use gpui::{
    Context, Div, FontWeight, IntoElement, ParentElement, Render, Rgba, SharedString, Stateful,
    Styled, Window, div, prelude::*, px, rgb, white,
};

pub struct Dashboard {
    panel: Panel,
    colors: Palette,
    navigation: Option<GlassNavigation>,
    window_material: bool,
    controls: Controls,
    startup_status: startup::Status,
    startup_error: Option<String>,
    copied_count: Option<usize>,
    copy_timer: Option<gpui::Task<()>>,
}

impl Dashboard {
    pub fn new(settings: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.observe_window_activation(window, |view, window, cx| {
            if window.is_window_active() {
                view.colors = Palette::for_window(window);
                if view.panel == Panel::Settings {
                    view.refresh_startup();
                }
                cx.notify();
            }
        })
        .detach();
        cx.observe_window_appearance(window, |view, window, cx| {
            view.colors = Palette::for_window(window);
            cx.notify();
        })
        .detach();

        let (send, actions) = async_channel::unbounded();
        cx.spawn(async move |view, cx| {
            while let Ok(action) = actions.recv().await {
                if view
                    .update(cx, |view, cx| view.handle_action(action, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        cx.defer_in(window, |view, window, cx| {
            let (material_changed, changes) = async_channel::bounded(1);
            view.window_material = attach_window_material(window, material_changed);
            if view.window_material {
                // Let AppKit finish the current appearance transaction before resolving its colors.
                cx.spawn_in(window, async move |view, cx| {
                    while changes.recv().await.is_ok() {
                        if view
                            .update_in(cx, |view, window, cx| {
                                view.colors = Palette::for_window(window);
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                })
                .detach();
            }
            let (send, changes) = async_channel::unbounded();
            view.navigation = GlassNavigation::attach(window, view.panel, send);
            if view.navigation.is_some() {
                cx.spawn(async move |view, cx| {
                    while let Ok(panel) = changes.recv().await {
                        if view
                            .update(cx, |view, cx| view.show_panel(panel, cx))
                            .is_err()
                        {
                            break;
                        }
                    }
                })
                .detach();
            }
            cx.notify();
        });

        Self {
            panel: if settings {
                Panel::Settings
            } else {
                Panel::Advisories
            },
            colors: Palette::for_window(window),
            navigation: None,
            window_material: false,
            controls: Controls::new(send),
            startup_status: startup::status(),
            startup_error: None,
            copied_count: None,
            copy_timer: None,
        }
    }

    pub fn show_advisories(&mut self, cx: &mut Context<Self>) {
        self.show_panel(Panel::Advisories, cx);
    }

    fn show_panel(&mut self, panel: Panel, cx: &mut Context<Self>) {
        self.panel = panel;
        if let Some(navigation) = &self.navigation {
            navigation.select(panel);
        }
        if panel == Panel::Settings {
            self.refresh_startup();
        }
        cx.notify();
    }

    fn refresh_startup(&mut self) {
        let status = startup::status();
        if self.startup_status != status {
            self.startup_error = None;
        }
        self.startup_status = status;
    }

    fn handle_action(&mut self, action: Action, cx: &mut Context<Self>) {
        match action {
            Action::Panel(panel) => self.show_panel(panel, cx),
            Action::OpenSettings => self.show_panel(Panel::Settings, cx),
            Action::SetPeriod(period) => crate::set_period(period, cx),
            Action::Refresh => refresh(cx),
            Action::Feed => cx.open_url("https://nvd.nist.gov/vuln/data-feeds"),
            Action::Quit => cx.quit(),
            Action::MarkAdvisoriesRead => mark_visible_advisories_read(cx),
            Action::ManageLogin => startup::open_settings(),
            Action::ToggleLogin => {
                let error = startup::set_enabled(!self.startup_status.registered()).err();
                self.refresh_startup();
                self.startup_error = error;
                cx.notify();
            }
            Action::ToggleProvider(provider) => crate::toggle_provider(provider, cx),
            Action::ToggleSystem(system) => toggle_system(system, cx),
            Action::ToggleSeverity(severity) => toggle_severity(severity, cx),
            Action::Advisory(url) => cx.open_url(&url),
            Action::CopyNewCves => {
                let monitor = cx.global::<Monitor>();
                let Some((text, count)) =
                    new_cve_markdown(monitor.matching(), monitor.history.as_ref())
                else {
                    return;
                };
                cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                self.copied_count = Some(count);
                cx.notify();
                // Replacing the task cancels the previous reset on consecutive clicks.
                let delay = cx
                    .background_executor()
                    .timer(std::time::Duration::from_secs(2));
                self.copy_timer = Some(cx.spawn(async move |view, cx| {
                    delay.await;
                    let _ = view.update(cx, |view, cx| {
                        view.copied_count = None;
                        cx.notify();
                    });
                }));
            }
        }
    }

    fn startup_panel(&self, controls: &ControlFrame) -> Div {
        use startup::Status;
        let colors = self.colors;
        let status = self.startup_status;
        let detail = match status {
            Status::Off => "Desactivado",
            Status::On => "Activado",
            Status::PendingApproval => "macOS requiere tu aprobación en Ítems de inicio.",
            Status::Unavailable(reason) => reason,
        };
        let registered = status.registered();
        colors
            .card()
            .flex_shrink_0()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Abrir al iniciar sesión"),
                            )
                            .child(colors.muted(detail)),
                    )
                    .when(status.available(), |row| {
                        row.child(
                            div()
                                .flex()
                                .gap_2()
                                .items_center()
                                .flex_shrink_0()
                                .when(status == Status::PendingApproval, |actions| {
                                    actions.child(controls.button(
                                        Action::ManageLogin,
                                        "Abrir Ítems de inicio",
                                        156.,
                                        false,
                                        true,
                                    ))
                                })
                                .child(controls.button(
                                    Action::ToggleLogin,
                                    if registered { "Desactivar" } else { "Activar" },
                                    98.,
                                    !registered,
                                    true,
                                )),
                        )
                    }),
            )
            .when_some(self.startup_error.clone(), |panel, error| {
                panel.child(div().text_sm().text_color(colors.critical).child(error))
            })
    }
}

impl Render for Dashboard {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let monitor = cx.global::<Monitor>();
        let colors = self.colors;
        let controls = self.controls.frame();
        let settings = self.panel == Panel::Settings;
        let selected = monitor.prefs.systems.len();
        let status = monitor.status();
        let refreshing = monitor.fetching;
        let chrome = if self.window_material {
            Rgba {
                a: 0.35,
                ..colors.control
            }
        } else {
            colors.control
        };
        let nvd = monitor.prefs.providers.enabled(Provider::Nvd);
        let feed_date = monitor
            .snapshot
            .as_ref()
            .filter(|_| nvd)
            .and_then(|s| s.updated)
            .map(|updated| {
                format!(
                    "Publicación NVD {}",
                    updated.with_timezone(&Local).format("%d/%m/%Y %H:%M")
                )
            });

        let content = if settings {
            settings_panel(monitor, self.startup_panel(&controls), colors, &controls)
        } else {
            advisories_panel(monitor, colors, &controls, self.copied_count)
        };

        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .text_color(colors.label)
            .when(!self.window_material, |root| root.bg(colors.window))
            .child(
                div()
                    .flex_shrink_0()
                    .px(px(HEADER_INSET))
                    .h(px(HEADER_HEIGHT))
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(chrome)
                    .border_b_1()
                    .border_color(colors.separator)
                    .child(colors.muted(format!(
                        "{selected} de {} productos seleccionados",
                        System::ALL.len()
                    )))
                    .when(self.navigation.is_none(), |header| {
                        header.child(
                            div()
                                .flex()
                                .gap_2()
                                .child(controls.button(
                                    Action::Panel(Panel::Advisories),
                                    "Avisos",
                                    80.,
                                    !settings,
                                    true,
                                ))
                                .child(controls.button(
                                    Action::Panel(Panel::Settings),
                                    "Configuración",
                                    124.,
                                    settings,
                                    true,
                                )),
                        )
                    }),
            )
            .child(content)
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .gap_4()
                    .items_center()
                    .justify_between()
                    .px_6()
                    .py_3()
                    .border_t_1()
                    .border_color(colors.separator)
                    .bg(chrome)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(if !monitor.failed_sources.is_empty() {
                                        colors.critical
                                    } else {
                                        colors.label
                                    })
                                    .child(status),
                            )
                            .when_some(feed_date, |footer, date| footer.child(colors.muted(date))),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .items_center()
                            .flex_shrink_0()
                            .when(nvd, |bar| {
                                bar.child(controls.button(
                                    Action::Feed,
                                    "NIST / NVD ↗",
                                    104.,
                                    false,
                                    true,
                                ))
                            })
                            .child(controls.button(
                                Action::Refresh,
                                if refreshing {
                                    "Consultando…"
                                } else {
                                    "Actualizar"
                                },
                                110.,
                                true,
                                !refreshing && !monitor.prefs.providers.is_empty(),
                            ))
                            .child(controls.button(Action::Quit, "Salir", 68., false, true)),
                    ),
            )
            .child(controls.commit())
    }
}

fn settings_panel(
    monitor: &Monitor,
    startup_panel: Div,
    colors: Palette,
    controls: &ControlFrame,
) -> Stateful<Div> {
    let providers = &monitor.prefs.providers;
    let sources = std::iter::once(controls.checkbox(
        Action::ToggleProvider(None),
        "Todas",
        providers.all_enabled(),
    ))
    .chain(Provider::ALL.into_iter().map(|provider| {
        controls.checkbox(
            Action::ToggleProvider(Some(provider)),
            provider.label(),
            providers.enabled(provider),
        )
    }));
    let systems = System::ALL.into_iter().map(|system| {
        controls.checkbox(
            Action::ToggleSystem(system),
            system.label(),
            monitor.prefs.systems.contains(&system),
        )
    });
    let severities = [SeverityFilter::All]
        .into_iter()
        .chain(SeverityFilter::LEVELS)
        .map(|severity| {
            controls
                .checkbox(
                    Action::ToggleSeverity(severity),
                    severity.label(),
                    monitor.prefs.severities.contains(severity),
                )
                .w(px(if severity == SeverityFilter::Pending {
                    202.
                } else {
                    84.
                }))
                .flex_shrink_0()
        });
    scroll_panel("settings-panel")
        .when_some(monitor.prefs_error.clone(), |panel, error| {
            panel.child(div().rounded_md().bg(colors.critical_fill).text_color(colors.critical)
                .text_sm().p_3().child(error))
        })
        .child(title("Período de publicación"))
        .child(colors.card().gap_1()
            .child(div().flex().items_center().gap_3().children(Period::ALL.into_iter().map(|period| controls.period(period, monitor.prefs.period))))
            .child(colors.muted("Incluye hoy. Al ampliar el período se descargan los avisos anteriores.")))
        .child(title("Fuentes oficiales"))
        .child(colors.card().gap_2()
            .child(div().grid().grid_cols(2).gap_x_6().gap_y_1().children(sources))
            .child(colors.muted(if providers.is_empty() {
                "Consultas en pausa. Selecciona una fuente para reanudarlas."
            } else {
                "Solo se consultan las fuentes marcadas. Un mismo CVE puede aparecer en varias."
            })))
        .child(title("Severidad"))
        .child(
            colors.card().gap_2()
                .child(div().flex().flex_wrap().gap_1().children(severities))
                .child(colors.muted("Puedes marcar varias severidades.")),
        )
        .child(startup_panel)
        .child(title("Productos de producción"))
        .child(colors.muted("Marca los sistemas operativos y componentes que quieres vigilar. Los cambios se guardan al instante."))
        .child(colors.card().child(div().grid().grid_cols(2).gap_x_6().gap_y_1().children(systems)))
        .child(colors.muted("El filtro abarca las versiones de cada producto. Consulta el aviso para verificar las versiones afectadas."))
}

fn advisory_severity(advisory: &Advisory) -> SeverityFilter {
    advisory
        .score
        .and_then(SeverityFilter::from_score)
        .unwrap_or(SeverityFilter::Pending)
}

fn new_cve_markdown<'a>(
    advisories: impl Iterator<Item = &'a Advisory>,
    history: Option<&History>,
) -> Option<(String, usize)> {
    let history = history?;
    let entries: Vec<_> = advisories
        .filter(|advisory| history.is_unread(&advisory.id))
        .map(|advisory| {
            // Keep feed text inside its field even when it contains Markdown or line breaks.
            let mut description = String::new();
            for word in advisory.summary.split_whitespace() {
                if !description.is_empty() {
                    description.push(' ');
                }
                for ch in word.chars() {
                    if r"\`*_[]<>~".contains(ch) {
                        description.push('\\');
                    }
                    description.push(ch);
                }
            }
            if description.is_empty() {
                description.push_str("Descripción no disponible");
            }
            let cvss = match advisory.score {
                Some(score) if advisory.cvss.is_empty() => format!("{score:.1}"),
                Some(score) => format!("{score:.1} (v{})", advisory.cvss),
                None => "No disponible".to_owned(),
            };
            let products = if advisory.systems.is_empty() {
                "Sin identificar".to_owned()
            } else {
                advisory.systems.iter().copied().map(System::label).collect::<Vec<_>>().join(", ")
            };
            format!(
                "- **CVE:** {}\n  - **Fecha de publicación:** {}\n  - **Severidad:** {}\n  - **Puntaje CVSS:** {cvss}\n  - **Productos afectados:** {products}\n  - **Descripción:** {}\n  - **URL:** <{}>",
                advisory.id,
                advisory.formatted_publication_date(),
                advisory_severity(advisory).label(),
                description,
                advisory.url()
            )
        })
        .collect();
    (!entries.is_empty()).then(|| (entries.join("\n"), entries.len()))
}

fn advisories_panel(
    monitor: &Monitor,
    colors: Palette,
    controls: &ControlFrame,
    copied_count: Option<usize>,
) -> Stateful<Div> {
    let count = monitor.matching().count();
    let title_text = match count {
        1 => "1 aviso".to_owned(),
        count => format!("{count} avisos"),
    };
    let unread = monitor.unread_count();
    let panel = scroll_panel("advisories-panel")
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(title(title_text))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(controls.button(
                            Action::CopyNewCves,
                            match copied_count {
                                Some(1) => "1 CVE copiado ✓".to_owned(),
                                Some(n) => format!("{n} CVE copiados ✓"),
                                None => "Copiar CVE nuevos".to_owned(),
                            },
                            174.,
                            false,
                            unread > 0,
                        ))
                        .when(unread > 0, |actions| {
                            actions.child(controls.button(
                                Action::MarkAdvisoriesRead,
                                "Marcar como vistos",
                                154.,
                                false,
                                true,
                            ))
                        }),
                ),
        )
        .child(colors.muted(format!(
            "Últimos {} días · {} · Nuevos primero, luego por gravedad y fecha",
            monitor.prefs.period.days(),
            monitor.prefs.severities.label(),
        )));
    if monitor.prefs.systems.is_empty() {
        return panel.child(
            colors
                .card()
                .gap_3()
                .items_start()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Selecciona tus productos de producción"),
                )
                .child(controls.button(
                    Action::OpenSettings,
                    "Abrir configuración",
                    148.,
                    true,
                    true,
                )),
        );
    }
    let panel = panel.when(monitor.outdated_severity_cache(), |panel| {
        panel.child(colors.muted("Actualiza el feed del NIST para obtener todas las severidades."))
    });
    if count == 0 {
        let message = if monitor.prefs.providers.is_empty() {
            "Selecciona una fuente oficial en Configuración para reanudar las consultas."
        } else if monitor.prefs.severities.is_empty() {
            "Marca al menos una severidad en Configuración."
        } else if monitor.snapshot.is_some() {
            "No hay avisos en los datos descargados para tu selección."
        } else if monitor.fetching {
            "Buscando avisos para tu selección…"
        } else {
            "Los avisos aparecerán cuando se complete la consulta a las fuentes."
        };
        return panel.child(colors.card().child(div().text_sm().child(message)));
    }
    panel.children(monitor.prioritized().map(|advisory| {
        let systems = advisory
            .systems
            .intersection(&monitor.prefs.systems)
            .copied()
            .map(System::label)
            .collect::<Vec<_>>()
            .join(" · ");
        advisory_card(
            advisory,
            systems,
            monitor.is_unread(advisory),
            colors,
            controls,
        )
    }))
}

fn advisory_card(
    advisory: &Advisory,
    systems: String,
    unread: bool,
    colors: Palette,
    controls: &ControlFrame,
) -> Div {
    let published = advisory.formatted_publication_date();
    let severity = advisory_severity(advisory);
    let badge_color = severity_badge_color(severity);
    let badge_label = match advisory.score {
        Some(score) => format!(
            "{} · {} · CVSS {}",
            severity.label(),
            format!("{score:.1}").replace('.', ","),
            advisory.cvss
        ),
        None => severity.label().to_owned(),
    };
    colors
        .card()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(controls.button(
                            Action::Advisory(advisory.url()),
                            format!("{} ↗", advisory.id),
                            172.,
                            false,
                            true,
                        ))
                        .when(unread, |row| {
                            row.child(
                                div()
                                    .rounded_md()
                                    .px_2()
                                    .py_1()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .bg(rgb(NEW_BADGE_COLOR))
                                    .text_color(white())
                                    .child(NEW_BADGE_TEXT),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .rounded_md()
                        .px_2()
                        .py_1()
                        .text_xs()
                        .bg(badge_color.map_or(colors.control, rgb))
                        .text_color(if badge_color.is_some() {
                            rgb(0xffffff)
                        } else {
                            colors.label
                        })
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(badge_label),
                ),
        )
        .child(colors.muted(format!(
            "{systems}  ·  {published}  ·  {}",
            advisory.origin.label()
        )))
        .when(!advisory.summary.is_empty(), |card| {
            card.child(
                div()
                    .text_sm()
                    .child(SharedString::from(advisory.summary.clone())),
            )
        })
}

fn scroll_panel(id: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_3()
        .p_6()
}

fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_2xl()
        .font_weight(FontWeight::BOLD)
        .child(text.into())
}

impl Palette {
    fn card(self) -> Div {
        div()
            .bg(Rgba {
                a: 0.68,
                ..self.control
            })
            .rounded(px(12.))
            .border_1()
            .border_color(self.separator)
            .p_4()
            .flex()
            .flex_col()
    }

    fn muted(self, text: impl Into<SharedString>) -> Div {
        div()
            .text_sm()
            .text_color(self.secondary)
            .child(text.into())
    }
}

#[cfg(test)]
mod copy_tests {
    use super::{Advisory, History, System, new_cve_markdown};
    use crate::feed::Origin;

    fn advisory(id: &str) -> Advisory {
        Advisory {
            id: id.into(),
            published: "2026-01-01T00:00:00".parse().unwrap(),
            score: Some(9.8),
            origin: Origin::Nvd,
            cvss: "3.1".into(),
            systems: [System::Ubuntu, System::Debian].into(),
            summary: "Ejemplo de aviso".into(),
        }
    }

    fn history(unread: &[&str]) -> History {
        serde_json::from_value(serde_json::json!({"seen": unread, "unread": unread})).unwrap()
    }

    #[test]
    fn copy_excludes_seen_and_hidden_advisories() {
        let mut alerts = history(&["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]);
        alerts.mark_read(["CVE-2026-1001"]);
        let matching = ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1004"].map(advisory);
        assert_eq!(
            new_cve_markdown(matching.iter(), Some(&alerts)),
            Some((
                format!(
                    "- **CVE:** CVE-2026-1002
  - **Fecha de publicación:** {}
  - **Severidad:** Crítica
  - **Puntaje CVSS:** 9.8 (v3.1)
  - **Productos afectados:** Ubuntu, Debian
  - **Descripción:** Ejemplo de aviso
  - **URL:** <https://nvd.nist.gov/vuln/detail/CVE-2026-1002>",
                    matching[1].formatted_publication_date()
                ),
                1
            ))
        );
        alerts.mark_read(["CVE-2026-1002"]);
        assert_eq!(new_cve_markdown(matching.iter(), Some(&alerts)), None);
        assert_eq!(new_cve_markdown(matching.iter(), None), None);
    }

    #[test]
    fn copy_includes_all_new_ids_in_display_order() {
        let ids: Vec<_> = (1000..1021)
            .rev()
            .map(|n| format!("CVE-2026-{n}"))
            .collect();
        let ids: Vec<_> = ids.iter().map(String::as_str).collect();
        let rows: Vec<_> = ids.iter().map(|id| advisory(id)).collect();
        let (text, count) = new_cve_markdown(rows.iter(), Some(&history(&ids))).unwrap();
        assert_eq!(count, 21);
        assert_eq!(
            text.lines()
                .filter_map(|line| line.strip_prefix("- **CVE:** "))
                .collect::<Vec<_>>(),
            ids
        );
    }

    #[test]
    fn copy_keeps_vendor_links_and_handles_missing_or_multiline_descriptions() {
        let mut red_hat = advisory("CVE-2026-1001");
        red_hat.origin = Origin::RedHat;
        red_hat.systems = [System::RedHat].into();
        red_hat.score = Some(8.5);
        red_hat.cvss.clear();
        red_hat.summary = "  Línea\ncon *texto* y <tags>".into();
        let mut oracle = advisory("CVE-2026-1002");
        oracle.origin = Origin::Oracle;
        oracle.published = "2026-03-17T00:00:00".parse().unwrap();
        oracle.summary.clear();
        oracle.score = None;
        oracle.systems.clear();
        let alerts = history(&[&red_hat.id, &oracle.id]);
        let (text, count) =
            new_cve_markdown([&red_hat, &oracle].into_iter(), Some(&alerts)).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            text,
            format!(
                r"- **CVE:** CVE-2026-1001
  - **Fecha de publicación:** {}
  - **Severidad:** Alta
  - **Puntaje CVSS:** 8.5
  - **Productos afectados:** Red Hat Enterprise Linux
  - **Descripción:** Línea con \*texto\* y \<tags\>
  - **URL:** <https://access.redhat.com/security/cve/CVE-2026-1001>
- **CVE:** CVE-2026-1002
  - **Fecha de publicación:** 17/03/2026
  - **Severidad:** Pendiente de evaluación
  - **Puntaje CVSS:** No disponible
  - **Productos afectados:** Sin identificar
  - **Descripción:** Descripción no disponible
  - **URL:** <https://linux.oracle.com/cve/CVE-2026-1002.html>",
                red_hat.formatted_publication_date()
            )
        );
    }

    #[test]
    fn empty_list_leaves_clipboard_untouched() {
        assert_eq!(
            new_cve_markdown(std::iter::empty(), Some(&history(&[]))),
            None
        );
    }
}
