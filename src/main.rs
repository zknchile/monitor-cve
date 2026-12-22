mod apple;
mod catalog;
mod distributions;
mod feed;
mod mac_appearance;
mod mac_controls;
mod microsoft;
mod notifications;
mod startup;
mod store;
mod tray;
mod tray_preview;
mod ui;
mod vendors;

use anyhow::Result;
use catalog::{Period, Preferences, Provider, SeverityFilter, System};
use chrono::{DateTime, Local, Utc};
use feed::{Advisory, Snapshot, Source};
use gpui::{
    App, AppContext, Application, Bounds, Global, TitlebarOptions, WindowBackgroundAppearance,
    WindowBounds, WindowHandle, WindowOptions, px, size,
};
use notifications::{History, Notifications};
use std::{path::PathBuf, sync::Arc};
use tray::{PULSE_FRAME_DELAY, PULSE_FRAMES, Tray, TrayClick};
use tray_preview::{MAX_ROWS, Preview, PreviewRow};
use ui::Dashboard;

#[derive(PartialEq, Eq)]
enum PanelRequest {
    Open,
    Advisories,
    ExpandPreview,
    TrayClick(TrayClick),
    TrayOptions,
    Quit,
}

struct Monitor {
    dir: PathBuf,
    prefs: Preferences,
    snapshot: Option<Arc<Snapshot>>,
    source: Arc<Source>,
    tray: Option<Tray>,
    notifications: Option<Notifications>,
    history: Option<History>,
    history_save_failed: bool,
    window: Option<WindowHandle<Dashboard>>,
    checked: Option<DateTime<Utc>>,
    fetching: bool,
    failed_sources: Vec<(Provider, &'static str)>,
    prefs_error: Option<String>,
}

impl Global for Monitor {}

impl Monitor {
    fn load(tray: Option<Tray>, notifications: Option<Notifications>) -> Result<Self> {
        let dir = store::data_dir()?;
        let (prefs, prefs_error) = match store::read(&dir.join("settings.json")) {
            Ok(prefs) => (prefs.unwrap_or_default(), None),
            Err(error) => {
                eprintln!("{error:#}");
                (
                    Preferences::default(),
                    Some("No se pudo leer la selección guardada.".into()),
                )
            }
        };
        let mut snapshot: Option<Snapshot> = match store::read(&dir.join("recent.json")) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                eprintln!("{error:#}");
                None
            }
        };
        if let Some(cache) = &mut snapshot {
            cache.rebuild(&prefs.providers);
        }
        let history = match store::read(&dir.join("seen-critical.json")) {
            Ok(seen) => seen,
            Err(error) => {
                eprintln!("{error:#}");
                None
            }
        };
        let mut monitor = Self {
            dir,
            source: Arc::new(Source::new(prefs.providers.clone())),
            prefs,
            snapshot: snapshot.map(Arc::new),
            tray,
            notifications,
            history,
            history_save_failed: false,
            window: None,
            checked: None,
            fetching: false,
            failed_sources: Vec::new(),
            prefs_error,
        };
        if monitor.history.is_none() {
            monitor.check_notifications();
        }
        Ok(monitor)
    }

    fn check_notifications(&mut self) -> bool {
        let Some(snapshot) = &self.snapshot else {
            return false;
        };
        let (history, new) = History::observe(
            self.history.as_ref(),
            &snapshot.advisories,
            &self.prefs.systems,
        );
        if self.history.as_ref() == Some(&history) {
            return false;
        }
        match store::write(&self.dir.join("seen-critical.json"), &history) {
            Ok(()) => {
                self.history = Some(history);
                self.history_save_failed = false;
                if let Some(notifications) = &self.notifications {
                    notifications.publish(&new, &self.prefs.systems);
                }
                new.iter()
                    .any(|advisory| self.prefs.severities.matches(advisory.score))
            }
            Err(error) => {
                eprintln!("No se pudo guardar el historial de notificaciones: {error:#}");
                false
            }
        }
    }

    fn matching(&self) -> impl Iterator<Item = &Advisory> {
        let today = Local::now().date_naive();
        let dates = self.prefs.period.start(today)..=today;
        self.snapshot
            .iter()
            .flat_map(|snapshot| &snapshot.advisories)
            .filter(move |advisory| {
                self.prefs.severities.matches(advisory.score)
                    && !advisory.systems.is_disjoint(&self.prefs.systems)
                    && dates.contains(&advisory.publication_date())
            })
    }

    fn outdated_severity_cache(&self) -> bool {
        self.prefs.providers.enabled(Provider::Nvd)
            && self.prefs.severities.includes_noncritical()
            && self.snapshot.as_ref().is_some_and(|snapshot| {
                snapshot.updated.is_some() && snapshot.reusable_sha().is_none()
            })
    }

    fn is_unread(&self, advisory: &Advisory) -> bool {
        self.history
            .as_ref()
            .is_some_and(|history| history.is_unread(&advisory.id))
    }

    fn unread_count(&self) -> usize {
        self.matching()
            .filter(|advisory| self.is_unread(advisory))
            .count()
    }

    fn prioritized(&self) -> impl Iterator<Item = &Advisory> {
        self.matching()
            .filter(|advisory| self.is_unread(advisory))
            .chain(self.matching().filter(|advisory| !self.is_unread(advisory)))
    }

    fn update_tray(&self) {
        if let Some(tray) = &self.tray {
            let count = (!self.prefs.systems.is_empty() && self.snapshot.is_some())
                .then(|| self.matching().count());
            let message = match count {
                Some(count) => format!(
                    "Monitor CVE · {count} avisos · {}",
                    self.prefs.severities.label()
                ),
                None if self.prefs.systems.is_empty() => {
                    "Monitor CVE · Selecciona tus productos".into()
                }
                None => "Monitor CVE · Sin datos".into(),
            };
            let unread = self.unread_count();
            let message = match unread {
                0 => message,
                1 => format!("{message} · 1 nuevo"),
                count => format!("{message} · {count} nuevos"),
            };
            let status = if !self.failed_sources.is_empty() {
                format!("{message} · {}", self.status())
            } else {
                message
            };
            tray.update(unread, &status);
            tray.update_visible_preview(|| self.preview());
        }
    }

    fn preview(&self) -> Preview {
        let configured = !self.prefs.systems.is_empty();
        let total = self.matching().count();
        let title = match (configured && self.snapshot.is_some(), total) {
            (false, _) => "Avisos".into(),
            (true, 1) => format!("1 aviso · {}", self.prefs.severities.label()),
            (true, count) => format!("{count} avisos · {}", self.prefs.severities.label()),
        };
        let empty_message = if self.prefs.providers.is_empty() {
            Some("Selecciona una fuente oficial en Configuración.")
        } else if !configured {
            Some("Selecciona tus productos de producción para ver sus avisos.")
        } else if self.prefs.severities.is_empty() {
            Some("Marca al menos una severidad en Configuración.")
        } else if self.snapshot.is_none() {
            Some("Los avisos aparecerán tras consultar las fuentes seleccionadas.")
        } else if total == 0 && self.outdated_severity_cache() {
            Some("Actualiza el feed del NIST para cargar las severidades seleccionadas.")
        } else if total == 0 {
            Some("El feed reciente no tiene avisos para tu selección.")
        } else {
            None
        };
        let rows = self
            .prioritized()
            .take(MAX_ROWS)
            .map(|advisory| {
                let headline = match advisory.score {
                    Some(score) => format!(
                        "{} · CVSS {}",
                        advisory.id,
                        format!("{score:.1}").replace('.', ",")
                    ),
                    None => format!("{} · {}", advisory.id, SeverityFilter::Pending.label()),
                };
                let systems = advisory
                    .systems
                    .intersection(&self.prefs.systems)
                    .copied()
                    .map(System::label)
                    .collect::<Vec<_>>()
                    .join(" · ");
                let summary = if advisory.summary.trim().is_empty() {
                    "Descripción disponible en la ficha oficial.".into()
                } else {
                    advisory
                        .summary
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                PreviewRow {
                    headline,
                    severity: advisory.score.and_then(SeverityFilter::from_score),
                    published: advisory.formatted_publication_date(),
                    systems,
                    summary,
                    unread: self.is_unread(advisory),
                }
            })
            .collect();
        Preview {
            title,
            status: if self.outdated_severity_cache() && total > 0 {
                "Resultados parciales hasta actualizar el feed del NIST.".into()
            } else {
                self.status()
            },
            rows,
            empty_message,
            total,
            configured,
        }
    }

    fn status(&self) -> String {
        if self.prefs.providers.is_empty() {
            return "Consultas en pausa · Sin fuentes seleccionadas".into();
        }
        if self.history_save_failed {
            return "No se pudo guardar cuáles avisos viste.".into();
        }
        if self.fetching {
            return format!("Consultando los últimos {} días…", self.prefs.period.days());
        }
        if !self.failed_sources.is_empty() {
            return format!(
                "Sin actualizar · {}",
                self.failed_sources
                    .iter()
                    .map(|(_, name)| *name)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        self.checked.map_or_else(
            || {
                format!(
                    "Consulta automática cada {} minutos",
                    feed::INTERVAL_MINUTES
                )
            },
            |time| {
                format!(
                    "Última consulta {}",
                    time.with_timezone(&Local).format("%d/%m %H:%M")
                )
            },
        )
    }
}

fn mark_visible_advisories_read(cx: &mut App) {
    let monitor = cx.global_mut::<Monitor>();
    let Some(mut history) = monitor.history.clone() else {
        return;
    };
    history.mark_read(monitor.matching().map(|advisory| advisory.id.as_str()));
    match store::write(&monitor.dir.join("seen-critical.json"), &history) {
        Ok(()) => {
            monitor.history = Some(history);
            monitor.history_save_failed = false;
            monitor.update_tray();
        }
        Err(error) => {
            eprintln!("No se pudieron marcar los avisos como vistos: {error:#}");
            monitor.history_save_failed = true;
        }
    }
    cx.refresh_windows();
}

fn toggle_provider(provider: Option<Provider>, cx: &mut App) {
    let mut prefs = cx.global::<Monitor>().prefs.clone();
    prefs.providers.toggle(provider);
    save_preferences(prefs, cx);
}

fn toggle_system(system: System, cx: &mut App) {
    let mut prefs = cx.global::<Monitor>().prefs.clone();
    if !prefs.systems.remove(&system) {
        prefs.systems.insert(system);
    }
    save_preferences(prefs, cx);
}

fn set_period(period: Period, cx: &mut App) {
    let mut prefs = cx.global::<Monitor>().prefs.clone();
    let previous = prefs.period;
    if previous == period {
        return;
    }
    prefs.period = period;
    save_preferences(prefs, cx);
    if period.days() > previous.days() && cx.global::<Monitor>().prefs.period == period {
        refresh(cx);
    }
}

fn toggle_severity(severity: SeverityFilter, cx: &mut App) {
    let mut prefs = cx.global::<Monitor>().prefs.clone();
    prefs.severities.toggle(severity);
    save_preferences(prefs, cx);
}

fn save_preferences(prefs: Preferences, cx: &mut App) {
    let mut added = false;
    let monitor = cx.global_mut::<Monitor>();
    match store::write(&monitor.dir.join("settings.json"), &prefs) {
        Ok(()) => {
            if monitor.prefs.systems.is_empty()
                && !prefs.systems.is_empty()
                && let Some(notifications) = &monitor.notifications
            {
                notifications.request_permission();
            }
            if monitor.prefs.providers != prefs.providers {
                added = prefs.providers.adds_to(&monitor.prefs.providers);
                monitor.source.set_providers(&prefs.providers);
                monitor
                    .failed_sources
                    .retain(|(id, _)| prefs.providers.enabled(*id));
                if let Some(snapshot) = &mut monitor.snapshot {
                    Arc::make_mut(snapshot).rebuild(&prefs.providers);
                }
            }
            monitor.prefs = prefs;
            monitor.prefs_error = None;
        }
        Err(error) => {
            eprintln!("{error:#}");
            monitor.prefs_error = Some("No se pudo guardar el cambio. Inténtalo de nuevo.".into());
        }
    }
    monitor.update_tray();
    cx.refresh_windows();
    if added {
        refresh(cx);
    }
}

fn refresh(cx: &mut App) {
    let monitor = cx.global_mut::<Monitor>();
    if monitor.fetching || monitor.prefs.providers.is_empty() {
        return;
    }
    monitor.fetching = true;
    let period = monitor.prefs.period;
    let providers = monitor.prefs.providers.clone();
    let requested = providers.clone();
    let source = Arc::clone(&monitor.source);
    let cache = monitor.snapshot.clone().unwrap_or_default();
    let path = monitor.dir.join("recent.json");
    monitor.update_tray();
    cx.refresh_windows();

    let worker = cx.background_spawn(async move {
        let (snapshot, failed) = source.refresh(&cache, period, &requested);
        if let Some(data) = &snapshot
            && let Err(error) = store::write(&path, data)
        {
            eprintln!("No se pudo guardar la copia local: {error:#}");
        }
        (snapshot, failed)
    });

    cx.spawn(async move |cx| {
        let (snapshot, failed) = worker.await;
        let pulse = cx.update(|cx| {
            let monitor = cx.global_mut::<Monitor>();
            monitor.fetching = false;
            let active = &monitor.prefs.providers;
            let changed = active != &providers;
            let extend = monitor.prefs.period.days() > period.days() || active.adds_to(&providers);
            monitor.failed_sources = failed
                .into_iter()
                .filter(|(id, _)| active.enabled(*id))
                .collect();
            let pulse = if let Some(mut snapshot) = snapshot
                && !active.is_empty()
            {
                if changed {
                    snapshot.rebuild(active);
                }
                monitor.snapshot = Some(Arc::new(snapshot));
                monitor.checked = Some(Utc::now());
                monitor.check_notifications()
            } else {
                false
            };
            monitor.update_tray();
            cx.refresh_windows();
            if extend {
                refresh(cx);
            }
            pulse
        });
        if matches!(pulse, Ok(true)) {
            for frame in PULSE_FRAMES {
                cx.background_executor().timer(PULSE_FRAME_DELAY).await;
                let moved = cx.update(|cx| {
                    cx.global::<Monitor>()
                        .tray
                        .as_ref()
                        .is_some_and(|tray| tray.show_pulse_frame(frame))
                });
                if !matches!(moved, Ok(true)) {
                    break;
                }
            }
        }
    })
    .detach();
}

fn show_dashboard(cx: &mut App, request: PanelRequest) {
    let Some(monitor) = cx.try_global::<Monitor>() else {
        return;
    };
    if let Some(tray) = &monitor.tray {
        tray.close_preview();
    }
    let settings = request != PanelRequest::Advisories && monitor.prefs.systems.is_empty();
    let advisories = request == PanelRequest::Advisories
        || (request == PanelRequest::ExpandPreview && !settings);
    if let Some(handle) = monitor.window
        && handle
            .update(cx, |view, window, cx| {
                if advisories {
                    view.show_advisories(cx);
                }
                window.activate_window();
            })
            .is_ok()
    {
        cx.activate(true);
        return;
    }
    let bounds = Bounds::centered(None, size(px(780.), px(620.)), cx);
    let window = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(630.), px(480.))),
            window_background: WindowBackgroundAppearance::Transparent,
            titlebar: Some(TitlebarOptions {
                title: Some("Monitor CVE".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        |window, cx| cx.new(|cx| Dashboard::new(settings, window, cx)),
    );
    match window {
        Ok(handle) => {
            cx.global_mut::<Monitor>().window = Some(handle);
            cx.activate(true);
        }
        Err(error) => eprintln!("No se pudo abrir el panel: {error:#}"),
    }
}

fn toggle_preview(cx: &mut App) {
    if let Some(monitor) = cx.try_global::<Monitor>()
        && let Some(tray) = &monitor.tray
    {
        tray.toggle_preview(&monitor.preview());
    }
}

fn main() {
    let app = Application::new();
    app.on_reopen(|cx| show_dashboard(cx, PanelRequest::Open));
    app.run(|cx| {
        let (send, clicks) = async_channel::unbounded();
        let tray = match Tray::new(send.clone()) {
            Ok(tray) => Some(tray),
            Err(error) => {
                eprintln!("{error:#}");
                None
            }
        };
        let monitor = match Monitor::load(tray, Notifications::new(send)) {
            Ok(monitor) => monitor,
            Err(error) => {
                eprintln!("{error:#}");
                cx.quit();
                return;
            }
        };
        let show = monitor.prefs.systems.is_empty() || monitor.tray.is_none();
        if !monitor.prefs.systems.is_empty()
            && let Some(notifications) = &monitor.notifications
        {
            notifications.request_permission();
        }
        monitor.update_tray();
        cx.set_global(monitor);
        if show {
            show_dashboard(cx, PanelRequest::Open);
        }
        refresh(cx);

        cx.spawn(async move |cx| {
            let mut pending_click = None;
            while let Ok(request) = clicks.recv().await {
                drop(pending_click.take());
                let result = match request {
                    PanelRequest::TrayClick(TrayClick::Single) => {
                        let delay = tray::double_click_interval();
                        pending_click = Some(cx.spawn(async move |cx| {
                            // Wait for AppKit's double-click window without flashing the preview.
                            cx.background_executor().timer(delay).await;
                            let _ = cx.update(toggle_preview);
                        }));
                        Ok(())
                    }
                    PanelRequest::TrayClick(TrayClick::Immediate) => cx.update(toggle_preview),
                    PanelRequest::TrayClick(TrayClick::Double) => {
                        cx.update(|cx| show_dashboard(cx, PanelRequest::ExpandPreview))
                    }
                    PanelRequest::TrayOptions => cx
                        .update(|cx| cx.global::<Monitor>().tray.as_ref().map(Tray::options))
                        .map(|options| {
                            if let Some(options) = options {
                                options.show();
                            }
                        }),
                    PanelRequest::Quit => cx.update(|cx| cx.quit()),
                    request => cx.update(|cx| show_dashboard(cx, request)),
                };
                if result.is_err() {
                    break;
                }
            }
        })
        .detach();

        cx.spawn(async move |cx| {
            loop {
                cx.background_executor().timer(feed::INTERVAL).await;
                if cx.update(refresh).is_err() {
                    break;
                }
            }
        })
        .detach();
    });
}
