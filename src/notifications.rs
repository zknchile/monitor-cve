use crate::{
    PanelRequest,
    catalog::{SeverityFilter, System},
    feed::Advisory,
};
use async_channel::Sender;
use block2::{DynBlock, RcBlock};
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNNotificationSound, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

define_class!(
    // SAFETY: NSObject permits subclassing. The delegate shares only a thread-safe sender.
    #[unsafe(super = NSObject)]
    #[name = "MonitorCVENotificationDelegate"]
    #[thread_kind = AnyThread]
    #[ivars = Sender<PanelRequest>]
    struct NotificationDelegate;

    unsafe impl NSObjectProtocol for NotificationDelegate {}

    unsafe impl UNUserNotificationCenterDelegate for NotificationDelegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            completion: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            completion.call((
                UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List
                    | UNNotificationPresentationOptions::Sound,
            ));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            _response: &UNNotificationResponse,
            completion: &DynBlock<dyn Fn()>,
        ) {
            let _ = self.ivars().try_send(PanelRequest::Advisories);
            completion.call(());
        }
    }
);

pub struct Notifications {
    center: Retained<UNUserNotificationCenter>,
    _delegate: Retained<NotificationDelegate>,
    permission: Arc<Mutex<PendingPermission>>,
}

#[derive(Default)]
struct PendingPermission {
    requesting: bool,
    messages: Vec<Message>,
}

impl Notifications {
    pub fn new(open_panel: Sender<PanelRequest>) -> Option<Self> {
        // UserNotifications needs a bundle identifier. The raw cargo binary has none.
        NSBundle::mainBundle().bundleIdentifier()?;
        let center = UNUserNotificationCenter::currentNotificationCenter();
        let delegate = NotificationDelegate::alloc().set_ivars(open_panel);
        // SAFETY: NSObject's initializer is valid on the allocated delegate.
        let delegate: Retained<NotificationDelegate> = unsafe { msg_send![super(delegate), init] };
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        Some(Self {
            center,
            _delegate: delegate,
            permission: Arc::default(),
        })
    }

    pub fn request_permission(&self) {
        self.authorize(None);
    }

    pub fn publish(&self, advisories: &[&Advisory], selected: &BTreeSet<System>) {
        let Some(first) = advisories.first() else {
            return;
        };
        let message = if advisories.len() == 1 {
            let systems = first
                .systems
                .intersection(selected)
                .copied()
                .map(System::label)
                .collect::<Vec<_>>()
                .join(", ");
            let Some(score) = first.score else { return };
            let score = format!("{score:.1}").replace('.', ",");
            Message {
                id: first.id.clone(),
                title: format!("Nuevo aviso crítico · {}", first.id),
                body: format!("CVSS {score} · {systems}"),
            }
        } else {
            let ids = advisories
                .iter()
                .take(3)
                .map(|advisory| advisory.id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let rest = advisories.len() - advisories.len().min(3);
            Message {
                id: first.id.clone(),
                title: format!("{} nuevos avisos críticos", advisories.len()),
                body: if rest == 0 {
                    ids
                } else {
                    format!("{ids} y {rest} más")
                },
            }
        };
        self.authorize(Some(message));
    }

    fn authorize(&self, message: Option<Message>) {
        let mut pending = self.permission.lock().unwrap();
        pending.messages.extend(message);
        if pending.requesting {
            return;
        }
        pending.requesting = true;
        drop(pending);

        let permission = Arc::clone(&self.permission);
        let completion = RcBlock::new(move |granted: Bool, error: *mut NSError| {
            let messages = std::mem::take(&mut *permission.lock().unwrap()).messages;
            log_error(error);
            if granted.as_bool() {
                for message in messages {
                    message.deliver();
                }
            }
        });
        self.center
            .requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
                &completion,
            );
    }
}

struct Message {
    id: String,
    title: String,
    body: String,
}

impl Message {
    fn deliver(&self) {
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(&self.title));
        content.setBody(&NSString::from_str(&self.body));
        content.setSound(Some(&UNNotificationSound::defaultSound()));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(&self.id),
            &content,
            None,
        );
        let completion = RcBlock::new(log_error);
        UNUserNotificationCenter::currentNotificationCenter()
            .addNotificationRequest_withCompletionHandler(&request, Some(&completion));
    }
}

fn log_error(error: *mut NSError) {
    // SAFETY: The system passes a null pointer or a live NSError during the callback.
    if let Some(error) = unsafe { error.as_ref() } {
        eprintln!("No se pudo activar o entregar la notificación de macOS: {error}");
    }
}

// Record all critical IDs already observed, including those outside the selection.
// A missing set establishes the baseline from the first available snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "StoredHistory")]
pub struct History {
    seen: BTreeSet<String>,
    unread: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredHistory {
    Current {
        seen: BTreeSet<String>,
        unread: BTreeSet<String>,
    },
    Legacy(BTreeSet<String>),
}

impl From<StoredHistory> for History {
    fn from(history: StoredHistory) -> Self {
        match history {
            StoredHistory::Current { seen, unread } => Self { seen, unread },
            StoredHistory::Legacy(seen) => Self {
                seen,
                unread: BTreeSet::new(),
            },
        }
    }
}

impl History {
    pub fn observe<'a>(
        previous: Option<&Self>,
        advisories: &'a [Advisory],
        selected: &BTreeSet<System>,
    ) -> (Self, Vec<&'a Advisory>) {
        let (seen, new) = discover(previous.map(|history| &history.seen), advisories, selected);
        let mut unread = previous
            .map(|history| history.unread.clone())
            .unwrap_or_default();
        unread.extend(new.iter().map(|advisory| advisory.id.clone()));
        (Self { seen, unread }, new)
    }

    pub fn is_unread(&self, id: &str) -> bool {
        self.unread.contains(id)
    }

    pub fn mark_read<'a>(&mut self, ids: impl IntoIterator<Item = &'a str>) {
        for id in ids {
            self.unread.remove(id);
        }
    }
}

fn discover<'a>(
    seen: Option<&BTreeSet<String>>,
    advisories: &'a [Advisory],
    selected: &BTreeSet<System>,
) -> (BTreeSet<String>, Vec<&'a Advisory>) {
    // Extending the display window must not turn historical CVEs into new alerts.
    let recent = crate::catalog::Period::Eight.start(chrono::Local::now().date_naive());
    let mut next = seen.cloned().unwrap_or_default();
    let mut new = Vec::new();
    for advisory in advisories.iter().filter(|advisory| {
        advisory
            .score
            .is_some_and(|score| SeverityFilter::Critical.matches(score))
    }) {
        if next.insert(advisory.id.clone())
            && seen.is_some()
            && advisory.publication_date() >= recent
            && !advisory.systems.is_disjoint(selected)
        {
            new.push(advisory);
        }
    }
    (next, new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;

    fn advisory(number: u32, system: System) -> Advisory {
        Advisory {
            id: format!("CVE-2099-{number}"),
            published: "2099-01-01T10:00:00".parse().unwrap(),
            score: Some(9.8),
            origin: crate::feed::Origin::Nvd,
            cvss: "3.1".into(),
            systems: BTreeSet::from([system]),
            summary: String::new(),
        }
    }

    #[test]
    fn historical_critical_cves_are_seen_without_alerts() {
        let selected = BTreeSet::from([System::Ubuntu]);
        let mut old = advisory(1234, System::Ubuntu);
        old.published = chrono::Utc::now().naive_utc() - chrono::Duration::days(12);
        let snapshot = [old];
        let (seen, new) = discover(Some(&BTreeSet::new()), &snapshot, &selected);
        assert!(new.is_empty());
        assert!(seen.contains(&snapshot[0].id));
    }

    #[test]
    fn first_feed_establishes_baseline_without_alerting() {
        let selected = BTreeSet::from([System::Ubuntu]);
        let snapshot = [
            advisory(1001, System::Ubuntu),
            advisory(1002, System::MacOs),
        ];
        let (seen, new) = discover(None, &snapshot, &selected);
        assert_eq!(seen.len(), 2);
        assert!(new.is_empty());
    }

    #[test]
    fn alerts_only_for_new_selected_advisories_and_remembers_across_restarts() {
        let selected = BTreeSet::from([System::Ubuntu]);
        let baseline = [advisory(1001, System::Ubuntu)];
        let (seen, _) = discover(None, &baseline, &selected);
        let already_seen = advisory(1001, System::Ubuntu);
        let matching = advisory(1002, System::Ubuntu);
        let other = advisory(1003, System::MacOs);
        let high = Advisory {
            score: Some(8.9),
            ..advisory(1004, System::Ubuntu)
        };
        let update = [already_seen, matching.clone(), other, matching, high];

        let (seen, new) = discover(Some(&seen), &update, &selected);
        assert_eq!(
            new.iter()
                .map(|advisory| advisory.id.as_str())
                .collect::<Vec<_>>(),
            ["CVE-2099-1002"]
        );
        assert!(!seen.contains("CVE-2099-1004"));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seen-critical.json");
        store::write(&path, &seen).unwrap();
        let restarted = store::read(&path).unwrap();
        let all = BTreeSet::from([System::Ubuntu, System::MacOs]);
        let (seen_again, replay) = discover(restarted.as_ref(), &update, &all);
        assert_eq!(seen, seen_again);
        assert!(replay.is_empty());
    }

    #[test]
    fn upgrades_old_history_and_keeps_new_highlights_until_marked_read() {
        let legacy: History = serde_json::from_str(r#"["CVE-2099-1001"]"#).unwrap();
        let selected = BTreeSet::from([System::Ubuntu]);
        let snapshot = [
            advisory(1001, System::Ubuntu),
            advisory(1002, System::Ubuntu),
            advisory(1003, System::MacOs),
        ];
        let (history, new) = History::observe(Some(&legacy), &snapshot, &selected);
        assert_eq!(new.len(), 1);
        assert!(!history.is_unread("CVE-2099-1001"));
        assert!(history.is_unread("CVE-2099-1002"));
        assert!(!history.is_unread("CVE-2099-1003"));

        let saved = serde_json::to_vec(&history).unwrap();
        let restarted = serde_json::from_slice(&saved).unwrap();
        let (mut history, new) = History::observe(Some(&restarted), &snapshot, &selected);
        assert!(new.is_empty());
        assert!(history.is_unread("CVE-2099-1002"));

        history.mark_read(["CVE-2099-1002"]);
        let (history, new) = History::observe(Some(&history), &snapshot, &selected);
        assert!(new.is_empty());
        assert!(!history.is_unread("CVE-2099-1002"));
    }
}
