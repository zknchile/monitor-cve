use crate::{
    catalog::{Period, Provider, SeverityFilter, System},
    mac_appearance::{Panel, appkit_view},
};
use async_channel::Sender;
use gpui::{Bounds, Canvas, Pixels, Styled, canvas, point, px};
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, available, define_class, msg_send,
    rc::Retained, runtime::NSObject, sel,
};
use objc2_app_kit::{
    NSBezelStyle, NSButton, NSButtonType, NSControlStateValueOff, NSControlStateValueOn,
    NSTintProminence, NSView,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use std::{cell::RefCell, collections::HashMap, rc::Rc};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Action {
    Panel(Panel),
    OpenSettings,
    Refresh,
    Feed,
    Quit,
    MarkAdvisoriesRead,
    ManageLogin,
    ToggleLogin,
    ToggleProvider(Option<Provider>),
    ToggleSystem(System),
    ToggleSeverity(SeverityFilter),
    SetPeriod(Period),
    Advisory(String),
    CopyNewCves,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Push { primary: bool },
    Check { checked: bool },
    Radio { checked: bool },
}

#[derive(Clone, PartialEq, Eq)]
struct Appearance {
    title: String,
    style: Style,
    enabled: bool,
}

struct Placement {
    action: Action,
    appearance: Appearance,
    bounds: Bounds<Pixels>,
    clip: Bounds<Pixels>,
}

/// AppKit draws the controls while GPUI positions and clips them with the surrounding content.
pub struct Controls {
    sender: Sender<Action>,
    buttons: Rc<RefCell<HashMap<Action, MountedButton>>>,
}

impl Controls {
    pub fn new(sender: Sender<Action>) -> Self {
        Self {
            sender,
            buttons: Rc::default(),
        }
    }

    pub fn frame(&self) -> ControlFrame {
        ControlFrame {
            placements: Rc::default(),
            buttons: self.buttons.clone(),
            sender: self.sender.clone(),
        }
    }
}

pub struct ControlFrame {
    placements: Rc<RefCell<Vec<Placement>>>,
    buttons: Rc<RefCell<HashMap<Action, MountedButton>>>,
    sender: Sender<Action>,
}

impl ControlFrame {
    pub fn button(
        &self,
        action: Action,
        title: impl Into<String>,
        width: f32,
        primary: bool,
        enabled: bool,
    ) -> Canvas<()> {
        self.place(action, title.into(), Style::Push { primary }, enabled)
            .w(px(width))
            .h(px(32.))
            .flex_shrink_0()
    }

    pub fn checkbox(&self, action: Action, title: &str, checked: bool) -> Canvas<()> {
        self.place(action, title.into(), Style::Check { checked }, true)
            .w_full()
            .h(px(30.))
    }

    pub fn period(&self, period: Period, selected: Period) -> Canvas<()> {
        self.place(
            Action::SetPeriod(period),
            format!("{} días", period.days()),
            Style::Radio {
                checked: period == selected,
            },
            true,
        )
        .w(px(98.))
        .h(px(30.))
    }

    fn place(&self, action: Action, title: String, style: Style, enabled: bool) -> Canvas<()> {
        let placements = self.placements.clone();
        canvas(
            |_, _, _| {},
            move |bounds, (), window, _| {
                let mask = window.content_mask().bounds;
                if bounds.intersects(&mask) {
                    placements.borrow_mut().push(Placement {
                        action,
                        appearance: Appearance {
                            title,
                            style,
                            enabled,
                        },
                        bounds,
                        clip: bounds.intersect(&mask),
                    });
                }
            },
        )
    }

    /// Paint this after all placeholders to update the native view tree as a single batch.
    pub fn commit(self) -> Canvas<()> {
        canvas(
            |_, _, _| {},
            move |_, (), window, cx| {
                let placements = std::mem::take(&mut *self.placements.borrow_mut());
                window.defer(cx, move |window, _| {
                    let (Some(host), Some(mtm)) = (appkit_view(window), MainThreadMarker::new())
                    else {
                        return;
                    };
                    let mut mounted = self.buttons.borrow_mut();
                    let mut previous = std::mem::take(&mut *mounted);
                    for item in placements {
                        let mut button = previous.remove(&item.action).unwrap_or_else(|| {
                            MountedButton::new(mtm, host, self.sender.clone(), item.action.clone())
                        });
                        button.update(host, item.appearance, item.bounds, item.clip);
                        mounted.insert(item.action, button);
                    }
                });
            },
        )
        .absolute()
        .size_0()
    }
}

struct ButtonEvent {
    sender: Sender<Action>,
    action: Action,
}

define_class!(
    // SAFETY: NSObject allows subclassing, and AppKit calls this target on the main thread.
    #[unsafe(super = NSObject)]
    #[name = "MonitorCVEDashboardButtonTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ButtonEvent]
    struct ButtonTarget;

    impl ButtonTarget {
        #[unsafe(method(activateMonitorButton:))]
        fn activate(&self, _sender: &NSButton) {
            let event = self.ivars();
            let _ = event.sender.try_send(event.action.clone());
        }
    }
);

struct MountedButton {
    clip_view: Retained<NSView>,
    button: Retained<NSButton>,
    _target: Retained<ButtonTarget>,
    appearance: Option<Appearance>,
}

impl MountedButton {
    fn new(mtm: MainThreadMarker, host: &NSView, sender: Sender<Action>, action: Action) -> Self {
        let target = ButtonTarget::alloc(mtm).set_ivars(ButtonEvent { sender, action });
        // SAFETY: NSObject's initializer is valid on the allocated target.
        let target: Retained<ButtonTarget> = unsafe { msg_send![super(target), init] };
        let button = NSButton::new(mtm);
        // SAFETY: This selector has the one-button action signature and the target is retained.
        unsafe {
            button.setTarget(Some(&target));
            button.setAction(Some(sel!(activateMonitorButton:)));
        }
        let clip_view = NSView::new(mtm);
        if available!(macos = 14.0) {
            clip_view.setClipsToBounds(true);
        }
        clip_view.addSubview(&button);
        host.addSubview(&clip_view);
        Self {
            clip_view,
            button,
            _target: target,
            appearance: None,
        }
    }

    fn update(
        &mut self,
        host: &NSView,
        appearance: Appearance,
        bounds: Bounds<Pixels>,
        clip: Bounds<Pixels>,
    ) {
        let wrapper = native_rect(host, clip);
        if self.clip_view.frame() != wrapper {
            self.clip_view.setFrame(wrapper);
        }
        let local_bounds = Bounds::new(
            point(
                bounds.origin.x - clip.origin.x,
                bounds.origin.y - clip.origin.y,
            ),
            bounds.size,
        );
        let button_frame = native_rect(&self.clip_view, local_bounds);
        if self.button.frame() != button_frame {
            self.button.setFrame(button_frame);
        }

        if let Style::Check { checked } | Style::Radio { checked } = appearance.style {
            let state = if checked {
                NSControlStateValueOn
            } else {
                NSControlStateValueOff
            };
            if self.appearance.is_none() {
                self.button
                    .setButtonType(if matches!(appearance.style, Style::Radio { .. }) {
                        NSButtonType::Radio
                    } else {
                        NSButtonType::Switch
                    });
            }
            if self.button.state() != state {
                self.button.setState(state);
            }
        }
        if self.appearance.as_ref() == Some(&appearance) {
            return;
        }
        self.button.setTitle(&NSString::from_str(&appearance.title));
        self.button.setEnabled(appearance.enabled);
        match appearance.style {
            Style::Check { .. } | Style::Radio { .. } => {}
            Style::Push { primary } => {
                self.button.setButtonType(NSButtonType::MomentaryPushIn);
                self.button.setBordered(true);
                if available!(macos = 26.0) {
                    self.button.setBezelStyle(NSBezelStyle::Glass);
                    self.button.setTintProminence(if primary {
                        NSTintProminence::Primary
                    } else {
                        NSTintProminence::Automatic
                    });
                } else {
                    self.button.setBezelStyle(NSBezelStyle::Push);
                }
            }
        }
        self.appearance = Some(appearance);
    }
}

impl Drop for MountedButton {
    fn drop(&mut self) {
        self.clip_view.removeFromSuperview();
    }
}

fn native_rect(host: &NSView, bounds: Bounds<Pixels>) -> NSRect {
    let host_bounds = host.bounds();
    let size = NSSize::new(bounds.size.width.into(), bounds.size.height.into());
    let x = host_bounds.origin.x + f64::from(bounds.origin.x);
    let top = f64::from(bounds.origin.y);
    let y = host_bounds.origin.y
        + if host.isFlipped() {
            top
        } else {
            host_bounds.size.height - top - size.height
        };
    NSRect::new(NSPoint::new(x, y), size)
}
