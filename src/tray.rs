use crate::{
    PanelRequest,
    tray_preview::{Preview, TrayPreview},
};
use anyhow::{Context, Result};
use async_channel::Sender;
use block2::RcBlock;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, Bool, NSObject},
    sel,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSCellImagePosition, NSColor, NSEvent,
    NSEventMask, NSEventModifierFlags, NSEventType, NSImage, NSImageSymbolConfiguration, NSMenu,
    NSMenuItem, NSStatusBar, NSStatusBarButton, NSStatusItem, NSVariableStatusItemLength,
    NSWorkspace,
};
use objc2_foundation::{NSArray, NSPoint, NSPointInRect, NSRect, NSRectEdge, NSSize, NSString};
use std::{cell::Cell, ptr::NonNull, time::Duration};

pub const PULSE_FRAMES: [usize; 12] = [1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1, 0];
pub const PULSE_FRAME_DELAY: Duration = Duration::from_millis(30);

#[derive(Debug, PartialEq, Eq)]
pub enum TrayClick {
    Single,
    Double,
    Immediate,
}

impl TrayClick {
    fn from_mouse_count(click_count: Option<isize>) -> Option<Self> {
        match click_count {
            Some(1) => Some(Self::Single),
            Some(2) => Some(Self::Double),
            Some(3..) => None,
            _ => Some(Self::Immediate),
        }
    }
}

pub fn double_click_interval() -> Duration {
    Duration::from_secs_f64(NSEvent::doubleClickInterval())
}

fn is_secondary_press(event_type: NSEventType, modifiers: NSEventModifierFlags) -> bool {
    event_type == NSEventType::RightMouseDown
        || (event_type == NSEventType::LeftMouseDown
            && modifiers.contains(NSEventModifierFlags::Control))
}

define_class!(
    // SAFETY: NSObject permits subclassing, and this target is used on the main thread.
    #[unsafe(super = NSObject)]
    #[name = "MonitorCVEMenuBarTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<PanelRequest>]
    struct ClickTarget;

    impl ClickTarget {
        #[unsafe(method(openMonitor:))]
        fn open_monitor(&self, _sender: &NSStatusBarButton) {
            let app = NSApplication::sharedApplication(self.mtm());
            let event = app.currentEvent();
            if event.as_ref().is_some_and(|event| {
                is_secondary_press(event.r#type(), event.modifierFlags())
            }) {
                let _ = self.ivars().try_send(PanelRequest::TrayOptions);
                return;
            }
            let click_count = event
                .filter(|event| matches!(event.r#type(), NSEventType::LeftMouseDown | NSEventType::LeftMouseUp))
                .map(|event| event.clickCount());
            if let Some(click) = TrayClick::from_mouse_count(click_count) {
                let _ = self.ivars().try_send(PanelRequest::TrayClick(click));
            }
        }

        #[unsafe(method(quitMonitor:))]
        fn quit_monitor(&self, _sender: &NSMenuItem) {
            let _ = self.ivars().try_send(PanelRequest::Quit);
        }
    }
);

pub struct Tray {
    bar: Retained<NSStatusBar>,
    item: Retained<NSStatusItem>,
    button: Retained<NSStatusBarButton>,
    _target: Retained<ClickTarget>,
    options_menu: Retained<NSMenu>,
    secondary_monitor: Option<Retained<AnyObject>>,
    preview: TrayPreview,
    shield: Option<Retained<NSImage>>,
    alert_frames: Option<[Retained<NSImage>; 7]>,
    showing_alert: Cell<bool>,
}

impl Tray {
    pub fn new(clicks: Sender<PanelRequest>) -> Result<Self> {
        let mtm = MainThreadMarker::new().context("La barra de menú requiere el hilo principal")?;
        NSApplication::sharedApplication(mtm)
            .setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let bar = NSStatusBar::systemStatusBar();
        let item = bar.statusItemWithLength(NSVariableStatusItemLength);
        let button = item
            .button(mtm)
            .context("No se pudo crear el icono de la barra de menú")?;
        let target = ClickTarget::alloc(mtm).set_ivars(clicks.clone());
        // SAFETY: init is NSObject's initializer and the allocated target has its ivars set.
        let target: Retained<ClickTarget> = unsafe { msg_send![super(target), init] };
        // SAFETY: openMonitor: has the one-argument action signature and target lives with the item.
        unsafe {
            button.setTarget(Some(&target));
            button.setAction(Some(sel!(openMonitor:)));
        }
        button.setIgnoresMultiClick(false);
        button.sendActionOn(NSEventMask::LeftMouseDown | NSEventMask::RightMouseDown);

        let options_menu =
            NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Monitor CVE"));
        // SAFETY: The selector takes one NSMenuItem argument, and Tray retains the target.
        let quit = unsafe {
            let quit = NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str("Salir"),
                Some(sel!(quitMonitor:)),
                &NSString::from_str(""),
            );
            quit.setTarget(Some(&target));
            quit
        };
        options_menu.addItem(&quit);
        let secondary_monitor = monitor_secondary_clicks(button.clone(), clicks.clone());

        let shield = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str("shield"),
            Some(&NSString::from_str("Monitor CVE")),
        );
        if let Some(image) = &shield {
            image.setTemplate(true);
            button.setImage(Some(image));
        }
        button.setImagePosition(NSCellImagePosition::ImageLeft);
        let alert_frames = alert_shield_frames();
        Ok(Self {
            bar,
            item,
            button,
            _target: target,
            options_menu,
            secondary_monitor,
            preview: TrayPreview::new(mtm, clicks),
            shield,
            alert_frames,
            showing_alert: Cell::new(false),
        })
    }

    pub fn update(&self, unread: usize, status: &str) {
        let alert = unread > 0;
        if self.showing_alert.replace(alert) != alert {
            let image = if alert {
                self.alert_frames.as_ref().map(|frames| &*frames[0])
            } else {
                self.shield.as_deref()
            };
            self.button.setImage(image);
        }
        let title = match (alert, self.alert_frames.is_some(), self.shield.is_some()) {
            (true, true, _) => unread.to_string(),
            (true, false, _) => format!("! {unread}"),
            (false, _, true) => String::new(),
            (false, _, false) => "CVE".to_owned(),
        };
        self.button.setTitle(&NSString::from_str(&title));
        self.button.setToolTip(Some(&NSString::from_str(status)));
    }

    pub fn show_pulse_frame(&self, frame: usize) -> bool {
        let Some(frames) = self
            .alert_frames
            .as_ref()
            .filter(|_| self.showing_alert.get())
        else {
            return false;
        };
        let reduce_motion = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion();
        self.button
            .setImage(Some(&frames[if reduce_motion { 0 } else { frame }]));
        !reduce_motion
    }

    pub fn toggle_preview(&self, data: &Preview) {
        if self.preview.popover.isShown() {
            self.preview.popover.close();
        } else if self
            .button
            .window()
            .is_some_and(|window| window.isVisible())
        {
            self.preview.render(data);
            let edge = if self.button.isFlipped() {
                NSRectEdge::MaxY
            } else {
                NSRectEdge::MinY
            };
            self.preview
                .popover
                .showRelativeToRect_ofView_preferredEdge(self.button.bounds(), &self.button, edge);
        }
    }

    pub fn update_visible_preview(&self, data: impl FnOnce() -> Preview) {
        if self.preview.popover.isShown() {
            self.preview.render(&data());
            self.preview
                .popover
                .setPositioningRect(self.button.bounds());
        }
    }

    pub fn close_preview(&self) {
        if self.preview.popover.isShown() {
            self.preview.popover.close();
        }
    }

    pub fn options(&self) -> TrayOptions {
        self.close_preview();
        TrayOptions {
            menu: self.options_menu.clone(),
            anchor: self.button.clone(),
        }
    }
}

fn alert_shield_frames() -> Option<[Retained<NSImage>; 7]> {
    let symbol = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str("exclamationmark.shield.fill"),
        Some(&NSString::from_str("Avisos nuevos")),
    )?;
    // This symbol's first palette layer is the exclamation mark.
    let palette = NSArray::from_retained_slice(&[NSColor::whiteColor(), NSColor::systemRedColor()]);
    let configuration = NSImageSymbolConfiguration::configurationWithPaletteColors(&palette);
    let symbol = symbol.imageWithSymbolConfiguration(&configuration)?;
    let size = symbol.size();
    // Keep the button the same size in every frame so the number stays still.
    let canvas = NSSize::new(size.width, size.height + 6.);
    Some(std::array::from_fn(|frame| {
        let symbol = symbol.clone();
        let draw = RcBlock::new(move |rect: NSRect| {
            let origin = NSPoint::new(rect.origin.x, rect.origin.y + 3. + frame as f64 * 0.5);
            symbol.drawInRect(NSRect::new(origin, size));
            Bool::YES
        });
        NSImage::imageWithSize_flipped_drawingHandler(canvas, false, &draw)
    }))
}

impl Drop for Tray {
    fn drop(&mut self) {
        if let Some(monitor) = &self.secondary_monitor {
            // SAFETY: AppKit returned this token when the local event monitor was installed.
            unsafe { NSEvent::removeMonitor(monitor) };
        }
        self.close_preview();
        self.bar.removeStatusItem(&self.item);
    }
}

fn monitor_secondary_clicks(
    button: Retained<NSStatusBarButton>,
    clicks: Sender<PanelRequest>,
) -> Option<Retained<AnyObject>> {
    // A local monitor handles secondary clicks without intercepting events in other apps.
    let handler = RcBlock::new(move |event: NonNull<NSEvent>| {
        // SAFETY: AppKit lends the live event for the duration of this main-thread callback.
        let input = unsafe { event.as_ref() };
        if is_secondary_press(input.r#type(), input.modifierFlags())
            && button
                .window()
                .is_some_and(|window| window.windowNumber() == input.windowNumber())
            && NSPointInRect(
                button.convertPoint_fromView(input.locationInWindow(), None),
                button.bounds(),
            )
            && clicks.try_send(PanelRequest::TrayOptions).is_ok()
        {
            return std::ptr::null_mut();
        }
        event.as_ptr()
    });
    // SAFETY: The block is copied by AppKit and called on the main thread for local events.
    unsafe {
        NSEvent::addLocalMonitorForEventsMatchingMask_handler(
            NSEventMask::LeftMouseDown | NSEventMask::RightMouseDown,
            &handler,
        )
    }
}

pub struct TrayOptions {
    menu: Retained<NSMenu>,
    anchor: Retained<NSStatusBarButton>,
}

impl TrayOptions {
    pub fn show(&self) {
        if self
            .anchor
            .window()
            .is_some_and(|window| window.isVisible())
        {
            let bounds = self.anchor.bounds();
            let bottom = if self.anchor.isFlipped() {
                bounds.origin.y + bounds.size.height
            } else {
                bounds.origin.y
            };
            self.menu.popUpMenuPositioningItem_atLocation_inView(
                None,
                NSPoint::new(bounds.origin.x, bottom),
                Some(&self.anchor),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_secondary_and_control_click_without_changing_normal_clicks() {
        let no_modifiers = NSEventModifierFlags::empty();
        assert!(is_secondary_press(
            NSEventType::RightMouseDown,
            no_modifiers
        ));
        assert!(is_secondary_press(
            NSEventType::LeftMouseDown,
            NSEventModifierFlags::Control
        ));
        assert!(!is_secondary_press(
            NSEventType::LeftMouseDown,
            no_modifiers
        ));
        assert!(!is_secondary_press(NSEventType::RightMouseUp, no_modifiers));
    }

    #[test]
    fn distinguishes_single_double_and_accessibility_actions() {
        assert_eq!(
            TrayClick::from_mouse_count(Some(1)),
            Some(TrayClick::Single)
        );
        assert_eq!(
            TrayClick::from_mouse_count(Some(2)),
            Some(TrayClick::Double)
        );
        assert_eq!(TrayClick::from_mouse_count(Some(3)), None);
        assert_eq!(
            TrayClick::from_mouse_count(None),
            Some(TrayClick::Immediate)
        );
    }
}
