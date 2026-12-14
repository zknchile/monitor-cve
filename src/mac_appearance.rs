use crate::catalog::SeverityFilter;
use std::cell::Cell;

use async_channel::Sender;
use block2::StackBlock;
use gpui::{Rgba, Window, WindowAppearance, rgb};
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, available, define_class, msg_send,
    rc::Retained, runtime::NSObject, sel,
};
use objc2_app_kit::{
    NSAppearance, NSAppearanceCustomization, NSAutoresizingMaskOptions, NSColor, NSColorSpace,
    NSGlassEffectView, NSSegmentSwitchTracking, NSSegmentedControl, NSView,
    NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView,
    NSWindowOrderingMode,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

pub const HEADER_HEIGHT: f32 = 48.;
pub const HEADER_INSET: f32 = 24.;
pub const NEW_BADGE_TEXT: &str = "NEW";
pub const NEW_BADGE_COLOR: u32 = 0x6246c8;

pub fn severity_badge_color(severity: SeverityFilter) -> Option<u32> {
    match severity {
        SeverityFilter::Critical => Some(0xb42b25),
        SeverityFilter::High => Some(0xa34710),
        _ => None,
    }
}

pub fn appkit_view(window: &Window) -> Option<&NSView> {
    let _ = MainThreadMarker::new()?;
    let RawWindowHandle::AppKit(handle) = HasWindowHandle::window_handle(window).ok()?.as_raw()
    else {
        return None;
    };
    // SAFETY: GPUI lends its live NSView for this window. We only use it on the main thread.
    Some(unsafe { handle.ns_view.cast::<NSView>().as_ref() })
}

define_class!(
    // SAFETY: The effect view and its appearance callbacks are owned by AppKit's main thread.
    #[unsafe(super = NSVisualEffectView)]
    #[name = "MonitorCVEWindowMaterial"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<()>]
    struct WindowMaterial;

    impl WindowMaterial {
        #[unsafe(method(viewDidChangeEffectiveAppearance))]
        fn appearance_changed(&self) {
            // SAFETY: The inherited AppKit hook must also update the visual material itself.
            let _: () = unsafe { msg_send![super(self), viewDidChangeEffectiveAppearance] };
            let _ = self.ivars().try_send(());
        }
    }
);

pub fn attach_window_material(window: &Window, changes: Sender<()>) -> bool {
    let (Some(mtm), Some(host)) = (MainThreadMarker::new(), appkit_view(window)) else {
        return false;
    };
    // SAFETY: The live GPUI view is attached to AppKit's content hierarchy on the main thread.
    let Some(parent) = (unsafe { host.superview() }) else {
        return false;
    };
    // SAFETY: The allocated effect view has its ivars set and uses the inherited initializer.
    let effect: Retained<WindowMaterial> = unsafe {
        let effect = WindowMaterial::alloc(mtm).set_ivars(changes);
        msg_send![super(effect), initWithFrame: host.frame()]
    };
    effect.setMaterial(NSVisualEffectMaterial::WindowBackground);
    effect.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
    effect.setState(NSVisualEffectState::FollowsWindowActiveState);
    effect.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    parent.addSubview_positioned_relativeTo(&effect, NSWindowOrderingMode::Below, Some(host));
    true
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub window: Rgba,
    pub control: Rgba,
    pub label: Rgba,
    pub secondary: Rgba,
    pub separator: Rgba,
    pub critical: Rgba,
    pub critical_fill: Rgba,
}

impl Palette {
    pub fn for_window(window: &Window) -> Self {
        let dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let mut palette = Self::fallback(dark);
        if let Some(view) = appkit_view(window) {
            palette = palette.in_appearance(&view.effectiveAppearance());
        }
        palette
    }

    fn in_appearance(self, appearance: &NSAppearance) -> Self {
        let palette = Cell::new(self);
        let read_colors = StackBlock::new(|| {
            let label = resolved(NSColor::labelColor(), self.label);
            let red = resolved(NSColor::systemRedColor(), self.critical);
            palette.set(Self {
                window: resolved(NSColor::windowBackgroundColor(), self.window),
                control: resolved(NSColor::controlBackgroundColor(), self.control),
                label,
                secondary: resolved(NSColor::secondaryLabelColor(), self.secondary),
                separator: resolved(NSColor::separatorColor(), self.separator),
                critical: Rgba {
                    r: red.r * 0.75 + label.r * 0.25,
                    g: red.g * 0.75 + label.g * 0.25,
                    b: red.b * 0.75 + label.b * 0.25,
                    a: 1.,
                },
                critical_fill: Rgba { a: 0.13, ..red },
            });
        });
        appearance.performAsCurrentDrawingAppearance(&read_colors);
        palette.get()
    }

    fn fallback(dark: bool) -> Self {
        let critical = rgb(if dark { 0xff6961 } else { 0xb42b25 });
        Self {
            window: rgb(if dark { 0x232323 } else { 0xf1f1f1 }),
            control: rgb(if dark { 0x2c2c2c } else { 0xffffff }),
            label: rgb(if dark { 0xf5f5f5 } else { 0x222222 }),
            secondary: rgb(if dark { 0xaaaaaa } else { 0x606060 }),
            separator: rgb(if dark { 0x444444 } else { 0xd4d4d4 }),
            critical,
            critical_fill: Rgba {
                a: 0.13,
                ..critical
            },
        }
    }
}

fn resolved(color: Retained<NSColor>, fallback: Rgba) -> Rgba {
    let Some(color) = color.colorUsingColorSpace(&NSColorSpace::sRGBColorSpace()) else {
        return fallback;
    };
    Rgba {
        r: color.redComponent() as f32,
        g: color.greenComponent() as f32,
        b: color.blueComponent() as f32,
        a: color.alphaComponent() as f32,
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Panel {
    Advisories,
    Settings,
}

impl Panel {
    fn segment(self) -> isize {
        match self {
            Self::Advisories => 0,
            Self::Settings => 1,
        }
    }
}

define_class!(
    // SAFETY: NSObject allows subclassing, and the segmented control invokes this on the main thread.
    #[unsafe(super = NSObject)]
    #[name = "MonitorCVENavigationTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<Panel>]
    struct NavigationTarget;

    impl NavigationTarget {
        #[unsafe(method(selectMonitorPanel:))]
        fn select_panel(&self, sender: &NSSegmentedControl) {
            let panel = match sender.selectedSegment() {
                0 => Panel::Advisories,
                1 => Panel::Settings,
                _ => return,
            };
            let _ = self.ivars().try_send(panel);
        }
    }
);

pub struct GlassNavigation {
    control: Retained<NSSegmentedControl>,
    _target: Retained<NavigationTarget>,
}

impl GlassNavigation {
    pub fn attach(window: &Window, panel: Panel, sender: Sender<Panel>) -> Option<Self> {
        if !available!(macos = 26.0) {
            return None;
        }
        let mtm = MainThreadMarker::new()?;
        let host = appkit_view(window)?;
        let target = NavigationTarget::alloc(mtm).set_ivars(sender);
        // SAFETY: This is NSObject's initializer on an allocated target with its ivars set.
        let target: Retained<NavigationTarget> = unsafe { msg_send![super(target), init] };
        let control = NSSegmentedControl::new(mtm);
        control.setSegmentCount(2);
        control.setTrackingMode(NSSegmentSwitchTracking::SelectOne);
        control.setLabel_forSegment(&NSString::from_str("Avisos"), 0);
        control.setLabel_forSegment(&NSString::from_str("Configuración"), 1);
        control.setWidth_forSegment(68., 0);
        control.setWidth_forSegment(112., 1);
        control.setSelectedSegment(panel.segment());
        // SAFETY: The selector accepts the control, and the target is retained with the dashboard.
        unsafe {
            control.setTarget(Some(&target));
            control.setAction(Some(sel!(selectMonitorPanel:)));
        }

        let size = NSSize::new(188., 30.);
        let bounds = host.bounds();
        let top = (f64::from(HEADER_HEIGHT) - size.height) / 2.;
        let (y, vertical_margin) = if host.isFlipped() {
            (
                bounds.origin.y + top,
                NSAutoresizingMaskOptions::ViewMaxYMargin,
            )
        } else {
            (
                bounds.origin.y + bounds.size.height - top - size.height,
                NSAutoresizingMaskOptions::ViewMinYMargin,
            )
        };
        let x = bounds.origin.x + bounds.size.width - f64::from(HEADER_INSET) - size.width;
        let rect = NSRect::new(NSPoint::new(x, y), size);
        control.setFrame(NSRect::new(NSPoint::new(2., 2.), NSSize::new(184., 26.)));
        let glass = NSGlassEffectView::initWithFrame(NSGlassEffectView::alloc(mtm), rect);
        glass.setCornerRadius(15.);
        glass.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinXMargin | vertical_margin);
        glass.setContentView(Some(&control));
        host.addSubview(&glass);

        Some(Self {
            control,
            _target: target,
        })
    }

    pub fn select(&self, panel: Panel) {
        self.control.setSelectedSegment(panel.segment());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2_app_kit::{NSAppearanceNameAqua, NSAppearanceNameDarkAqua};

    #[test]
    fn resolves_system_background_and_text_for_each_appearance() {
        // SAFETY: These AppKit appearance names are available on supported macOS versions.
        let (aqua, dark_aqua) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
        let light = NSAppearance::appearanceNamed(aqua).unwrap();
        let dark = NSAppearance::appearanceNamed(dark_aqua).unwrap();

        // Start from the same fallback to verify that AppKit resolves both palettes.
        let fallback = Palette::fallback(false);
        let light = fallback.in_appearance(&light);
        let dark = fallback.in_appearance(&dark);
        assert!(light.window.r > 0.8 && dark.window.r < 0.4);
        assert!(light.label.r < 0.4 && dark.label.r > 0.8);
    }
}
