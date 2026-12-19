use crate::{
    PanelRequest,
    catalog::SeverityFilter,
    mac_appearance::{NEW_BADGE_COLOR, NEW_BADGE_TEXT, severity_badge_color},
};
use async_channel::Sender;
use gpui::rgb;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, available, define_class, msg_send,
    rc::Retained, runtime::NSObject, sel,
};
use objc2_app_kit::{
    NSBezelStyle, NSBox, NSBoxType, NSButton, NSColor, NSFont, NSLineBreakMode, NSPopover,
    NSPopoverBehavior, NSTextAlignment, NSTextField, NSTitlePosition, NSView, NSViewController,
};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

pub const MAX_ROWS: usize = 8;
const WIDTH: f64 = 368.;
const INSET: f64 = 18.;
const ROW_HEIGHT: f64 = 78.;
const SEVERITY_BADGE_WIDTH: f64 = 62.;
const NEW_BADGE_WIDTH: f64 = 42.;
const BADGE_GAP: f64 = 8.;

pub struct Preview {
    pub title: String,
    pub status: String,
    pub rows: Vec<PreviewRow>,
    pub empty_message: Option<&'static str>,
    pub total: usize,
    pub configured: bool,
}

pub struct PreviewRow {
    pub headline: String,
    pub severity: Option<SeverityFilter>,
    pub published: String,
    pub systems: String,
    pub summary: String,
    pub unread: bool,
}

define_class!(
    // SAFETY: The target is owned by the popover and is called on AppKit's main thread.
    #[unsafe(super = NSObject)]
    #[name = "MonitorCVEPreviewTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<PanelRequest>]
    struct PreviewTarget;

    impl PreviewTarget {
        #[unsafe(method(openFullMonitor:))]
        fn open_full_monitor(&self, _sender: &NSButton) {
            let _ = self.ivars().try_send(PanelRequest::ExpandPreview);
        }
    }
);

pub struct TrayPreview {
    pub popover: Retained<NSPopover>,
    view: Retained<NSView>,
    target: Retained<PreviewTarget>,
}

impl TrayPreview {
    pub fn new(mtm: MainThreadMarker, clicks: Sender<PanelRequest>) -> Self {
        let popover = NSPopover::new(mtm);
        popover.setBehavior(NSPopoverBehavior::Transient);
        let controller = NSViewController::new(mtm);
        let view = NSView::new(mtm);
        controller.setView(&view);
        popover.setContentViewController(Some(&controller));
        let target = PreviewTarget::alloc(mtm).set_ivars(clicks);
        // SAFETY: NSObject's initializer is valid on this allocated target.
        let target = unsafe { msg_send![super(target), init] };
        Self {
            popover,
            view,
            target,
        }
    }

    pub fn render(&self, data: &Preview) {
        let view = &self.view;
        let mtm = view.mtm();
        let body_height = if data.rows.is_empty() {
            48.
        } else {
            data.rows.len() as f64 * ROW_HEIGHT
        };
        let footer_top = 73. + body_height;
        let height = footer_top + 52.;
        let size = NSSize::new(WIDTH, height);
        for child in view.subviews().to_vec() {
            child.removeFromSuperview();
        }
        view.setFrameSize(size);
        let width = WIDTH - INSET * 2.;

        let title = label(mtm, &data.title, 17., true, false);
        title.setFrame(rect(INSET, 16., width, 22., height));
        view.addSubview(&title);
        let status = label(mtm, &data.status, 11., false, true);
        status.setFrame(rect(INSET, 42., width, 17., height));
        view.addSubview(&status);
        separator(view, 65., height);

        if let Some(message) = data.empty_message {
            let message = wrapping_label(mtm, message, 13., width);
            message.setFrame(rect(INSET, 82., width, 36., height));
            view.addSubview(&message);
        }

        for (index, row) in data.rows.iter().enumerate() {
            let top = 73. + index as f64 * ROW_HEIGHT;
            let mut right = WIDTH - INSET;
            if row.unread {
                right -= NEW_BADGE_WIDTH;
                badge(
                    view,
                    NEW_BADGE_TEXT,
                    Some(NEW_BADGE_COLOR),
                    rect(right, top + 3., NEW_BADGE_WIDTH, 20., height),
                );
                right -= BADGE_GAP;
            }
            if let Some(severity) = row.severity {
                right -= SEVERITY_BADGE_WIDTH;
                badge(
                    view,
                    severity.label(),
                    severity_badge_color(severity),
                    rect(right, top + 3., SEVERITY_BADGE_WIDTH, 20., height),
                );
                right -= BADGE_GAP;
            }
            let headline = label(mtm, &row.headline, 13., true, false);
            headline.setFrame(rect(INSET, top + 4., right - INSET, 18., height));
            view.addSubview(&headline);
            let details = label(
                mtm,
                &format!("Publicada el {} · {}", row.published, row.systems),
                11.,
                false,
                true,
            );
            details.setFrame(rect(INSET, top + 24., width, 15., height));
            view.addSubview(&details);
            let summary = wrapping_label(mtm, &row.summary, 12., width);
            summary.setFrame(rect(INSET, top + 42., width, 30., height));
            view.addSubview(&summary);
            if index + 1 < data.rows.len() {
                separator(view, top + ROW_HEIGHT - 2., height);
            }
        }

        separator(view, footer_top, height);
        let button_title = if data.configured {
            "Ver todos los avisos"
        } else {
            "Abrir configuración"
        };
        // SAFETY: The target outlives all controls and the selector accepts one NSButton.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(button_title),
                Some(&self.target),
                Some(sel!(openFullMonitor:)),
                mtm,
            )
        };
        button.setBezelStyle(if available!(macos = 26.0) {
            NSBezelStyle::Glass
        } else {
            NSBezelStyle::Push
        });
        let button_width = 150.;
        button.setFrame(rect(
            WIDTH - INSET - button_width,
            footer_top + 10.,
            button_width,
            28.,
            height,
        ));
        view.addSubview(&button);
        if data.total > data.rows.len() {
            let count = label(
                mtm,
                &format!("{} de {} avisos", data.rows.len(), data.total),
                11.,
                false,
                true,
            );
            count.setFrame(rect(
                INSET,
                footer_top + 17.,
                width - button_width - 8.,
                15.,
                height,
            ));
            view.addSubview(&count);
        }

        self.popover.setContentSize(size);
    }
}

fn badge(view: &NSView, text: &str, color: Option<u32>, frame: NSRect) {
    let mtm = view.mtm();
    let background = NSBox::initWithFrame(NSBox::alloc(mtm), frame);
    background.setBoxType(NSBoxType::Custom);
    background.setTitlePosition(NSTitlePosition::NoTitle);
    background.setBorderWidth(0.);
    background.setCornerRadius(6.);
    let fill = if let Some(color) = color {
        let fill = rgb(color);
        NSColor::colorWithSRGBRed_green_blue_alpha(fill.r.into(), fill.g.into(), fill.b.into(), 1.)
    } else {
        NSColor::controlBackgroundColor()
    };
    background.setFillColor(&fill);
    view.addSubview(&background);

    let text = label(mtm, text, 11., true, false);
    text.setAlignment(NSTextAlignment::Center);
    if color.is_some() {
        text.setTextColor(Some(&NSColor::whiteColor()));
    }
    text.setFrame(NSRect::new(
        NSPoint::new(frame.origin.x, frame.origin.y + 3.),
        NSSize::new(frame.size.width, 14.),
    ));
    view.addSubview(&text);
}

fn label(
    mtm: MainThreadMarker,
    text: &str,
    size: f64,
    bold: bool,
    secondary: bool,
) -> Retained<NSTextField> {
    let label = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    let font = if bold {
        NSFont::boldSystemFontOfSize(size)
    } else {
        NSFont::systemFontOfSize(size)
    };
    label.setFont(Some(&font));
    if secondary {
        label.setTextColor(Some(&NSColor::secondaryLabelColor()));
    }
    label.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    label
}

fn wrapping_label(
    mtm: MainThreadMarker,
    text: &str,
    size: f64,
    width: f64,
) -> Retained<NSTextField> {
    let label = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
    label.setFont(Some(&NSFont::systemFontOfSize(size)));
    label.setTextColor(Some(&NSColor::secondaryLabelColor()));
    label.setMaximumNumberOfLines(2);
    label.setPreferredMaxLayoutWidth(width);
    label.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    label
}

fn separator(view: &NSView, top: f64, height: f64) {
    let line = NSBox::initWithFrame(
        NSBox::alloc(view.mtm()),
        rect(INSET, top, WIDTH - INSET * 2., 1., height),
    );
    line.setBoxType(NSBoxType::Separator);
    view.addSubview(&line);
}

fn rect(x: f64, top: f64, width: f64, height: f64, view_height: f64) -> NSRect {
    NSRect::new(
        NSPoint::new(x, view_height - top - height),
        NSSize::new(width, height),
    )
}
