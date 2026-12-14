use objc2::{available, rc::Retained};
use objc2_foundation::NSBundle;
use objc2_service_management::{SMAppService, SMAppServiceStatus};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Off,
    On,
    PendingApproval,
    Unavailable(&'static str),
}

impl Status {
    pub fn registered(self) -> bool {
        matches!(self, Self::On | Self::PendingApproval)
    }

    pub fn available(self) -> bool {
        !matches!(self, Self::Unavailable(_))
    }
}

fn service() -> Result<Retained<SMAppService>, &'static str> {
    if !available!(macos = 13.0) {
        return Err("Requiere macOS 13 o posterior.");
    }
    if NSBundle::mainBundle().bundleIdentifier().is_none() {
        return Err("Abre Monitor CVE.app para usar esta opción.");
    }
    // SAFETY: The version check guards this API and the current process has an app bundle.
    Ok(unsafe { SMAppService::mainAppService() })
}

fn service_status(service: &SMAppService) -> Status {
    // SAFETY: The receiver comes from the availability-checked main app service.
    match unsafe { service.status() } {
        SMAppServiceStatus::NotRegistered | SMAppServiceStatus::NotFound => Status::Off,
        SMAppServiceStatus::Enabled => Status::On,
        SMAppServiceStatus::RequiresApproval => Status::PendingApproval,
        _ => Status::Unavailable("macOS no pudo consultar el estado del inicio automático."),
    }
}

pub fn status() -> Status {
    match service() {
        Ok(service) => service_status(&service),
        Err(reason) => Status::Unavailable(reason),
    }
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    let service = service()?;
    let current = service_status(&service);
    if let Status::Unavailable(reason) = current {
        return Err(reason.into());
    }
    if current.registered() == enabled {
        return Ok(());
    }

    // SAFETY: Both operations target the current bundled app via the available API.
    let result = unsafe {
        if enabled {
            service.registerAndReturnError()
        } else {
            service.unregisterAndReturnError()
        }
    };
    if let Err(error) = result {
        let current = service_status(&service);
        if !current.available() || current.registered() != enabled {
            return Err(error.localizedDescription().to_string());
        }
    }
    Ok(())
}

pub fn open_settings() {
    if available!(macos = 13.0) {
        // SAFETY: The version check guards this API and the caller requested System Settings.
        unsafe { SMAppService::openSystemSettingsLoginItems() };
    }
}
