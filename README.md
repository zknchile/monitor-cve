# Monitor CVE

Monitor CVE is a macOS menu bar app built with Rust and GPUI. It shows recent critical security advisories for the operating systems you use in production, using data from the U.S. National Vulnerability Database (NVD).

## Using the app

1. Open **Monitor CVE.app**. On first launch, **Configuración** (Settings) opens so you can select your production operating systems. Changes are saved immediately.
2. Click the shield in the menu bar for a preview of up to four critical advisories. Each summary includes the CVE ID, CVSS score, affected systems, and a short description.
3. Double-click the shield or choose **Ver todos los avisos** (View all advisories) in the preview to open the full window. Select a CVE to read its official NVD record. Use **Actualizar** (Refresh) to check for updates immediately.
4. Close the window to keep the monitor running in the menu bar. To quit, secondary-click the shield with two fingers or Control-click it, then choose **Salir** (Quit).

New critical advisories for your selected systems appear first with a purple **NEW** badge. The badge persists across restarts. Select **Marcar como vistos** (Mark as read) in **Avisos** (Advisories) to clear the badges.

macOS requests permission to show notifications when you start monitoring a system. The app groups any new critical advisories found in the same check into a single notification. Existing advisories establish the initial baseline. Manage notification permissions in **System Settings → Notifications → Monitor CVE**.

On macOS 13 or later, enable **Configuración → Abrir al iniciar sesión** (Settings → Open at Login) to start Monitor CVE when you sign in. If macOS requires approval, you can open **Login Items** from the same section.

The interface follows the macOS light and dark appearance and uses native window materials and controls. On macOS 26 or later, the action buttons and the **Avisos / Configuración** switcher use Liquid Glass. The app's interface is currently in Spanish.

## Building on macOS

Install Rust and the macOS development tools. The packaging script uses Xcode in `/Applications/Xcode.app` by default. Set `DEVELOPER_DIR` if your Xcode installation is elsewhere.

From the repository root, build and open the app:

```sh
./scripts/package-macos.sh
open "target/Monitor CVE.app"
```

Run the tests with:

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cargo test --locked
```

## Data and coverage

- The app checks the NIST recent CVE feed every 60 minutes while running. NIST publishes the feed approximately every two hours, and the feed covers the previous eight days. The app downloads a new copy when the feed changes. [NIST data feeds](https://nvd.nist.gov/vuln/data-feeds)
- An advisory appears when its CVSS 3.x or 4.0 score is between 9.0 and 10.0 and an affected product matches a selected operating system. The app uses both CPE identifiers and the affected products listed in NVD records. The filter works at the operating-system family level. The official CVE record lists affected versions and any applicable conditions. [NIST vulnerability metrics](https://nvd.nist.gov/vuln-metrics/cvss) · [NVD record fields](https://nvd.nist.gov/developers/vulnerabilities)
- The app keeps its last downloaded copy if a connection fails. Settings and cached data are stored in `~/Library/Application Support/Monitor CVE`.
