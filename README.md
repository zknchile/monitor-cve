# Monitor CVE

Monitor CVE is a macOS menu bar app built with Rust and GPUI. It shows recent security advisories for operating systems, Microsoft .NET (including .NET Framework and ASP.NET), and Microsoft IIS, using data from the U.S. National Vulnerability Database (NVD).

## Demo

![Monitor CVE demo showing how to open the preview from the macOS menu bar, view all advisories, filter by severity, and mark new advisories as seen](docs/monitor-cve-demo.gif)

## Using the app

1. Open **Monitor CVE.app**. On first launch, **Configuración** (Settings) opens so you can select the products you use in production. Changes are saved immediately.
2. Click the shield in the menu bar for a preview of up to eight matching advisories. Each summary includes the CVE ID, severity, CVSS score, affected products, and a short description.
3. Double-click the shield or choose **Ver todos los avisos** (View all advisories) in the preview to open the full window. Select a CVE to read its official NVD record. Use **Actualizar** (Refresh) to check for updates immediately.
4. Close the window to keep the monitor running in the menu bar. To quit, secondary-click the shield with two fingers or Control-click it, then choose **Salir** (Quit).

To add .NET or IIS to an existing configuration, open **Configuración** and select **.NET (Framework y ASP.NET)**, **Microsoft IIS**, or both. Each option works independently of the Windows selections. Use **Actualizar** to check the latest feed immediately.

Use **Configuración → Severidad** to check one or more CVSS severity levels. For example, check **Crítica** (Critical) and **Alta** (High) to review both together. Use **Todas** (All) to select or clear every level at once. The app saves your selection and applies it to both **Avisos** and the menu bar preview. The default is **Crítica**.

In both views, **Crítica** has a red label and **Alta** has an orange label. New critical advisories for your selected products appear first with a purple **NEW** badge. The badge persists across restarts. Select **Marcar como vistos** (Mark as read) in **Avisos** (Advisories) to clear the badges on visible advisories.

macOS requests permission to show notifications when you start monitoring a product. The app groups any new critical advisories found in the same check into a single notification. Existing advisories establish the initial baseline. Manage notification permissions in **System Settings → Notifications → Monitor CVE**.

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
- An advisory appears when its CVSS 3.x or 4.0 score matches any selected severity and it affects a selected product family. The app uses CPE identifiers and affected product names. It also recognizes IIS advisories that identify IIS in the description and list affected Windows releases. The official CVE record lists affected versions and any applicable conditions. [CVSS severity scale](https://www.first.org/cvss/v4.0/specification-document#Qualitative-Severity-Rating-Scale) · [NIST vulnerability metrics](https://nvd.nist.gov/vuln-metrics/cvss) · [NVD record fields](https://nvd.nist.gov/developers/vulnerabilities) · [Example IIS advisory](https://nvd.nist.gov/vuln/detail/cve-2026-70024)
- The app keeps its last downloaded copy if a connection fails. Settings and cached data are stored in `~/Library/Application Support/Monitor CVE`.
