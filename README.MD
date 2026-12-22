# 🛡️ Windows 11 Privacy Toolkit

![PowerShell](https://img.shields.io/badge/PowerShell-%230078D7.svg?style=for-the-badge&logo=powershell&logoColor=white)
![Windows 11](https://img.shields.io/badge/Windows%2011-0078D6?style=for-the-badge&logo=windows11&logoColor=white)
![CI](https://img.shields.io/github/actions/workflow/status/willj4945/windows_privacy/psscriptanalyzer.yml?label=CI&style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

> **Windows 11 Privacy Toolkit** is a GUI-based PowerShell utility that helps users harden their privacy and security on Windows 11 — with no coding required. Changes are applied selectively via checkboxes, logged to disk, and reversible: the toolkit records every original value it changes and makes a restore point before applying.

🌐 **[Project website & one-click download](https://willj4945.github.io/windows_privacy/)**

---

## ✨ Features

| Feature | Description |
| --- | --- |
| 🖥️ **WPF GUI** | Tabbed interface — no command-line knowledge required |
| 📊 **Privacy Scan & Score** | Live scan of your current system against all 21 settings below, with a percentage score and rating — rescans automatically after you apply changes |
| 🔒 **Privacy hardening** | Disable telemetry, ads, tracking, Recall, Copilot, Cortana, and Bing |
| 📢 **Ad & content controls** | Block suggested apps, lock screen ads, and tailored experiences |
| 🛡️ **Security hardening** | Disable SMBv1, enable Network Protection and Controlled Folder Access, enforce UAC, block AutoRun |
| 🗑️ **Debloating** | Remove common bloatware or all non-essential Microsoft Store apps |
| ♻️ **Safe & reversible** | Automatically creates (and verifies) a system restore point before applying changes, and records the original value of every setting it changes so **Restore Defaults** puts back exactly what was there |
| 📋 **Full audit log** | Every change is timestamped and written to `Documents\Win11PrivacyToolkit_Log.txt` |
| ✅ **CI linting** | PSScriptAnalyzer runs on every push and pull request |

---

## 🧩 What It Does

### Scan Tab

Opens automatically when the app launches and shows your current Privacy Score — the percentage of the 21 settings below that are already hardened, with a color-coded rating (Excellent / Good / Fair / Needs Attention). Click **Run Scan** any time, or apply changes on the other tabs and the score refreshes automatically so you can see it improve.

The scan tries not to overstate your protection. Some rows carry a **Note** (hover a row to read it):

- **Telemetry:** on Windows Home and Pro, Microsoft still collects Required diagnostic data even with telemetry set to its lowest level. Only Enterprise and Education honor the off setting fully.
- **Network Protection / Controlled Folder Access:** these only count when Microsoft Defender is your active antivirus. With another antivirus installed, Defender ignores them.
- **Windows Copilot:** the policy only covers the original built-in Copilot, so the check fails if the newer Copilot app is installed.
- **SMBv1:** judged by the actual Windows feature state (off by default on Windows 11), not just a registry switch.

### Privacy Tab

| Setting | Action |
| --- | --- |
| Telemetry & Data Collection | Disables `DiagTrack`, `dmwappushservice`, related scheduled tasks, and `AllowTelemetry` registry keys |
| Advertising ID | Turns off the per-user advertising identifier |
| Location Services | Disables the Windows location service |
| Activity History | Stops local collection and cloud upload of activity data |
| Windows Recall | Disables the AI screenshot indexing feature via policy registry keys |
| Windows Copilot | Disables the Copilot assistant/taskbar entry point via policy registry key |
| Cortana & Bing Search | Removes Bing web results and Cortana from the Start Menu search box |
| Suggested Apps & Promotions | Stops silent installation of promoted apps and Start Menu ads |
| Lock Screen Spotlight & Ads | Disables rotating lock screen images and overlay promotions |
| Tailored Experiences | Disables diagnostic-data-based personalization and Feedback Hub prompts |

> **Note:** the Windows Copilot setting uses the documented "classic" Copilot Group Policy. Newer Copilot experiences rolled out via Windows Insider or other staged channels may not be covered by this policy.

### Services Tab

| Setting | Action |
| --- | --- |
| OneDrive Integration | Disables OneDrive file sync policy and stops the process |
| Background Apps | Globally disables background access for all applications |
| Edge Sync & Telemetry | Disables Edge profile sync and metrics reporting via policy |
| Delivery Optimization P2P | Sets Windows Update to HTTP-only, stopping peer-to-peer upload/download of update and app packages |

### Security Tab

| Setting | Action |
| --- | --- |
| Disable SMBv1 | Removes the SMB1Protocol Windows feature and disables it via registry — closes the WannaCry attack vector |
| Enable Network Protection | Activates Defender Network Protection to block connections to malicious domains and IPs |
| Enable Controlled Folder Access | Activates ransomware protection for common user folders |
| Enforce UAC Maximum | Sets UAC to require credential entry on a secure desktop for all admin operations |
| Disable AutoRun | Blocks AutoRun for all drive types, preventing USB-based malware execution |

### Bloatware Tab

| Option | Action |
| --- | --- |
| Skip | No app removal |
| Common bloatware | Removes (for every user account, including the copy Windows installs for new accounts) Xbox, Teams (consumer), News, Clipchamp, YourPhone, Feedback Hub, BingWeather, Game Bar, and more |
| All Microsoft Store apps | Removes non-essential Microsoft-published apps only — see below |

**"All Microsoft Store apps" is scoped for safety.** It only ever considers packages published by Microsoft (third-party Store games and dev tools you installed yourself are never touched, since they carry a different publisher). It also skips a built-in protected list of Windows shell, sign-in, security, and runtime-framework components (e.g. Start Menu, lock screen, credential prompts, Defender's UI, VCLibs/.NET runtime packages) plus a few Microsoft-published dev tools worth keeping by default (Windows Terminal, PowerShell, Dev Home, WSL, VS Code). Before anything is removed, a confirmation dialog lists every app that matched with a checkbox next to each one — all checked by default, but you can uncheck (or use Select All / Select None) to keep anything you don't want removed before confirming.

---

## 🚀 Getting Started

### Requirements

- Windows 11 (build 22000 or later)
- Administrator privileges
- Windows PowerShell 5.1 or PowerShell 7+

### Option A: Download the prebuilt executable

Grab the latest `Win11PrivacyToolkit.exe` from the
**[project website](https://willj4945.github.io/windows_privacy/)** or the
[Releases page](https://github.com/willj4945/windows_privacy/releases/latest). It's built directly
from this source code by an automated GitHub Actions workflow — not compiled on a personal
machine — and every release ships with a `SHA256SUMS.txt` checksum file.

> **Current releases are unsigned.** Windows SmartScreen may warn that the file is from an
> unrecognized publisher. Verify the download before running it:
>
> ```powershell
> Get-FileHash .\Win11PrivacyToolkit.exe -Algorithm SHA256
> ```
>
> ...and compare the result to `SHA256SUMS.txt` on the release page. Code signing is planned —
> see [Support the Project](#-support-the-project) below.

### Option B: Run from source

#### 1. Clone the repository

```powershell
git clone https://github.com/willj4945/windows_privacy.git
cd windows_privacy
```

> **Note:** Both `Win11PrivacyToolkit.ps1` and `Win11PrivacyFunctions.ps1` must remain in the same directory. The main script dot-sources the functions file at startup.

#### 2. Allow script execution (current session only)

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
```

#### 3. Run the toolkit

```powershell
.\Win11PrivacyToolkit.ps1
```

The GUI will open automatically. You must run as Administrator — the script will prompt you if it detects insufficient privileges.

---

## 🧭 Usage

1. On launch, the **Scan** tab shows your current Privacy Score
2. Select the **Privacy**, **Services**, **Security**, or **Bloatware** tab
3. Check or uncheck the settings you want to apply
4. Click **Apply Selected** — the toolkit first creates a restore point (you can also make one any time with **Create Restore Point**), then a progress bar tracks each operation. Every change is re-checked afterwards, and a summary tells you which changes were confirmed and which failed or didn't take effect (with details in the log). The Scan tab then reopens with your updated score
5. Restart when prompted for all changes to take effect

All applied changes are appended to:

```text
C:\Users\<YourUser>\Documents\Win11PrivacyToolkit_Log.txt
```

To undo changes, click **Restore Defaults**. Before changing anything, the toolkit records the original state of every registry value, service, scheduled task, Defender setting and Windows feature it touches (stored in `HKLM\SOFTWARE\Win11PrivacyToolkit`, which only administrators can write). Restore Defaults puts back exactly those values and nothing else, so policies set by you or your organization are left alone. Anything that can't be restored stays recorded so you can retry.

Removed apps aren't covered by Restore Defaults; reinstall them from the Microsoft Store, or roll back with the system restore point. Changes made with versions before change tracking was added weren't recorded, so use System Restore for those.

---

## 🔧 CI / Code Quality

Every push and pull request runs two jobs via GitHub Actions:

| Job | Tool | What it checks |
| --- | --- | --- |
| lint | [PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) | `Error` and `Warning` findings across both `.ps1` files |
| test | [Pester 5](https://pester.dev) | Unit tests for all backend functions (registry paths, values, service calls) |

To run the checks locally:

```powershell
# Lint
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Invoke-ScriptAnalyzer -Path .\Win11PrivacyFunctions.ps1 -Severity Error,Warning
Invoke-ScriptAnalyzer -Path .\Win11PrivacyToolkit.ps1   -Severity Error,Warning

# Tests
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force
Invoke-Pester -Path .\tests -Output Detailed
```

### Releases

Pushing a `vX.Y.Z` tag triggers a separate GitHub Actions workflow that merges the two
`.ps1` files into a single script, compiles it to `Win11PrivacyToolkit.exe` with
[PS2EXE](https://github.com/MScholtes/PS2EXE), generates a SHA256 checksum, and publishes both
to a new GitHub Release. See [.github/workflows/release.yml](.github/workflows/release.yml).

Each release's notes are auto-generated by GitHub from the PR titles merged since the previous
tag — see the [Releases page](https://github.com/willj4945/windows_privacy/releases) for the
full history of what shipped in each version. Keep PR titles descriptive of the *why*, since
they become the changelog.

---

## ⚠️ Disclaimer

> **Use at your own risk.**
> This script modifies Windows registry values, services, and optional features. While every option has been tested for safety, results may vary depending on your Windows build and configuration.
> The toolkit creates a restore point automatically when you click **Apply Selected**. If Windows can't make one (usually because System Protection is turned off), it tells you and asks before continuing.
> The "All Microsoft Store apps" removal option shows a confirmation list of exactly what will be removed before it runs — review it before clicking Yes.

---

## 🤝 Contributing

Pull requests and feature ideas are welcome.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -m "Add my feature"`)
4. Push to the branch (`git push origin feature/my-feature`)
5. Open a pull request — PSScriptAnalyzer will run automatically on the PR

See [CONTRIBUTING.md](CONTRIBUTING.md) for coding conventions, project layout, and testing details.

Found a security issue? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
You are free to use, modify, and distribute this script with attribution.

---

## ⭐ Support the Project

This is a solo, spare-time open-source project. The main goal for sponsorship is funding a
code-signing certificate so releases are trusted by Windows out of the box instead of triggering
a SmartScreen warning. Sponsorship isn't live yet, but is coming.

In the meantime:

- Give the repo a **⭐ Star** on GitHub
- Share it with others who value privacy
- Open an issue or PR with ideas for new settings

---

**Author:** Will Johnson · [github.com/willj4945](https://github.com/willj4945)

---

> *"Privacy is not about hiding something wrong — it's about protecting something right."*
> — Edward Snowden
