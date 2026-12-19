# WinDoct - System Info Tool

**WinDoct** is a system information and PC health tool for Windows, written entirely in PowerShell.
It shows hardware details in the style of CPU-Z, runs quick health checks, and includes network and sound test tools that help desk staff can use in one window.

It needs no install, no drivers and no extra modules. It runs on the PowerShell that ships with Windows.

---

## Run it online (no download)

Open **PowerShell** and paste:

```powershell
iex (iwr -Uri "https://raw.githubusercontent.com/srlsec/windoct/refs/heads/main/windoct.ps1").Content
```

The window opens after about 20-30 seconds, while it collects the system information.

**To use every feature without a UAC prompt for each fix**, open PowerShell with **Run as administrator** first. That shows disk temperature and wear and full Wi-Fi details, and runs the network fixes without asking each time.

### Online, with options

`iex` cannot pass parameters. To print or save the text report instead of opening the window:

```powershell
& ([scriptblock]::Create((iwr -Uri "https://raw.githubusercontent.com/srlsec/windoct/refs/heads/main/windoct.ps1").Content)) -Report
```

```powershell
& ([scriptblock]::Create((iwr -Uri "https://raw.githubusercontent.com/srlsec/windoct/refs/heads/main/windoct.ps1").Content)) -ReportPath "$env:USERPROFILE\Desktop\pc-report.txt"
```

**Troubleshooting:** if you see `Unexpected attribute 'CmdletBinding'`, the downloaded copy starts with a byte-order mark. This version of the script is saved without one, but this command works in either case:

```powershell
iex (iwr -Uri "https://raw.githubusercontent.com/srlsec/windoct/refs/heads/main/windoct.ps1").Content.TrimStart([char]0xFEFF)
```

> Only run scripts from the internet that you trust. You can read [windoct.ps1](windoct.ps1) first: it is a single plain-text file.

---

## Run it from a downloaded copy

```powershell
powershell -ExecutionPolicy Bypass -File .\windoct.ps1
```

| Option | What it does |
|---|---|
| *(none)* | Opens the window |
| `-Report` | Prints the full text report in the console, which is handy over a remote session |
| `-ReportPath <file>` | Saves the text report to a file |

---

## Features

| Tab | What you get |
|---|---|
| **CPU** | Name, code name, TDP, process node, instruction sets, caches, P/E core layout, live clock and load per core, top CPU processes |
| **Mainboard** | Board, system model, serial, SKU, BIOS/UEFI, Secure Boot |
| **Memory / SPD** | Type, speed, slots, each module (maker, part number, rank), live usage and history graph, all apps by memory use |
| **Graphics** | Each GPU: VRAM, driver, resolution, refresh rate |
| **Storage** | Disks (SSD/HDD, bus, health, temperature and wear as admin), drives with free space and warnings |
| **Network** | Adapters, IP, gateway, DNS, DHCP, Wi-Fi details, live traffic graph, quick tests (diagnose, ping, DNS, traceroute, public IP) |
| **Net Tools** | **Continuous ping** with live graph and a full report (loss events, per-minute table, CSV export) · **Live traceroute** (MTR style, loss and latency per hop) · **Speed test** (latency, download, upload, live graph; server URLs can be changed) · **Network reset** (flush DNS, renew IP, restart adapter, reset proxy, Winsock, TCP/IP, full reset) |
| **OS** | Edition, version, build, install date, uptime, Windows licence and activation |
| **Security** | Defender, other antivirus, firewall, UAC, Secure Boot, **Smart App Control** (with on/off shortcut), BitLocker |
| **Health** | Problems summary, Windows Update status and history, pending reboot, blue screens, unexpected shutdowns, app crashes, problem devices |
| **Users** | Current user, signed-in sessions, local accounts and groups |
| **Battery** | Charge gauge, charging status and rate, health (% of design capacity), wear, cycle count, full Windows battery report |
| **Sound** | Speaker test (left / right / both, several tones), microphone level meter, 5-second record and playback |
| **Apps** | All installed programs and Store apps: search, sort, filter, **remove** |
| **About** | Tool and developer info |

Every tab can be copied or saved as a text report with the **Copy Report** / **Save Report** buttons.

### Safe by design

- It only **reads** information unless you press a fix or **Remove** button, and every change asks for confirmation first.
- Admin-only fixes ask for administrator approval (UAC) only when you run them.
- Product keys are masked, and microphone recordings stay in memory and are never saved.

---

## Requirements

- Windows 10 or Windows 11 (some security and Wi-Fi items are Windows 11 only)
- Windows PowerShell 5.1 (built in) or PowerShell 7+
- No admin rights needed to run it; admin unlocks extra details and lets the fixes run without prompts

### Notes

- **For contributors:** keep `windoct.ps1` saved as **UTF-8 without BOM** and ASCII-only. A byte-order mark breaks the `iex` one-liner, and non-ASCII characters break Windows PowerShell 5.1 when the file has no BOM.
- **Wi-Fi details** (signal, channel, BSSID): Windows 11 24H2+ hides these unless **Location** is turned on or the tool runs as administrator.
- **Not shown**: live core voltage, memory timings, raw SPD data and CPU temperature. These need a kernel driver, which this tool deliberately does not use.
- The **speed test** uses Cloudflare by default and about 100 MB - 1 GB of data per run.
- **Smart App Control / SmartScreen** may block unsigned scripts or EXEs on some PCs.

---

## Developer

**Sarathlal Srl**

- GitHub: [github.com/srlsec](https://github.com/srlsec)
- Website: [srlsec.in](https://srlsec.in/)
- X: [@srlsec_](https://x.com/srlsec_)
