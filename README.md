# MITRE ATT&CK SOC Detection Lab — ARM64 Edition
### Two fully-proven detections, built and debugged end-to-end on Windows 11 ARM64 / Apple Silicon

## Overview

This project demonstrates a complete SOC detection engineering loop — attack
simulation, telemetry capture, custom log forwarding, and tuned detection
logic — built entirely on non-standard hardware (Apple Silicon Mac, UTM/QEMU
virtualization, Windows 11 ARM64) where most published SOC lab guides assume
x86_64 throughout.

Rather than claim broad technique coverage, this lab focuses on **two
detections, fully verified against real generated telemetry**, each with a
documented debugging trail. The obstacles encountered and resolved are
genuinely representative of real-world detection engineering work, not
artifacts of following a tutorial.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Apple Silicon Mac (Host)                     │
│                                                                  │
│  Splunk Enterprise (Free license, via Rosetta 2)                │
│  Port 8000 (Web UI) / Port 8088 (HEC, TLS, self-signed cert)     │
│         ▲                                                        │
│         │ HEC POST (every 2 minutes, via Scheduled Task)         │
│         │                                                        │
│  ┌──────┴───────────────────────────────┐                       │
│  │  Windows 11 ARM64 (UTM/QEMU)         │                       │
│  │  Bridged networking (192.168.100.x)  │                       │
│  │                                       │                       │
│  │  Sysmon 15.21 (native ARM64 build,   │                       │
│  │  Sysmon64a.exe) — custom config      │                       │
│  │                                       │                       │
│  │  Forward-SysmonToSplunk.ps1           │                       │
│  │  (custom forwarder — no ARM64 UF      │                       │
│  │   exists, this substitutes for it)   │                       │
│  │                                       │                       │
│  │  Atomic Red Team + direct Win32 API  │                       │
│  │  simulation (PowerShell P/Invoke)    │                       │
│  └───────────────────────────────────────┘                       │
└─────────────────────────────────────────────────────────────────┘
```

**Why this differs from standard SOC lab guides:**
- No Splunk Universal Forwarder exists for Windows ARM64 → built a custom
  PowerShell-based HEC forwarder instead, running on a Scheduled Task
- Splunk Enterprise has no native Apple Silicon build → runs via Rosetta 2
  (confirmed during testing that v10.4.0+ may ship a native `darwin-arm64`
  build; worth re-checking on fresh installs)
- UTM's default Shared Network mode does not permit host↔guest HEC traffic →
  switched to Bridged networking so host and guest share a routable subnet

---

## Detection 1: Encoded PowerShell Execution (T1059.001)

**MITRE ATT&CK**: T1059.001 — Command and Scripting Interpreter: PowerShell
**Sysmon Event**: ID 1 (ProcessCreate)
**Status**: ✅ Fully proven, verified across two independent test runs

### What Was Tested

Atomic Red Team test `T1059.001-15` (`ATHPowerShellCommandLineParameter
-EncodedCommand parameter variations`), which launches `powershell.exe` with
a base64-encoded command via the `-E` flag.

### Detection Logic

```spl
index=sysmon-logs sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "EventID>(?<EventID>\d+)"
| where EventID="1"
| rex field=_raw "Image'>(?<Image>[^<]+)"
| rex field=_raw "CommandLine'>\"?(?<CommandLine>[^<]+)"
| rex field=_raw "Computer>(?<Computer>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<User>[^<]+)"
| search Image="*powershell*" CommandLine="*-E *" OR CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*"
| table _time, Computer, User, Image, CommandLine
| sort -_time
```

Sigma equivalent: [`sigma_powershell_encoded_command.yml`](./sigma_powershell_encoded_command.yml)

### Debugging Notes (the part tutorials skip)

The hardest problem here wasn't the detection logic — it was a **9-hour
timestamp offset** that made forwarded events appear to not exist in any
recent search window. Root cause: an early version of the forwarder computed
a Unix epoch timestamp in PowerShell using `Get-Date -UFormat %s`, which on
PowerShell 5.1 introduces a UTC/local ambiguity. The fix was to stop manually
computing the timestamp entirely and let Splunk extract it natively from the
event's embedded XML `SystemTime` attribute, which is what the
`XmlWinEventLog` sourcetype is built to do correctly.

---

## Detection 2: LSASS Credential Access (T1003.001)

**MITRE ATT&CK**: T1003.001 — OS Credential Dumping: LSASS Memory
**Sysmon Event**: ID 10 (ProcessAccess)
**Status**: ✅ Fully proven, with documented false-positive tuning against real data

### What Was Tested

A direct Win32 `OpenProcess()` call requesting `PROCESS_ALL_ACCESS`
(`0x1FFFFF`) against the `lsass.exe` PID, invoked via .NET P/Invoke from
PowerShell. This simulates the exact access pattern credential-dumping tools
use, independent of which specific tool performs it.

### Why Not a Real Tool?

Two standard Atomic Red Team test tools were attempted first and both hit
genuine, documentable obstacles:

- **ProcDump** (`T1003.001-1`) — repeatedly blocked by Windows Defender's
  cloud-delivered protection, even after adding local path and Attack
  Surface Reduction exclusions. Confirmed via `Get-MpThreatDetection` that
  the binary was actively quarantined on execution attempt.
- **pypykatz** (`T1003.001-7`) — installed cleanly (no Defender
  interference), but failed at runtime with `Exception: LSA signature not
  found!` / `All detection methods failed.` — a genuine tool compatibility
  gap: pypykatz's internal memory-structure signatures are built against
  known x64 Windows builds and do not yet have a matching template for this
  system's Windows 11 25H2 ARM64 build.

Rather than disable Defender broadly to force a real tool through (a
legitimate option, but a blunter instrument), the direct API simulation was
used instead. This is methodologically sound: Sysmon's ProcessAccess hook
operates at the kernel/ETW level and logs based on the access call itself,
not the identity of the calling executable.

### Detection Logic

```spl
index=sysmon-logs sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "EventID>(?<EventID>\d+)"
| where EventID="10"
| rex field=_raw "TargetImage'>(?<TargetImage>[^<]+)"
| rex field=_raw "SourceImage'>(?<SourceImage>[^<]+)"
| rex field=_raw "GrantedAccess'>(?<GrantedAccess>[^<]+)"
| search TargetImage="*lsass.exe"
| where GrantedAccess="0x1fffff" OR GrantedAccess="0x1010" OR GrantedAccess="0x1438"
| table _time, Computer, SourceImage, TargetImage, GrantedAccess
| sort -_time
```

Sigma equivalent: [`sigma_lsass_access.yml`](./sigma_lsass_access.yml)

### Debugging Notes — Two Distinct Problems

**Problem 1 — Telemetry source was silently disabled.** The SwiftOnSecurity
Sysmon config (the de facto community standard baseline) ships with
ProcessAccess monitoring (Event ID 10) **disabled by default** — an empty
`<ProcessAccess onmatch="include">` block. Per Sysmon's own documented
filtering semantics, an empty include list means *nothing* in that category
is logged, regardless of what touches the target process. This required
editing the live config to add:

```xml
<ProcessAccess onmatch="include">
    <TargetImage condition="end with">lsass.exe</TargetImage>
</ProcessAccess>
```

and reloading via `Sysmon64a.exe -c <config path>`.

**Problem 2 — Real false-positive tuning, not hypothetical.** Once
ProcessAccess logging was active, the first 15-minute search window returned
9 events: 8 were `svchost.exe → lsass.exe` with `GrantedAccess=0x1000` or
`0x1400` (routine, benign LSA queries that Windows services perform
constantly) and exactly 1 was the genuine simulated access with
`GrantedAccess=0x1fffff`. The detection rule's `GrantedAccess` allowlist was
built directly from this real dataset, distinguishing benign LSA queries
from full-access requests — the actual skill this technique is meant to
teach, demonstrated against real numbers rather than a textbook example.

---

## Files in This Repository

```
.
├── README.md (this file)
├── soc-lab-coverage.json          ATT&CK Navigator layer — upload at
│                                   https://mitre-attack.github.io/attack-navigator/
├── sigma_powershell_encoded_command.yml
├── sigma_lsass_access.yml
└── Forward-SysmonToSplunk.ps1     Custom HEC forwarder (Scheduled Task, 2 min interval)
```

---

## Resume Bullet Points

```
• Architected a custom Sysmon-to-Splunk log forwarding pipeline in PowerShell
  for Windows 11 ARM64, where no native Splunk Universal Forwarder exists —
  using the HTTP Event Collector API on a Scheduled Task interval, resolving
  a self-diagnosed timestamp parsing bug (UTC/local offset in .NET DateTime
  epoch conversion) along the way.

• Built and tuned two MITRE ATT&CK-mapped detections (T1059.001 encoded
  PowerShell execution; T1003.001 LSASS credential access) against real,
  self-generated attack telemetry, including writing a GrantedAccess-based
  filter that isolated 1 true positive from 8 benign Sysmon ProcessAccess
  events in the same time window.

• Diagnosed and resolved a critical telemetry gap in the industry-standard
  SwiftOnSecurity Sysmon configuration, where ProcessAccess monitoring
  (Event ID 10) ships disabled by default — a finding with direct relevance
  to credential-dumping detection coverage in any deployment using this
  baseline unmodified.

• Navigated Windows Defender's layered defenses (real-time protection,
  Attack Surface Reduction, Tamper Protection) during adversary simulation
  tooling, substituting a methodologically equivalent direct Win32 API
  simulation when standard tools (ProcDump, pypykatz) were blocked or
  incompatible with the ARM64 target environment.
```

---

## Interview Talking Points

**"Walk me through a time you had to debug a detection that wasn't firing."**

> I built a LSASS access detection using Sysmon Event ID 10. After simulating
> the access and reloading the config, I checked Splunk and the local Sysmon
> log directly — both came back completely empty, even though my simulation
> had succeeded at the OS level. I traced it to the SwiftOnSecurity baseline
> config, which ships ProcessAccess monitoring with an empty include list —
> functionally disabled. I added an explicit TargetImage rule scoped to
> lsass.exe, reloaded, and re-tested. Once the events started flowing, I had
> a second problem: eight benign svchost.exe-to-lsass.exe events alongside my
> one real test case, all in the same Event ID. I used the GrantedAccess
> field to separate them — routine LSA queries request 0x1000/0x1400, while
> my simulation requested full access, 0x1fffff. That became the actual
> filter condition in the detection rule.

**"How do you handle a security tool blocking your own testing?"**

> When ProcDump kept getting blocked by Defender even after adding local
> exclusions, I checked Get-MpThreatDetection and confirmed it was being
> actively quarantined by cloud-delivered protection, which doesn't fully
> respect local policy exclusions. Rather than disabling Defender broadly, I
> used a direct Win32 OpenProcess call via PowerShell to simulate the same
> access pattern at the API level. Sysmon's ProcessAccess monitoring hooks
> the kernel-level call itself, so the detection is equally valid regardless
> of which user-mode tool initiated it.
```
