# Operation Night Shift

**A Windows intrusion I emulated, logged and then investigated in Splunk, from the first logon to the staged data.**

A shared vendor admin account signs in to a finance workstation outside its maintenance window. Two minutes later a hidden, Base64-encoded PowerShell command runs. This repository contains the whole lab: the telemetry setup, the benign attack emulation, the Splunk queries used to investigate it, the detection rules written afterwards, and the preserved evidence from the original run, with a SHA256 chain of custody.

Individual project for Incident Response, University of Prince Mugrin, Fall 2026. All times are UTC on 2026-11-30.

> [!WARNING]
> The emulation creates a local administrator account (with a hard-coded lab password), a scheduled task that runs as SYSTEM, and a zip of fake finance files. It has no network activity and no malware, but **run it only inside an isolated, snapshotted virtual machine**, never on a work or personal computer.

![Unified UTC timeline in Splunk](case/screenshots/S13a_Q10_unified_timeline_part1.png)

## What this project covers

- **Telemetry engineering:** advanced audit policy (7 subcategories), command line in Security 4688, PowerShell Script Block / Module logging and transcription, a custom Sysmon config, and six event logs sent to a dedicated Splunk index as XML.
- **Adversary emulation:** a harmless PowerShell payload that covers 15 MITRE ATT&CK techniques (16 with the initial logon) in about 75 seconds, launched with `-EncodedCommand` the way a real intruder would hide it.
- **Investigation:** SPL queries (Q0–Q12) that tie every step to one logon session through **Logon ID, ProcessGuid, SID and PID**, not just timestamps, ending in a 39-event unified timeline across four log sources.
- **Detection engineering:** 5 Splunk alerts (D0–D4) and 4 Sigma rules, one for each stage of the attack.
- **Evidence handling:** EVTX exports, attacker artifacts and host state collected with a script and hashed on the VM. All 27 files were re-verified after leaving the VM: 27 of 27 match.

## The case

```mermaid
flowchart LR
    A["01:48:24<br/>Access<br/>it.contractor logs on<br/>T1078.003"] --> B["01:50:10<br/>Execution<br/>hidden encoded PowerShell<br/>T1059.001 · T1027.010"]
    B --> C["01:50:13<br/>Discovery<br/>whoami, net, ipconfig, systeminfo<br/>T1033 · T1087.001 · T1069.001 · T1016 · T1082"]
    C --> D["01:50:35<br/>Persistence<br/>backdoor admin svc_backup<br/>T1136.001 · T1098.007"]
    D --> E["01:50:56<br/>Persistence<br/>SYSTEM task disguised as Windows Update<br/>T1053.005 · T1036.004"]
    E --> F["01:51:21<br/>Collection<br/>finance files staged and zipped<br/>T1005 · T1074.001 · T1560.001 · T1070.004"]
```

At 01:48:24 the shared vendor account `it.contractor` logged on interactively to FIN-WS01. UAC split the logon into a filtered token (`0x30ca7`) and an elevated one (`0x30c6f`). At 01:50:10 a hidden PowerShell process (PID 7396) ran a 4,379-character `-EncodedCommand`, and Script Block Logging (event 4104) recorded the decoded script. The session ran discovery commands, created the local administrator `svc_backup`, registered the task `WindowsUpdateCacheSync` to run as SYSTEM at every logon, then copied three finance files to `C:\ProgramData\WinUpdCache\stage` and zipped them with `tar.exe`. Every attacker event carries logon ID `0x30c6f`; the task's own run is SYSTEM (`0x3e7`).

### Findings

| # | Finding | Proven by |
|---|---|---|
| 1 | The vendor session launched hidden PowerShell | Security 4624 elevated logon `0x30c6f` = Sysmon 1 `LogonId` of PID 7396 |
| 2 | Script Block Logging decoded the payload | 4104 logged by PID 7396, the encoded process (the launcher's own block, PID 1800, is excluded) |
| 3 | Discovery ran first, from the same session | 16 attacker processes in Sysmon 1, all with `LogonId 0x30c6f` and the same parent ProcessGuid |
| 4 | A backdoor administrator was created | Sysmon 1 `net1 user svc_backup /add` + Security 4720, 4724, 4722 and 4732, same logon ID, same SID (-1003), within 63 ms |
| 5 | A disguised task runs as SYSTEM at every logon | Sysmon 1/11/13, Security 4698 and Task Scheduler 106/200/201 agree within 8 s; `hb.log` shows it firing again at 01:54:07 and 01:56:11 |
| 6 | Finance data was collected, staged and zipped | Sysmon 11 writes by PID 7396, Sysmon 1 `tar.exe` (PID 8932), `wuc_cache.zip` written 1 ms later; stage folder deleted |

As a cross-check, the same processes appear in both Sysmon 1 and Security 4688: Sysmon stores the PID in decimal and 4688 in hex (`0x22c4` = 8900), and all four pairs match on PID, time, command line and logon ID.

Full analyst notes: [`case/investigation_notes.md`](case/investigation_notes.md) · Slides: [`docs/Operation_Night_Shift_slides.pdf`](docs/Operation_Night_Shift_slides.pdf) · Scenario: [`docs/scenario.md`](docs/scenario.md)

## MITRE ATT&CK mapping

Stealth (TA0005) is the tactic that replaced most of the old Defense Evasion column.

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Initial Access | Valid Accounts: Local Accounts | T1078.003 | 4624 type 2 by the shared vendor admin |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | Sysmon 1 and PowerShell 4104 |
| Stealth | Obfuscated Files or Information: Command Obfuscation | T1027.010 | Base64 `-EncodedCommand` |
| Discovery | System Owner/User Discovery | T1033 | `whoami /all` |
| Discovery | Account Discovery: Local Account | T1087.001 | `net user` |
| Discovery | Permission Groups Discovery: Local Groups | T1069.001 | `net localgroup Administrators` |
| Discovery | System Network Configuration Discovery | T1016 | `ipconfig /all` |
| Discovery | System Information Discovery | T1082 | `systeminfo` |
| Persistence | Create Account: Local Account | T1136.001 | 4720 `svc_backup` |
| Persistence, Privilege Escalation | Account Manipulation: Additional Local or Domain Groups | T1098.007 | 4732 to Administrators |
| Persistence, Privilege Escalation | Scheduled Task/Job: Scheduled Task | T1053.005 | 4698, Task Scheduler 106/200/201 |
| Stealth | Masquerading: Masquerade Task or Service | T1036.004 | Task named `WindowsUpdateCacheSync` |
| Collection | Data from Local System | T1005 | Finance CSVs read by PID 7396 |
| Collection | Data Staged: Local Data Staging | T1074.001 | Sysmon 11 in `WinUpdCache\stage` |
| Collection | Archive Collected Data: Archive via Utility | T1560.001 | `tar.exe` writes `wuc_cache.zip` |
| Stealth | Indicator Removal: File Deletion | T1070.004 | Stage folder removed (4104) |

## Indicators of compromise

| Type | Indicator |
|---|---|
| Account (abused) | `it.contractor`, SID `S-1-5-21-3093295615-878022802-510042919-1002` |
| Account (created) | `svc_backup`, SID ending `-1003`, lab password `Bkp#Svc2026!` |
| Scheduled task | `\WindowsUpdateCacheSync` → `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\WinUpdCache\sync.ps1` (at logon, as SYSTEM) |
| Folder | `C:\ProgramData\WinUpdCache\` |
| `wuc_cache.zip` | SHA256 `6CAAA06F3892041D6A706B7AB0E5B90AA3C759259AF9776AD3B476F074C14046` |
| `sync.ps1` | SHA256 `5133BE6D8FC3E41F5D39D89AF18C65EF4532D7B1B1F8ECF1C05AD844B72CB07F` |
| `diag.txt` | SHA256 `38AE1CA79EE70BF6246108F6CDDEDE9A4D8A19A2951CD8CCB9542DC204C77412` |
| Task file | SHA256 `6C4AA71FDA7748EC9CEAF3B6642D71D819F3F7B2CA145DA6FA8313DB97804AF7` |
| Registry | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\WindowsUpdateCacheSync` |
| Network | None: the VM was isolated, so exfiltration is out of scope |

## Detections

| Rule | Logic | ATT&CK | Would have fired at |
|---|---|---|---|
| D0 Off-hours vendor logon | 4624 for `it.contractor` outside the approved maintenance window | T1078.003 | 01:48:24 |
| D1 Encoded PowerShell | Sysmon 1: `powershell.exe` with `-e`, `-enc` or `-EncodedCommand` and Base64 | T1059.001, T1027.010 | 01:50:10 |
| D2 New local admin | 4720 then 4732 to `S-1-5-32-544` for the same SID within 15 minutes | T1136.001, T1098.007 | 01:50:35 |
| D3 Script task in a user-writable path | 4698 `TaskContent` with PowerShell and ProgramData, Users\Public or AppData | T1053.005 | 01:50:56 |
| D4 Archive in a staging folder | Sysmon 11: `.zip`, `.7z` or `.rar` under ProgramData or Users\Public | T1560.001, T1074.001 | 01:51:21 |

The Splunk searches are in [`detections/splunk/`](detections/splunk/splunk_detection_alerts.spl). The four [Sigma rules](detections/sigma/) cover encoded PowerShell, a member added to local Administrators, `schtasks /create` running PowerShell from a user-writable folder, and `tar.exe` creating an archive in a staging folder.

## Repository layout

```
operation-night-shift/
├── docs/
│   ├── lab-guide.md                 step-by-step: build the VM, turn on logging, run, investigate
│   ├── scenario.md                  story, scope, research questions, attack chain
│   └── Operation_Night_Shift_slides.pdf
├── lab/
│   ├── setup/                       enable_logging.ps1, sysmon-fc405.xml, Splunk app (index + inputs)
│   ├── simulation/                  stage0_prep.ps1, payload.ps1, launch.ps1, cleanup.ps1
│   └── investigation/               collect_evidence.ps1, notes template
├── queries/
│   └── investigation_queries.spl   Q0–Q12, including the unified timeline (Q10)
├── detections/
│   ├── splunk/                      D0–D4 alert searches
│   └── sigma/                       4 Sigma rules
└── case/                            results of the original run
    ├── investigation_notes.md
    ├── screenshots/                 S01–S14
    ├── timeline/                    Q10 export: raw (68 rows) and cleaned (39 events)
    └── evidence/                    artifacts, host state, SHA256 manifest, verify_hashes.py
```

## Run the lab yourself

You need a Windows 10 or 11 VM (8 GB RAM recommended), Sysmon from Microsoft Sysinternals (not included here) and Splunk Enterprise with the Splunk Add-on for Microsoft Windows and the Splunk Add-on for Sysmon.

1. Run `lab/setup/enable_logging.ps1` with `Sysmon64.exe` next to it, then restart.
2. Copy `lab/setup/splunk_app/fc405_lab` into Splunk's `etc\apps` folder and restart Splunk.
3. Run `lab/simulation/stage0_prep.ps1`, sign in once as `it.contractor`, **disconnect the network adapter**, take a snapshot.
4. Sign in as `it.contractor`, open an elevated PowerShell and run `lab/simulation/launch.ps1`. All 7 checks should say PASS.
5. Investigate with `queries/investigation_queries.spl`, then preserve evidence with `lab/investigation/collect_evidence.ps1`.

The full walkthrough, with troubleshooting, is in [`docs/lab-guide.md`](docs/lab-guide.md).

## Evidence

The six EVTX files (21 MB) are attached to the GitHub release as `evtx_raw_logs.zip`, along with the recorded demo. [`case/evidence/README.md`](case/evidence/README.md) explains the chain of custody and how to check every file against the manifest:

```
python case/evidence/verify_hashes.py
```

## Limitations

- One host, with Splunk running on the victim: an attacker with admin rights could tamper with it. In production, forward logs off the host.
- The adversary is simulated. The launcher shows up in the logs and is excluded by PID.
- The backdoor account appears on the sign-in screen; a real attacker would usually hide it.
- No network, so there is no exfiltration or command-and-control telemetry.
- The VM's display time zone was Pacific (UTC−8). Windows event times are stored in UTC and Splunk displayed UTC, but file names and XML dates written by Windows (transcripts, task XML) use local time: 17:50 local = 01:50 UTC.

## License

[MIT](LICENSE) © 2026 Tasneem Waleed. Rawdah Freight Co. and ByteBridge IT Services are fictional; every name and figure in the finance files was generated at random.
