# Lab guide: build, attack and investigate FIN-WS01

You build one Windows VM (**FIN-WS01**) with Sysmon, advanced auditing and PowerShell logging, all sent to a local Splunk index (`fc405`). You then run a **benign** emulated intrusion and investigate it in Splunk. Read [`scenario.md`](scenario.md) first: it is the storyline the queries follow.

> [!WARNING]
> Run all of this **only inside the VM**, never on a work or personal computer. Disconnect the VM's network before the attack. Everything the payload does is reversible, and the simplest clean-up is to revert to a snapshot.

The screenshots from the original run are in [`../case/screenshots/`](../case/screenshots/); the guide points to them where they show what you should see.

| Phase | What | Rough time |
|---|---|---|
| A | Build the VM | 60–90 min (mostly the Windows install) |
| B | Turn on logging and Sysmon | 15 min |
| C | Splunk, add-ons and the lab app | 30 min |
| D | Baseline, isolate, snapshot | 10 min |
| E | Run the attack | 5 min |
| F | Investigate in Splunk | 60–90 min |
| G | Preserve the evidence | 20 min |

---

## Phase A: Build the VM

1. Hypervisor: **VirtualBox** or **VMware Workstation Pro** (free for personal use).
2. Windows: a **Windows 10 or Windows 11 ISO** from Microsoft (no product key needed for a lab), or the *Windows 11 Enterprise Evaluation* ISO. Windows 10 is the lighter one. The original run used Windows 10 Pro 22H2.
3. VM size: 2 vCPU, **8 GB RAM** if you can (Splunk is heavy; the original run had 4 GB), 80 GB disk, NAT network for now.
4. Install Windows with a local admin account, e.g. **`analyst`**. This is your investigator and setup account.
5. Rename the computer from an elevated PowerShell (this restarts the VM):
   ```powershell
   Rename-Computer -NewName FIN-WS01 -Restart
   ```
6. Copy this repository into the VM as **`C:\NightShift\`**, then unblock the scripts (elevated PowerShell):
   ```powershell
   Get-ChildItem C:\NightShift -Recurse | Unblock-File
   ```
7. Take a snapshot: **`clean-os`**.

## Phase B: Logging and Sysmon

1. Download **Sysmon** from Microsoft Sysinternals, extract it, and copy **`Sysmon64.exe`** into `C:\NightShift\lab\setup\`.
2. Elevated PowerShell:
   ```powershell
   cd C:\NightShift\lab\setup
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\enable_logging.ps1
   ```
   The script sets 7 audit subcategories (by GUID, so it works in any Windows language), adds the command line to Security 4688, turns on PowerShell Script Block logging (4104), Module logging (4103) and transcription to `C:\PSTranscripts`, enlarges the event logs, enables the Task Scheduler Operational log, and installs Sysmon with [`sysmon-fc405.xml`](../lab/setup/sysmon-fc405.xml). It ends by printing the audit policy (see `S01`).
3. Restart the VM.
4. Check: `Sysmon64.exe -c` shows the loaded config, and `Get-Service Sysmon64` is Running.

## Phase C: Splunk

1. Create a free splunk.com account and download **Splunk Enterprise for Windows (.msi)**. It includes a 60-day trial license.
2. Install it with the defaults. It must run as **Local System** to read the Security log. Set the admin username and password.
3. Open **http://localhost:8000** → **Apps → Find More Apps** and install:
   - **Splunk Add-on for Microsoft Windows**
   - **Splunk Add-on for Sysmon**

   If the VM has no internet, download both from Splunkbase on your host and use *Apps → Manage Apps → Install app from file*.
4. Copy `C:\NightShift\lab\setup\splunk_app\fc405_lab` to **`C:\Program Files\Splunk\etc\apps\fc405_lab`**. It creates the `fc405` index and collects six event logs as XML.
5. *Settings → Server controls →* **Restart Splunk**.
6. Set your Splunk user to **UTC**: your name (top right) → Preferences → Time zone → *Coordinated Universal Time*.
7. Run **Q0** from [`queries/investigation_queries.spl`](../queries/investigation_queries.spl). All six sources should show events (see `S02`).

## Phase D: Baseline, isolate, snapshot

1. Elevated PowerShell as `analyst`:
   ```powershell
   cd C:\NightShift\lab\simulation
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\stage0_prep.ps1
   ```
   This creates the vendor account `it.contractor` (local admin, the password you choose) and three fake finance files in `C:\Users\Public\Documents\Finance` (see `S03`). Every name and figure is random.
2. Sign out, **sign in once as `it.contractor`** (this creates its profile), then sign out again.
3. **Disconnect the VM's network adapter** in the hypervisor settings. Splunk is local, so it keeps working.
4. Take a snapshot: **`pre-attack`**.

## Phase E: Run the attack (about 5 minutes)

1. Sign in as **`it.contractor`**. This logon (4624) is the start of the story.
2. Start → type *PowerShell* → **Run as administrator** → Yes.
3. Run:
   ```powershell
   cd C:\NightShift\lab\simulation
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\launch.ps1
   ```
   `launch.ps1` strips the comments from [`payload.ps1`](../lab/simulation/payload.ps1), encodes it as UTF-16LE Base64, and starts it hidden with `-EncodedCommand`.
4. Wait about 2 minutes. All 7 checks should say **PASS** (see `S04`). The attack window is saved in `attack_window.txt` (UTC).
5. *(Optional, adds evidence)* Sign out and back in as `it.contractor`. The at-logon task fires again, adding a line to `hb.log` and another Task Scheduler 200/201 pair.
6. Sign out, then sign in as **`analyst`** to investigate. The new `svc_backup` account now shows on the sign-in screen (see `S05`).
7. Take a snapshot: **`post-attack`**.

## Phase F: Investigate in Splunk

Set the time picker to the attack window ± 2 minutes and run the queries one block at a time. Record the key values in [`investigation_notes_TEMPLATE.md`](../lab/investigation/investigation_notes_TEMPLATE.md) as you go. The completed version from the original run is [`case/investigation_notes.md`](../case/investigation_notes.md).

| Query | What it shows | Original run |
|---|---|---|
| Q1 | `it.contractor` logons and the two linked logon IDs (filtered and elevated) | `S06` |
| Q2 | The encoded PowerShell: command line, ProcessGuid, logon ID, parent | `S07` |
| Q3 | The 4104 script block with the decoded payload (and the launcher's own block, to exclude) | `S08`, `S08b` |
| Q4, Q4b | The process tree, by ProcessGuid and by logon ID | `S09a`–`S09c` |
| Q5 | Discovery commands | |
| Q6, Q7 | Backdoor account: 4720 → 4732, joined to the Sysmon processes by logon ID | `S10` |
| Q8 | Scheduled task from four sources: 4698, Task Scheduler 106/200/201, Sysmon 1 and 11/13 | `S11` |
| Q9 | Staging, `tar.exe` and `wuc_cache.zip` | `S12` |
| **Q10** | **Unified UTC timeline**. Use *Q10-template* for your own run; Q10 itself has the original run's logon IDs and times | `S13a`, `S13b` |
| Q11 | The same process in Sysmon 1 and Security 4688 (PID decimal vs hex) | `S14` |
| Q12 | IOC file list | |

Tips for clean screenshots: hide fields you don't need, widen the browser, and crop to the result table plus the search bar.

## Phase G: Preserve the evidence

1. Elevated PowerShell as `analyst`, **before** any clean-up:
   ```powershell
   cd C:\NightShift\lab\investigation
   .\collect_evidence.ps1
   ```
   It writes `Evidence_<UTC time>Z\` with `raw_logs\` (six EVTX exports), `artifacts\` (everything in `WinUpdCache`, the task XML, the PowerShell transcripts), `host_state\` (audit policy, Sysmon config, logging policy, local users and admins, scheduled tasks, system info) and `SHA256_manifest.csv`.
2. In Splunk, export the Q10 timeline (and any other result you need) as CSV.
3. Copy the evidence folder off the VM and check the hashes again on the other machine.
4. To undo the intrusion, revert to `pre-attack`, or run `lab\simulation\cleanup.ps1` (it removes the task, `svc_backup` and `WinUpdCache`, but not the baseline or the logging settings).

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "running scripts is disabled" | `Set-ExecutionPolicy -Scope Process Bypass -Force` in that window, and `Unblock-File` (Phase A step 6) |
| Q0 shows no Sysmon or PowerShell source | Check the path is exactly `...\etc\apps\fc405_lab\local\inputs.conf`, then restart Splunk |
| Security events missing | The splunkd service must run as Local System (services.msc → Splunkd Service → Log On) |
| Fields like `CommandLine` are empty | The two add-ons aren't installed, or Splunk wasn't restarted after installing them |
| No 4104 events | Restart the VM after `enable_logging.ps1`, then open a **new** PowerShell window |
| No 4698 | Re-run `enable_logging.ps1` ("Other Object Access Events" auditing) |
| Task Scheduler source empty | `wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true` |
| A check says FAIL | Look at Q3: the 4104 text shows how far the payload got. Revert to `pre-attack` and run it again |
| Defender alerts or blocks a step | Treat it as extra evidence (Defender Operational 1116/1117). For the full chain, turn off real-time protection **inside the isolated VM only**, revert to `pre-attack` and run again, and note it as a lab limitation |
| `tar.exe` row missing in Q9 | The payload fell back to `Compress-Archive`, so the 4104 text is your evidence instead |
