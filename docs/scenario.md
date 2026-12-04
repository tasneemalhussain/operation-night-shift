# Operation Night Shift — Scenario Design

Incident Response · Fall 2026 · Tasneem Waleed (individual submission)

## 1. Premise (the story)

**Rawdah Freight Co.** (fictional) lets an external IT vendor, *ByteBridge IT Services*, do monthly
maintenance on finance workstations through a shared local admin account, `it.contractor`.

On the night of the incident, an interactive session on finance workstation **FIN-WS01**
was opened with `it.contractor` **outside the approved maintenance window**. Minutes later the
SIEM flagged a PowerShell process started with a Base64 `-EncodedCommand`.

You are the SOC/IR analyst. Using the host telemetry in Splunk (index `fc405`), you must work out
what the session did, whether the actor kept a way back in, and what data was put at risk.

## 2. Scope and boundaries

| | |
|---|---|
| **Starts at** | An assumed valid interactive logon by `it.contractor` on FIN-WS01. *How the credentials were obtained is out of scope.* |
| **Ends at** | Finance data collected, archived and staged locally. *Exfiltration is out of scope* (the VM is isolated, no network). |
| **Host** | One Windows workstation (FIN-WS01). No lateral movement, no domain. |
| **Telemetry** | Windows Security log (advanced audit policy), Sysmon, PowerShell Operational (4104 Script Block Logging), Task Scheduler Operational, System. |
| **Excluded from the attacker timeline** | Lab setup (account `it.contractor`, fake finance files), the emulation launcher `launch.ps1`, and the analyst's own evidence collection. |

## 3. Investigation (research) questions

1. What did the `it.contractor` session execute, and how was it hidden?
2. Did the actor establish persistence? Through which mechanisms?
3. What data was accessed and prepared for theft, and where is it now?
4. Can every step be tied back to the same logon session using fields **other than timestamps**
   (Logon ID, Process GUID, SID, file path)?

## 4. Attack chain (what `payload.ps1` does)

| Phase | Action | Main evidence |
|---|---|---|
| 1. Execution | Elevated PowerShell launches `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand <Base64>` | Sysmon 1, Security 4688, PowerShell 4104 |
| 2. Discovery | `whoami /all`, `net user`, `net localgroup Administrators`, `ipconfig /all`, `systeminfo` → saved to `C:\ProgramData\WinUpdCache\diag.txt` | Sysmon 1 (child processes), Sysmon 11 (diag.txt) |
| 3. Persistence: account | `net user svc_backup ... /add`, then `net localgroup Administrators svc_backup /add` | Security 4720, 4722, 4724, 4732; Sysmon 1 (net.exe → net1.exe); Sysmon 13 (SAM key) |
| 4. Persistence: task | Writes `C:\ProgramData\WinUpdCache\sync.ps1`; creates task `WindowsUpdateCacheSync` (at logon, as SYSTEM); runs it once | Security 4698; TaskScheduler 106/200/201; Sysmon 1 (schtasks.exe, task's powershell.exe); Sysmon 11 (`C:\Windows\System32\Tasks\WindowsUpdateCacheSync`); Sysmon 13 (TaskCache) |
| 5. Collection & staging | Copies `C:\Users\Public\Documents\Finance\*` → `...\WinUpdCache\stage\`; `tar.exe` builds `wuc_cache.zip`; deletes the `stage` folder | Sysmon 11 (copies, zip); Sysmon 1 (tar.exe); 4104 (`Remove-Item`) |

## 5. MITRE ATT&CK mapping (Enterprise; tactic names as of the current matrix)

> Note: ATT&CK has split the old **Defense Evasion** tactic into **Stealth (TA0005)** and
> **Defense Impairment (TA0112)**. The techniques below sit under Stealth now.

| Tactic | Technique | ID | Observed in this lab |
|---|---|---|---|
| Initial Access | Valid Accounts: Local Accounts | T1078.003 | Shared vendor admin `it.contractor` logs on (4624 type 2) outside the maintenance window |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | Encoded PowerShell process and 4104 script blocks |
| Stealth | Obfuscated Files or Information: Command Obfuscation | T1027.010 | Base64 `-EncodedCommand` |
| Discovery | System Owner/User Discovery | T1033 | `whoami /all` |
| Discovery | Account Discovery: Local Account | T1087.001 | `net user` |
| Discovery | Permission Groups Discovery: Local Groups | T1069.001 | `net localgroup Administrators` |
| Discovery | System Network Configuration Discovery | T1016 | `ipconfig /all` |
| Discovery | System Information Discovery | T1082 | `systeminfo` |
| Persistence | Create Account: Local Account | T1136.001 | `svc_backup` created (4720) |
| Persistence, Privilege Escalation | Account Manipulation: Additional Local or Domain Groups | T1098.007 | `svc_backup` added to Administrators (4732) |
| Persistence, Execution, Privilege Escalation | Scheduled Task/Job: Scheduled Task | T1053.005 | `WindowsUpdateCacheSync`, at logon, SYSTEM (4698) |
| Stealth | Masquerading: Masquerade Task or Service | T1036.004 | Task named to look like a Windows Update task |
| Collection | Data from Local System | T1005 | Finance files read from `C:\Users\Public\Documents\Finance` |
| Collection | Data Staged: Local Data Staging | T1074.001 | Copies in `C:\ProgramData\WinUpdCache\stage\` |
| Collection | Archive Collected Data: Archive via Utility | T1560.001 | `tar.exe -a -c -f wuc_cache.zip` |
| Stealth | Indicator Removal: File Deletion | T1070.004 | `stage` folder deleted after archiving |

## 6. Expected IOCs (fill in hashes/SIDs from your own run)

| Type | Value |
|---|---|
| Account (pre-existing, abused) | `it.contractor`, SID `S-1-5-21-…-<RID>` |
| Account (created) | `svc_backup`, SID `S-1-5-21-…-<RID>` |
| Scheduled task | `\WindowsUpdateCacheSync` → `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\WinUpdCache\sync.ps1` |
| Directory | `C:\ProgramData\WinUpdCache\` |
| Files | `diag.txt`, `sync.ps1`, `hb.log`, `wuc_cache.zip` (SHA256 from `SHA256_manifest.csv`) |
| Task file | `C:\Windows\System32\Tasks\WindowsUpdateCacheSync` |
| Command-line pattern | `powershell.exe ... -EncodedCommand <Base64>` |
| Network | None (exfiltration out of scope) |

## 7. Events vs telemetry vs evidence (definitions used in the talk)

- **Event**: a single raw record a source wrote, e.g. one Sysmon Event ID 1.
- **Telemetry**: the collected stream of events from a configured source in the SIEM
  (e.g. everything in `source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`).
- **Evidence**: an event, or a set of correlated events, that has been checked and tied to the
  incident through explicit fields. Example: Sysmon 1 (`net1.exe user svc_backup … /add`)
  and Security 4720 (`svc_backup` created) share the **same Logon ID**, the **same host**,
  and fall within the same second. Two independent sources agree, so this counts as evidence.
