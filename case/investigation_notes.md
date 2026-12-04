# Investigation Notes — Operation Night Shift (FIN-WS01)
Analyst: Tasneem Waleed · All times UTC (2026-11-30) · Index: fc405

## Key values
| Item | Value | Source |
|---|---|---|
| Attack window (launcher) | 01:50:10 – 01:51:26 | attack_window.txt / S04 |
| Host | FIN-WS01 | |
| it.contractor SID | S-1-5-21-3093295615-878022802-510042919-1002 | Q1 (S06) |
| Attacker logon | 01:48:24.635, LogonType 2 (interactive), User32 | Q1 |
| Filtered-token logon ID | 0x30ca7 (ElevatedToken %%1843 = No) | Q1 |
| **Elevated logon ID (attacker session)** | **0x30c6f** (ElevatedToken %%1842 = Yes) | Q1 + Q2 match |
| Other it.contractor logons | 01:41:38 (profile creation, baseline), 01:48:35, 01:53:42 | Q1 |
| Encoded PowerShell start | 01:50:10.568 | Q2 (S07) |
| Encoded PowerShell PID / GUID | 7396 / {64965ab0-d652-6b0c-9201-000000000600} | Q2 |
| Parent / integrity | powershell.exe (elevated console) / High | Q2 |
| Command line length | 4,379 chars (-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand) | Q2 |
| 4104 launcher harness (excluded) | 01:50:10.369, PID 1800 (elevated console = parent of 7396), launch.ps1 | Q3 (S08b) |
| **4104 decoded payload** | 01:50:12.876, PID 7396, ScriptBlockId 210a6d21-cf79-4876-b2cc-aa0a0556917a | Q3 (S08) |
| 4104 persistence script ran | 01:51:02.728, PID 8832, ScriptBlockId 1811fe2a-bc7b-4e58-80fd-47ebe1b70a15 (sync.ps1 -> hb.log) | Q3 |
| Backdoor password in clear text | `Bkp#Svc2026!` visible in 4104 (credential exposure finding) | Q3 |


## Attacker process timeline (Sysmon 1, LogonId 0x30c6f) — Q4 (S09a-c), 16 events
| UTC | Parent -> Process | Command line |
|---|---|---|
| 01:50:10.568 | powershell -> powershell | -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand <Base64> |
| 01:50:10.583 | powershell -> conhost | console host for the hidden PowerShell |
| 01:50:13.819 | powershell -> whoami | whoami /all |
| 01:50:13.910 | powershell -> net (-> net1 .926) | net user |
| 01:50:13.959 | powershell -> net (-> net1 .968) | net localgroup Administrators |
| 01:50:13.990 | powershell -> ipconfig | ipconfig /all |
| 01:50:14.032 | powershell -> systeminfo | systeminfo |
| 01:50:35.881 | powershell -> net (-> net1 .897) | net user svc_backup Bkp#Svc2026! /add /expires:never |
| 01:50:35.946 | powershell -> net (-> net1 .953) | net localgroup Administrators svc_backup /add |
| 01:50:55.992 | powershell -> schtasks | /create /tn WindowsUpdateCacheSync /tr "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\WinUpdCache\sync.ps1" /sc onlogon /ru SYSTEM /rl HIGHEST /f |
| 01:51:01.038 | powershell -> schtasks | /run /tn WindowsUpdateCacheSync |
| 01:51:21.110 | powershell -> tar | tar.exe -a -c -f C:\ProgramData\WinUpdCache\wuc_cache.zip -C C:\ProgramData\WinUpdCache\stage . |

## Backdoor account — Security vs Sysmon (Q7, S10), all logon_id 0x30c6f, all within 63 ms
| UTC | Source | Event |
|---|---|---|
| 01:50:35.897 | Sysmon 1 | net1 user svc_backup Bkp#Svc2026! /add /expires:never |
| 01:50:35.916 | Security 4720 | account created: svc_backup, SID S-1-5-21-3093295615-878022802-510042919-1003 |
| 01:50:35.931 | Security 4724 | password set: svc_backup |
| 01:50:35.931 | Security 4722 | account enabled: svc_backup |
| 01:50:35.934 | Security 4732 | ...-1003 added to Users (S-1-5-32-545) — automatic default membership |
| 01:50:35.953 | Sysmon 1 | net1 localgroup Administrators svc_backup /add |
| 01:50:35.960 | Security 4732 | ...-1003 added to Administrators (S-1-5-32-544) |

## Scheduled task persistence — 4 sources (Q8, S11)
| UTC | Source | Event |
|---|---|---|
| 01:50:55.972 | Sysmon 11 | it.contractor's PowerShell writes C:\ProgramData\WinUpdCache\sync.ps1 |
| 01:50:55.992 | Sysmon 1 (0x30c6f) | schtasks /create /tn WindowsUpdateCacheSync ... /sc onlogon /ru SYSTEM /rl HIGHEST /f |
| 01:50:56.005 | Sysmon 11 (SYSTEM) | C:\Windows\System32\Tasks\WindowsUpdateCacheSync written by Task Scheduler service |
| 01:50:56.005 | Sysmon 12/13 (SYSTEM) | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\WindowsUpdateCacheSync (Index, Id, SD) |
| 01:50:56.020 | TaskScheduler 106 | task registered |
| 01:50:56.021 | Security 4698 (0x30c6f) | scheduled task created by it.contractor |
| 01:51:01.038 | Sysmon 1 (0x30c6f) | schtasks /run /tn WindowsUpdateCacheSync |
| 01:51:01.057 | Sysmon 1 (0x3e7 = SYSTEM) | powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File ...\sync.ps1 |
| 01:51:01.060 | TaskScheduler 100 / 200 | task started / action started |
| 01:51:03.686 | TaskScheduler 102 / 201 | task completed / action completed |

## Collection & staging — Sysmon 11 / 1 (Q9, S12)
| UTC | Writer (PID, user) | File / command |
|---|---|---|
| 01:50:13.610 | powershell 7396, it.contractor | C:\ProgramData\WinUpdCache\ and \stage\ created |
| 01:50:13.793 | powershell 7396 | WinUpdCache\diag.txt (discovery output) |
| 01:50:55.972 | powershell 7396 | WinUpdCache\sync.ps1 (persistence script) |
| 01:51:03.563 | powershell 8832, NT AUTHORITY\SYSTEM | WinUpdCache\hb.log (task ran) |
| 01:51:21.079 | powershell 7396 | stage\Payroll_Q3_2026.csv, stage\Budget_2027_DRAFT.csv |
| 01:51:21.096 | powershell 7396 | stage\diag.txt, stage\Vendor_Payments_Dec2026.csv |
| 01:51:21.110 | tar.exe 8932 (Sysmon 1) | tar.exe -a -c -f C:\ProgramData\WinUpdCache\wuc_cache.zip -C ...\stage . |
| 01:51:21.111 | tar.exe 8932 | WinUpdCache\wuc_cache.zip |

## Two independent sources for the same processes (Q11, S14)
| UTC | Process | Sysmon 1 PID | Security 4688 NewProcessId (hex -> dec) | Logon ID |
|---|---|---|---|---|
| 01:50:35.881 | net.exe user svc_backup ... /add | 8900 | 0x22c4 -> 8900 | 0x30c6f |
| 01:50:35.897 | net1.exe user svc_backup ... /add | 8864 | 0x22a0 -> 8864 | 0x30c6f |
| 01:50:35.946 | net.exe localgroup Administrators svc_backup /add | 9060 | 0x2364 -> 9060 | 0x30c6f |
| 01:50:35.953 | net1.exe localgroup Administrators svc_backup /add | 5720 | 0x1658 -> 5720 | 0x30c6f |

## Evidence collection (collect_evidence.ps1, 02:19:51 UTC) — Evidence_20261130_021951Z
- raw_logs: Security.evtx (11.6 MB), Sysmon-Operational.evtx (4.3 MB), PowerShell-Operational.evtx (2.2 MB), Windows-PowerShell, TaskScheduler-Operational, System
- artifacts: diag.txt, sync.ps1, hb.log, wuc_cache.zip, task XML (query + raw task file), PowerShell transcripts
- host_state: auditpol, Sysmon active config, PowerShell logging policy, 4688 cmdline policy, local users/admins, root scheduled tasks, system info
- SHA256_manifest.csv (27 files). Harmless error: manifest tried to hash itself while being written (script fixed afterwards).

### IOC hashes (SHA256, verified independently)
| File | SHA256 |
|---|---|
| C:\ProgramData\WinUpdCache\wuc_cache.zip | 6CAAA06F3892041D6A706B7AB0E5B90AA3C759259AF9776AD3B476F074C14046 |
| C:\ProgramData\WinUpdCache\sync.ps1 | 5133BE6D8FC3E41F5D39D89AF18C65EF4532D7B1B1F8ECF1C05AD844B72CB07F |
| C:\ProgramData\WinUpdCache\diag.txt | 38AE1CA79EE70BF6246108F6CDDEDE9A4D8A19A2951CD8CCB9542DC204C77412 |
| C:\ProgramData\WinUpdCache\hb.log | C3125EAFBA08562E5247A2761E5DDD75CAFFD471A878490B03A7EBD90C85B8F4 |
| C:\Windows\System32\Tasks\WindowsUpdateCacheSync | 6C4AA71FDA7748EC9CEAF3B6642D71D819F3F7B2CA145DA6FA8313DB97804AF7 |

### Other findings from the evidence folder
- wuc_cache.zip contains: Budget_2027_DRAFT.csv, Payroll_Q3_2026.csv, Vendor_Payments_Dec2026.csv, diag.txt
- hb.log has 3 lines: 01:51:03Z (schtasks /run), 01:54:07Z and 01:56:11Z (later logons) -> persistence fires at every logon
- Task XML: Author FIN-WS01\it.contractor, Principal UserId S-1-5-18 (SYSTEM), RunLevel HighestAvailable, registered 2026-11-29T17:50:56 (VM local time, UTC-8 = 01:50:56Z)
- PowerShell transcript (5th source): Username it.contractor, Host Application = the full -EncodedCommand line, Process ID 7396, decoded commands
- local_administrators: Administrator, analyst, it.contractor, svc_backup (-1003)
- VM display time zone is Pacific (UTC-08:00); Windows event times are stored in UTC; Splunk set to show UTC (GMT+00:00)

## Correlation checks
- [x] Q2 logon_id (0x30c6f) == Q1 elevated logon ID of the 01:48:24 session
- [x] Q3 4104 ProcessID 7396 == Q2 Sysmon ProcessId 7396 (decoded payload belongs to the encoded process)
- [x] Q4 every child process ran in logon session 0x30c6f; net1.exe children chain to net.exe
- [x] Q7 Security 4720/4722/4724/4732 SubjectLogonId == Sysmon net1 LogonId == 0x30c6f
- [x] Q7 4732 MemberSid (...-1003) == 4720 TargetSid (...-1003)
- [x] Q8 Security 4698 SubjectLogonId == Sysmon schtasks LogonId == 0x30c6f; task action runs as SYSTEM (0x3e7) -> privilege jump user -> SYSTEM
- [x] Q9 hb.log writer PID 8832 (SYSTEM) == 4104 sync.ps1 PID 8832; staging writes all by PID 7396 (encoded PowerShell); zip written by tar.exe 8932
- [x] Q11 Sysmon 1 PID == Security 4688 NewProcessId (hex converted), same time, same command line, same logon ID
