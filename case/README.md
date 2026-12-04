# Case files: the original run (30 November 2026)

Everything in this folder comes from the one run of the lab that the findings are based on. All times are UTC.

| Path | What it is |
|---|---|
| [`investigation_notes.md`](investigation_notes.md) | Analyst notes: key values, per-finding tables, IOC hashes, correlation checks |
| [`timeline/Q10_timeline_clean_39_events.csv`](timeline/Q10_timeline_clean_39_events.csv) | The unified attack timeline (39 events) exported from Splunk |
| [`timeline/Q10_timeline_raw_export.csv`](timeline/Q10_timeline_raw_export.csv) | The same query before noise removal (68 rows, including Windows background activity) |
| [`evidence/`](evidence/) | Artifacts and host state collected on the VM, the SHA256 manifest, and a script to check it |
| [`screenshots/`](screenshots/) | The screenshots below |

## Screenshots

| File | Shows |
|---|---|
| `S01_audit_policy_and_sysmon.png` | `enable_logging.ps1` output: Sysmon installed with the lab config, 7 audit subcategories on |
| `S02_splunk_data_check.png` | Q0: all six event log sources arriving in index `fc405` |
| `S03_baseline_prep_and_splunk_apps.png` | `stage0_prep.ps1` creating `it.contractor` and the fake finance files; the `fc405_lab` app in Splunk's apps folder |
| `S04_attack_simulation_all_pass.png` | `launch.ps1`: attack window 01:50:10–01:51:26, all 7 phase checks PASS |
| `S05_login_screen_shows_svc_backup.png` | The new `svc_backup` account on the sign-in screen |
| `S06_Q1_contractor_logons_4624.png` | Q1: `it.contractor` logons with linked filtered and elevated logon IDs |
| `S07_Q2_encoded_powershell_sysmon1.png` | Q2: the encoded PowerShell, PID 7396, logon ID `0x30c6f`, High integrity |
| `S08_Q3_decoded_payload_4104.png` | Q3: Script Block Logging recovers the decoded payload |
| `S08b_Q3_launcher_harness_4104.png` | Q3: the launcher's own script block (PID 1800), excluded from the attacker timeline |
| `S09a`, `S09b`, `S09c` | Q4: the process tree, from the encoded PowerShell to `tar.exe` |
| `S10_Q7_backdoor_account_security_vs_sysmon.png` | Q7: Security 4720/4732 joined to the Sysmon `net1.exe` processes by logon ID |
| `S11_Q8_scheduled_task_four_sources.png` | Q8: the scheduled task seen by Security, Task Scheduler and Sysmon |
| `S12_Q9_staging_and_archive.png` | Q9: staging writes and the `tar.exe` archive |
| `S13a`, `S13b` | Q10: the unified UTC timeline |
| `S14_Q11_sysmon_vs_4688_pid_hex.png` | Q11: the same processes in Sysmon 1 (decimal PID) and Security 4688 (hex PID) |

The VM runs inside VirtualBox, so the host's taskbar is visible at the bottom of each screenshot. The paths in them (`C:\FC405_Kit\...`) are where the kit sat on the VM during this run; the guide now uses `C:\NightShift\`.
