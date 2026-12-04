# Investigation Notes — Operation Night Shift (FIN-WS01)

Analyst: <your name> · All times UTC · Index: `fc405`

Fill this in while you run the queries in `queries/investigation_queries.spl`.
A completed example from the original run is in `case/investigation_notes.md`.

## Key values

| Item | Value | Found with |
|---|---|---|
| Attack window START / END (UTC) | | `attack_window.txt` |
| Host | FIN-WS01 | |
| `it.contractor` SID | | Q1 `TargetUserSid` |
| Logon type | | Q1 |
| Filtered-token logon ID | | Q1 |
| **Elevated logon ID (attacker session)** | | Q1 / Q2 `logon_id` |
| Encoded PowerShell: time / PID / ProcessGuid | | Q2 |
| Encoded PowerShell parent process | | Q2 `ParentImage` |
| Base64 length (characters) | | Q2 `b64_length` |
| 4104 ScriptBlockId of decoded payload | | Q3 |
| Discovery commands seen (times) | | Q5 |
| `svc_backup` SID | | Q6 (4720 `TargetSid`) |
| 4720 time / 4732 time | | Q6 |
| Scheduled task registered (4698) time | | Q8 |
| Task first run (TaskScheduler 200/201) time | | Q8 |
| `wuc_cache.zip` created time / writer process | | Q9 |
| SHA256 `wuc_cache.zip` | | `SHA256_manifest.csv` |
| SHA256 `sync.ps1` | | `SHA256_manifest.csv` |
| SHA256 `diag.txt` | | `SHA256_manifest.csv` |

## Correlation checks (beyond timestamps)

- [ ] Q2 `logon_id` == Q1 elevated logon ID
- [ ] Q6 4720/4732 `actor_logon_id` == same elevated logon ID
- [ ] Q6 4732 `MemberSid` == 4720 `TargetSid` (same account)
- [ ] Q4 children all have `ParentProcessGuid` == Q2 `ProcessGuid`
- [ ] Q3 `ps_pid` == Q2 `ProcessId`
- [ ] Q11 Sysmon PID (decimal) == 4688 PID (hex converted)

## Anything unexpected (write it down)

-
