# Evidence and chain of custody

`lab/investigation/collect_evidence.ps1` ran on FIN-WS01 at **2026-11-30 02:19:51 UTC**. It exported the event logs, copied the attacker's artifacts and the host's logging state, and hashed every collected file into [`SHA256_manifest_collected_2026-11-30T02-19-51Z.csv`](SHA256_manifest_collected_2026-11-30T02-19-51Z.csv) (27 files). After the files were copied off the VM, all 27 were checked again: **27 of 27 match**.

This folder keeps the layout the script produced, so the paths in the manifest (`artifacts\...`, `host_state\...`, `raw_logs\...`) resolve from here. **None of these files have been edited.** Git is told not to change their line endings (see `.gitattributes`), because one changed byte would break the hash.

| Folder | Contents |
|---|---|
| `artifacts/` | What the intrusion left in `C:\ProgramData\WinUpdCache` (`diag.txt`, `sync.ps1`, `hb.log`, `wuc_cache.zip`), the task as `schtasks /query /xml` and as the raw task file, and the PowerShell transcripts |
| `host_state/` | Audit policy, active Sysmon config, PowerShell logging and 4688 command-line policies, local users and administrators, root scheduled tasks, system info |
| `raw_logs/` | **Not stored in the repository.** The six EVTX exports (Security, Sysmon, PowerShell Operational, Windows PowerShell, Task Scheduler, System; 21 MB) are in `evtx_raw_logs.zip` on the GitHub release page |

`wuc_cache.zip` is the archive the "attacker" built. It holds three CSV files of invented finance data and `diag.txt`; nothing in it is real.

## Check the hashes

With Python 3, from the repository root:

```
python case/evidence/verify_hashes.py
```

Without the release download it reports 21 of 27 files and lists the six EVTX files as missing. To check those too, extract `evtx_raw_logs.zip` into this folder (it creates `raw_logs/`) and run the script again.

With PowerShell, from this folder:

```powershell
Import-Csv .\SHA256_manifest_collected_2026-11-30T02-19-51Z.csv | ForEach-Object {
    if (-not (Test-Path $_.File)) { $s = 'MISSING' }
    elseif ((Get-FileHash $_.File -Algorithm SHA256).Hash -eq $_.Hash) { $s = 'OK' }
    else { $s = 'MISMATCH' }
    '{0,-9}{1}' -f $s, $_.File
}
```

## Time zones

Windows stores event times in UTC, and Splunk was set to display UTC, so every time in the notes, queries and screenshots is UTC. The VM's own display time zone was Pacific (UTC−8), so names and dates that Windows wrote as local time are 8 hours behind: the transcript folder `PSTranscripts/20261129/`, the transcript file names, and the registration date in the task XML. 17:50 local on 29 November = 01:50 UTC on 30 November.

`investigation_notes.md` says the manifest was written with one harmless error: the first version of `collect_evidence.ps1` tried to hash the manifest while writing it. The manifest itself is complete, and the script in `lab/investigation/` lists the files before hashing them.
