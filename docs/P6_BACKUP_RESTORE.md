# P6: back up and restore the lab data

Git holds the code. It does **not** hold the lab data: investigation
checkpoints, adaptive runs, acceptance case folders, the remediation lab and the
audit log. `backup_restore.py` covers those.

## Run a drill (recommended first)

Pick a backup folder **outside** the repository and outside
`%LOCALAPPDATA%\SecureAgenticAISOC`, ideally on a USB drive or another disk.

```powershell
.\.venv\Scripts\python.exe backup_restore.py inventory
.\.venv\Scripts\python.exe backup_restore.py drill --to "$env:USERPROFILE\SOC-backups"
```

The drill backs up, verifies, restores into a scratch folder next to the
backup, loads every checkpoint and audit line from the restored copy, writes
`drill-receipt.json` into the backup set, deletes the scratch copy and prints
the receipt. Live data is only read. It is safe while the API is running.

Expected: `"result": "passed"`, `"threads_failed": 0`,
`"audit_lines_unparseable": 0`.

## Everyday commands

| Command | Use |
| --- | --- |
| `backup --to <folder>` | New backup set `soc-backup-<UTC time>` |
| `verify <set>` | Check every file against the manifest |
| `restore <set> --to <new empty folder>` | Restore a copy; never overwrites |

To use a restored copy, stop the API and MCP, then point the platform at it in
that window, for example
`$env:SOC_STATE_DB_PATH = "<restored>\state\investigations.sqlite3"`. Restore
**everything from one set**: the checkpoint freshness and progress
authorities are designed to flag state older than their record.

## Limits

- Backups are **not encrypted**. Keep them on a BitLocker-protected drive or
  another encrypted location, and treat them as private: they hold lab
  investigation data.
- Audit-integrity stores are refused with a clear error, not skipped.
- Run leases are transient and not backed up.
- No schedule: run `backup` after significant work, and keep a copy off the
  laptop.
