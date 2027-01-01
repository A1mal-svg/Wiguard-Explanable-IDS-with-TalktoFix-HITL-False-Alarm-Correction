# SQLite database

The repository includes a fresh, empty `wiguard_template.db` built from the actual WiGuard database schema. All user-data tables contain zero rows.

WiGuard copies this template into `wiguard.db` at the project root on first use, if no runtime database already exists. Existing runtime databases are never replaced. Alerts, network recordings, learned places, corrections and analysis history are written to that runtime database only. Git ignores it and associated journal files. Do not edit or commit a populated template.

On your own computer, back up any existing private runtime database before resetting or deleting it. Do not upload either a populated database or a backup to GitHub.
