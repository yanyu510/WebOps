---
title: Data and middleware studio
description: Add database connections and work with SQL, Redis, and Kafka.
---

## Add a connection

Open **Data & Middleware Studio** and select an engine (**MySQL, StarRocks, PostgreSQL, SQLite, ClickHouse, Redis/Valkey, or Apache Kafka**). Run one-click auto-discovery or fill in the target address, credentials, and host/container/local execution mode.

- **`sudo` & user switching**: enable `sudo` or specify an OS/container user (such as `postgres` for local `sudo -u postgres psql` peer auth, or `docker exec -u`).
- **CLI arguments configurator**: probe `--help` options directly from the target binary and fine-tune custom flags in a validated editor.
- **Built-in Pure-Go SQLite**: operates local and remote SQLite files via embedded `modernc.org/sqlite` even when `sqlite3` is not installed on the target host.
- The sidebar displays each connection's host badge with a host filter dropdown, and read-only mode can be enabled whenever inspection-only access is needed.

## Choose a workspace

| Type | Common tasks |
| --- | --- |
| SQL | Drag-and-drop schema explorer, syntax highlight/autocomplete, **Execute Selection**, **inline row & Row View editing**, and CSV / dialect-aware SQL / JSON / JSONL export & import. |
| Redis / Valkey | Single-RTT paginated `SCAN`, visual & inline editors for all 6 data types, TTL management, quick console, and export/import. |
| Kafka | Topic & consumer group management, 2-step safe offset reset (`--dry-run` → `--execute`), message search, WebSocket Live Tail, and official perf benchmarks. |

Click **Open CLI** at any time to jump straight into an authenticated interactive client session inside WebOps Terminal.
