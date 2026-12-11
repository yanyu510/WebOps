---
title: Data and middleware studio
description: Add database connections and work with SQL, Redis, and Kafka.
---

## Add a connection

Open **Data & Middleware Studio**, choose an engine, and enter the target address and credentials. Select the managed host, container, or local execution mode based on where the native client is installed. Test the connection before saving and enable read-only mode if you only need to inspect data.

## Choose a workspace

| Type | Common tasks |
| --- | --- |
| SQL | Browse table schemas, run queries, and inspect or export results. |
| Redis / Valkey | Scan keys and inspect their values, types, and expiry. |
| Kafka | Inspect topics and consumer groups and browse messages. |

WebOps uses the native client in the selected environment. If a connection fails, check the client path and credentials, and verify that the target is reachable from that environment.
