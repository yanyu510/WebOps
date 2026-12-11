---
title: Networking and firewalls
description: Inspect exposed ports, compare rule snapshots, and use timed rollback.
---

## Inspect network and rules

In **Network & Firewall**, select a host. Open **Exposure & Net** to review listening ports, processes, active remote connections, and Docker mappings. To inspect access control for a container port, open **Docker** and review the `DOCKER-USER` rules.

## Save snapshots and compare versions

Open **Rules** to see the detected firewalld, nftables, or iptables configuration. Save the current state in **Versions** before editing. Compare a snapshot with the live rules before deciding whether to switch versions.

## Apply and confirm

With lockout protection enabled, WebOps starts a 60-second confirmation window when you apply rules or switch versions. Verify the management connection and target services, then select **Confirm Keep**. If the timer expires, the remote host attempts to restore the previous rules automatically.

## Simulate traffic and test connectivity

In **Diagnostics**, enter a source IP, destination port, and protocol to see how the current rules would handle that packet. To test actual reachability, select managed hosts and a destination port, then review the connectivity matrix.
