---
title: Cluster and GPU monitoring
description: Inspect host health, resource usage, and NVIDIA GPU metrics.
---

## Check the cluster overview

Open **Cluster Overview** to see online nodes, average CPU load, memory utilization, and detected GPUs. Use the host table to identify which nodes are using the most resources.

## Review historical trends

Open the monitoring page and select a host. Change the time range to inspect usage trends. The control node collects CPU, memory, disk, and network metrics over SSH.

On nodes with NVIDIA drivers, WebOps queries `nvidia-smi` for GPU utilization, VRAM, temperature, and power. If GPU metrics are missing, confirm the command is available and returns data on that host.
