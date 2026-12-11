---
title: Add your first host
description: Test SSH access, establish host key trust, and add a server.
---

## Add and test a host

1. In **Hosts**, add a host and enter its address, SSH port, and login username.
2. Choose password or managed SSH key authentication. Assign a cluster if you want to group the host.
3. Select **Test Connection** before saving. If it fails, check the address, SSH port, and account permissions from the control node.
4. Save the host. From the host list, you can open a terminal or inspect its systemd services.

## Host key verification

WebOps records the SSH host fingerprint on first connection. A host reinstall or key rotation can change it. Verify the replacement fingerprint through a trusted channel before resetting the trust record in WebOps.

## Bulk import

Use batch import when you already have an inventory. After importing, review the ports and authentication settings, then test each host.
