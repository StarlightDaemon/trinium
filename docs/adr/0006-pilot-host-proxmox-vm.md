# ADR 0006 — Pilot server on a Proxmox VM with a virtual TPM

Accepted on 2026-12-12. Supersedes the earlier plan for a small ARM board as the pilot host ([ADR 0005](0005-pilot-release.md) context, OL-013). The plan is [PILOT-VM.md](../operators/PILOT-VM.md).

## Context

The pilot was planned for a small ARM board with no TPM. The server guide protects the static seal key and the TLS key with `systemd-creds --with-key=tpm2`, so a host without a TPM needed a new, weaker procedure that was never written (release checklist D10, P1, P4). A Proxmox host can give a VM a virtual TPM 2.0.

## Decision

Run the pilot server in a dedicated QEMU/KVM virtual machine on Proxmox, with UEFI, Secure Boot and a virtual TPM 2.0, so the server guide applies as written. Not an LXC container (no virtual TPM, shared kernel). The ARM board is no longer the pilot host.

## Consequences

- The server is amd64, so the amd64 OpenBao, plugin and client packages are used; the ARM64 path stays built but untested on hardware.
- A Proxmox backup, snapshot or replica of the VM contains the disk and the TPM state together, which is a usable copy of the vault, and Proxmox keeps its backup-encryption key on the cluster. So the VM must have no Proxmox backup, snapshot or replication; recovery uses Trinium's own snapshots plus the escrowed seal key.
- The vTPM binding (PCR 7) protects against a copied disk, not against someone who can use the VM's console or boot media; that access must be limited, and a GRUB password narrows the console path. Shim or dbx updates change PCR 7 and require putting the seal key back from escrow.
- Proxmox administrators can read a running VM's TPM state; for the pilot they are trusted.
- A later move to another host rebuilds the server on a new VM and restores a snapshot with the escrowed seal key; it needs a virtual TPM on that host, or a new decision.
