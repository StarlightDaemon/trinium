# Corrections from the first pilot build (2026-12-13)

The pilot VM was built on 2026-12-12 and 2026-12-13 from the [plan](PILOT-VM.md) and the [run sheet](PILOT-BUILD-RUN.md). These are the places where those two documents were wrong or incomplete. They are listed by step and are not yet worked into the text of the plan and run sheet; apply them when following either.

Fixes that are already made elsewhere: the server-only admin listener is in `deploy/openbao/server.hcl`, the admin helper is `scripts/admin-session.py`, and the [runbook](PILOT-RUNBOOK.md) section E and the [server guide](SERVER.md) use them.

## Run sheet

| Step | Correction |
| --- | --- |
| 1. Read the cluster | The commands survey only the node they run on. To compare nodes, read every node through the cluster API in one read-only command: `pvesh get /nodes/<n>/status`, `/nodes/<n>/storage` and `/nodes/<n>/network` for each node. |
| 4. Create the VM | The settings were written for Proxmox VE 8 and are unchanged on VE 9. Add to the check list: `efidisk0` shows `ms-cert=2023k`, so the EFI disk trusts the 2023 Microsoft certificates (needs a current `pve-edk2-firmware`). |
| 5. Keep it out of backups | Do this **before** step 4. A backup job that covers all guests and runs between creation and exclusion copies the VM with its TPM state. Proxmox accepts an exclusion for a VM ID that does not exist yet. Backup files already stored under a reused VM ID belong to the earlier guest, not to this VM. |
| 6. Install Debian | The installer creates a swap partition. Removing swap needs the **partition** deleted (or its type changed), not only `swapoff`, the fstab line and `wipefs`: with only the signature wiped, systemd still makes a swap unit from the partition type and it fails at every boot. Remove `/etc/initramfs-tools/conf.d/resume` and run `update-initramfs -u` as well. |
| 7. Check the TPM | A minimal Debian 13 install lacks the TPM libraries, so `systemd-analyze has-tpm2` says `partial` and `systemd-creds --with-key=tpm2` cannot work. First run `apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64`. |
| Fixed address | When the VM is switched from DHCP to a fixed address in `/etc/network/interfaces`, dhcpcd empties `/etc/resolv.conf` at the next shutdown. Write the resolver file after the reboot (or stop dhcpcd first), then check DNS and time sync. |
| Fixed address | Debian's installer writes `127.0.1.1 <name>` to `/etc/hosts`. The server listens on the LAN address, so anything on the VM that uses the server's name (`bao`, `backup.sh`, the health check) is refused. Change that line to the fixed address. |
| Operator access | If the VM's firewall names an administration machine by address and that machine's DHCP address changes, SSH times out without a message. Give such a machine a fixed address or a DHCP reservation, or keep a second allowed path (`ssh -J <second allowed machine> <user>@<vm>`). |

## Plan

| Section | Correction |
| --- | --- |
| 2. Network and firewall | The first `systemctl enable --now nftables` stalls SSH sessions opened before the firewall existed. Before loading, arm a timed stop (`systemd-run --on-active=180 systemctl stop nftables`), reconnect with a new session, then cancel the timer. Use the same pattern for every later rule change. |
| 2. Network and firewall | The plan assumes a time server on the LAN. Without one, the NTP rule must allow UDP 123 to any address (see the comment in `nftables.example.conf`). |
| 2. Network and firewall | The `firewall=1` flag on the VM's network card takes effect only once the Proxmox datacenter firewall is enabled; until then the VM's own nftables is the only firewall. Enabling the datacenter firewall is cluster-wide and can lock out the web interface, so decide it deliberately and do not count on the VM flag before then. |
| 3.3 Packages | A minimal Debian 13 lacks `curl`, which `backup.sh` needs. Install it before the firewall closes outbound traffic. |
| 3.3 and 5. GRUB password | A GRUB password alone locks every boot entry, so the VM waits at the menu after each reboot and fails the unattended cold-boot gate. Put the superuser and `password_pbkdf2` in a new `/etc/grub.d/42_…` file and add `--unrestricted` to `CLASS=` in `/etc/grub.d/10_linux` (a package file: keep the local version when an update asks). Set `GRUB_DISABLE_RECOVERY=true`. The password is a secret, so this step is the operator's, not the agent's. |
| 3.6 Start the vault | The command is `bao operator validate-config -config=/etc/trinium/server.hcl`. The path alone exits with 3. |
| 3.7 Operator login | The package ships no administrator policy, and a small installation may have no existing human login. One workable model: no standing administrator; the initial root token does the setup in one sitting and is revoked; later admin work uses `scripts/admin-session.py` with two recovery keys. |
| 4, 8 and appendix B. Key custody | The two-drive escrow is one layout, not the only one. A single operator may prefer one protected store (for example a password manager); that trades separation for simplicity, so weigh what happens if that one store is lost or read. If every copy is lost, the fallback is to delete the App key at GitHub and rebuild, since nothing in the vault is irreplaceable. If the seal key is kept as hex text, convert it on the way in: `basenc --base16 -d \| systemd-creds encrypt …`. |
| Appendix B. Ceremony files | Files in `/dev/shm` are deleted by systemd-logind (`RemoveIPC=yes`, the default) when the account's last session on that machine ends. Create the folder at the start of each block and keep one session open. |
| Appendix B. Saved copies | Prove a saved CA key and its passphrase **at creation time**, while the working copy still exists: decrypt the saved copy and compare its public key with the CA certificate. |
| Appendix B. Requests | `openssl req` has no `-ext` option for showing a request (OpenSSL 3.5); use `-noout -text`. Make the backup identity's request explicitly (CN `trinium-backup`, client authentication, no alternative name) in the same VM session as the server key. |
| 3.17 and section 6 | The plan gives two times for the platform checks: section 6 says before the App key goes in at step 3.10, and the step table lists them at 3.17. Run the checks that break the VM on purpose (Secure Boot off, the seal credential deleted, the rebuild from escrow) before step 3.10, while the VM holds nothing real; repeat the restart, the cold boot and the client refusals at 3.17. |
| 8. DNS name | The plan assumes an authoritative DNS server on the LAN. A recursive resolver such as Unbound answers `home.arpa` from its own built-in empty zone, so an entry in a forwarder behind it is not seen: add the host override in the resolver itself. |

## Not changed in code yet

- `provision.py preflight` could name the missing TPM libraries, check that `curl` is present, and check that the server's name resolves to the listener address on the VM.
- `provision.py install` now writes a `server.hcl` with the admin listener. A server whose `server.hcl` was edited by hand to add it may be reported as a conflict if the text differs; compare before replacing.
