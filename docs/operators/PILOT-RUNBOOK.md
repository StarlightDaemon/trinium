# Pilot server runbook: first boot, daily care and recovery

For the pilot server built from the [pilot server plan](PILOT-VM.md). Written with the plan on 2026-12-12. Not every section has been rehearsed; see Rehearsals at the end. Each section says who does what: **the operator** for anything with an escrow drive, the Proxmox console, GitHub or an approval; **agent** for the rest, over SSH to the VM and on client-host.

## Who holds which key (example layout)

This is the layout the plan's appendix B produces. Other layouts are possible; what matters is the last paragraph of this section.

| Where | What it holds | Needed for |
| --- | --- | --- |
| Escrow drive 1 | seal key, Trinium CA key (passphrase-protected), recovery key 1 | putting the seal key back (sections C and D), signing certificates, making a new root token |
| Escrow drive 2, kept somewhere else | the same seal key and CA key, recovery key 2 | the same, if drive 1 is lost |
| A third protected store, such as a password manager | recovery key 3, the CA key's passphrase | a new root token (with one drive's key), signing certificates |
| client-host | the daily snapshot copies, the pull key | rebuilding the vault (section D) |
| the VM | the running vault; its keys only inside the virtual TPM | normal work |

Either drive together with a snapshot is enough to open everything the vault holds, so store each drive as carefully as the vault itself, never both in one place, and never next to client-host. Any two of the three recovery keys make a new root token; one alone does nothing.

## A. First boot after the build

The agent checks, in this order, and records the output (statuses only, never a token) in a private record outside the repository:

1. From the deployment package folder on the VM, `python3 -I scripts/provision.py preflight`: every line `ok`.
2. `systemctl status trinium-openbao` is active, and `BAO_ADDR=https://trinium.home.arpa:8200 BAO_CACERT=/etc/trinium/ca.pem bao status` shows `Sealed false`.
3. `nft list set inet trinium github_api4` lists GitHub's ranges; `systemctl list-timers 'trinium-*'` shows the backup and egress timers.
4. On client-host: `python3 -I scripts/health.py --config /etc/trinium/health.json` gives only `ok` lines (the backup line appears after the first pull, the morning after).
5. On client-host as the client: `triniumctl doctor`, then `git ls-remote` on the pilot repository.

If any of these fails, stop and see the matching section below.

## B. Daily and weekly care

The [upkeep calendar](UPKEEP.md#calendar) applies. For this VM in particular:

- **Daily, automatic:** a snapshot on the VM and, a few hours later, the pull to client-host (the packaged timers: `daily` on the VM, 04:20 on the pulling machine, each in local time), and the health check every five minutes. Nothing to do while `health.py` stays `ok`.
- **Weekly, agent:** `systemctl --failed` on the VM and on client-host; the request queue (`grants.py pending`); the grant history (`grants.py history`).
- **Monthly, agent with the operator's yes:** the OS update window from the plan's section 8. If `shim-signed` or a Secure Boot revocation list update is among the upgrades, the operator has an escrow drive ready before the reboot (section C).

## C. The vault does not start after a reboot or an update

**Symptom.** `health.py` reports `server: sealed` or `not reachable`, and `journalctl -u trinium-openbao` shows the seal key credential could not be decrypted.

**Cause.** The Secure Boot state (PCR 7) changed, usually after a shim or dbx update, so the virtual TPM no longer releases the seal key. Nothing is lost.

**Steps.**
1. *Agent:* confirm the cause in the journal, and that nothing else changed (`provision.py preflight`).
2. *The operator:* plug in either escrow drive at the operator station and run the seal key command from the plan's appendix B (the `ssh ... systemd-creds encrypt ... < trinium-seal-generation-1.bin` line). It replaces the credential with one bound to the current PCR 7.
3. *Agent:* `systemctl restart trinium-openbao`, then the first-boot checks 2 to 5.

## D. The VM is lost or its disk is damaged

**Symptom.** The VM is gone, does not boot, or its data is unreadable. Clients get `OpenBao request failed`.

**What you lose.** Changes since the newest snapshot on client-host, at most about a day: grants or revocations made since then, and any request filed since then.

**Steps** (about an hour; the recovery guide's [restore procedure](RECOVERY.md#rehearse-a-restore) is the reference):

1. *Agent, on client-host:* pick the newest copy in `/var/lib/trinium-snapshots`, check it with `gzip -t` and that `tar -tzf` lists `SHA256SUMS`, and note its time.
2. *The operator:* create a new VM exactly as in the plan's appendix A (a new VM ID is fine), install Debian, give the agent SSH access.
3. *Agent:* plan steps 3.1 to 3.3 (`provision.py preflight`, then `install`).
4. *The operator, with an escrow drive:* put the **same** seal key into the new VM with the appendix B command (not a new one), make a new server TLS key on the VM and sign its certificate with the Trinium CA for the same name, `trinium.home.arpa`. Clients need no change.
5. *Agent:* start the service and initialize the empty vault with a throwaway quorum (`bao operator init -recovery-shares=1 -recovery-threshold=1`); this temporary root token and key are only for the next step and are discarded afterwards.
6. *Agent:* from a machine the firewall allows to reach port 8200 (the new VM itself will do), run `bao operator raft snapshot restore <file>` with that temporary token; if OpenBao refuses because the snapshot came from another cluster, `bao operator raft snapshot restore -force <file>`. The vault now holds the old data, with the **original** recovery keys and operator logins; the temporary ones stop working.
7. *Agent:* first-boot checks 2 to 5.
8. *Agent, then the operator:* catch up on the lost day:
   - the restored `grants.py history` ends at the snapshot time, so compare it with what the operator approved or revoked after that;
   - revoke again anything revoked since then (`grants.py revoke <role> --set <set> --now`, or `--all`);
   - if the GitHub App key was rotated since then, rotate it again (server guide, [Rotate the App private key](SERVER.md#rotate-the-app-private-key)).
9. *The operator:* if the old VM still exists, delete it and its TPM state in Proxmox.

## E. Operator access is lost, or a root token is needed

**Steps.**
1. *The operator:* with two of the three recovery keys (from any two of the three places), on the VM run `python3 -I scripts/admin-session.py <job> [-- <job> ...]` and enter both keys at its hidden prompts. It makes a root token on the VM-only admin listener (`127.0.0.1:8210`), runs the jobs (`bootstrap.py`, `grants.py`, or `app-config`) and revokes the token. `bao operator generate-root` does not work here: OpenBao 2.7.3 needs a token for it and refuses the recovery-key route on the normal listener. The confirmation prompts accept only lowercase `yes`.
2. *Agent:* check the result without a token: `health.py`, and `triniumctl doctor` on a client. The helper has already revoked its token.

## F. An escrow drive is lost or may have been copied

The seal key, the CA key (protected by its passphrase) and one recovery key are on it. One recovery key alone is harmless; the seal key matters only together with a snapshot or the VM's disk, which is why those are kept elsewhere.

**Steps** (not rehearsed; a careful evening's work):
1. *Agent and the operator:* rotate the seal to a new generation, as in the recovery guide's [Rotate the static seal](RECOVERY.md#rotate-the-static-seal), with new bytes on two new drives; then remove the old generation once every snapshot taken under it has aged out of the pull's history (8 weeks) or been deleted.
2. *The operator:* replace the recovery keys with OpenBao's recovery-key rekey (`bao operator rekey -target=recovery`), using two remaining keys.
3. *The operator:* if the CA passphrase may also be known, make a new Trinium CA and re-issue the server and machine certificates.

## G. A client machine or an agent's host may be compromised

**Steps.** *The operator* (approver duty): `grants.py revoke <role> --all --now` (with that machine's role) to end its open windows and revoke tokens at GitHub; *agent:* withdraw that machine's role as in [Withdrawing a machine with app routes](SERVER.md#withdrawing-a-machine-with-app-routes); remove its address from the firewall allowlists. If the GitHub App key could have been reached (it never leaves the VM), rotate it too.

## H. The health check says the backup is old

**Cause.** Usually the pull did not run or could not connect.

**Steps.** *Agent, on client-host:* `journalctl -u trinium-snapshot-pull` gives one line saying why (for example a changed host key, or the VM being down). The VM keeps its newest 14 snapshots, so nothing is lost while this is fixed. A changed host key is only expected after a rebuild (section D): check the new fingerprint on the VM's console before updating `/etc/trinium/snapshot-pull.known_hosts`.

## I. client-host is lost

The VM is unaffected and keeps 14 days of snapshots. Set up the pull again on a replacement machine (plan step 3.14), with a new pull key, and give the new public key to `provision.py install --pull-key` on the VM (it refuses to overwrite the old key file: move the old one aside first).

## Rehearsals

Within the first month, and before the vault holds anything that matters, rehearse section D on a throwaway VM and section C on the pilot VM (this is the plan's section 6). Record how long each took.
