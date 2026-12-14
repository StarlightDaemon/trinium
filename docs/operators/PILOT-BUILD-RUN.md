# Pilot VM build: guided run sheet

> **Worked example.** A run sheet for building the example server together with a coding agent. `client-host` stands for the machine the agent works from; "the operator" owns the deployment. See the [plan](PILOT-VM.md) for the placeholders.

A step-by-step script for building the pilot VM together: the operator at the Proxmox web interface or shell, an agent on client-host. Each step says what the operator does, what they paste back, and what the agent checks before the next step. It covers creating the VM up to the agent having SSH access; from there the [pilot server plan](PILOT-VM.md) section 3 continues at step 3.1.

**Read [the corrections from the first build](PILOT-BUILD-CORRECTIONS.md) first.** The build of 2026-12-13 found steps below that are wrong or incomplete; they are listed there by step and are not yet worked into this text.

Ground rules: every command that changes Proxmox is shown to the operator first and run by them; the agent never sees a secret; the operator can stop at any step, and nothing before the key ceremony is hard to undo (once the VM exists, `qm destroy <vmid>` removes it and its TPM state).

## Prepared beforehand

- **Installer:** `debian-13.8.0-amd64-netinst.iso`, SHA-512 `825d85a068532854f81c2d99a1890d8dfa969beeafd2ace976d86fb22ca5a3b0e4012f8b681682e668db3b883bd5f4e3dcdbdb2685f945a27aef0230558eaadb`. Checked on 2026-12-12: Debian's `SHA512SUMS` carries a good signature from the Debian CD signing key `DF9B 9C49 EAA9 2984 3258 9D76 DA87 E80D 6294 BE9B`, which matches the fingerprint on debian.org/CD/verify.
- **VM settings and commands:** the plan's section 1 and appendix A.

## Step 1. Read the cluster (the operator, read-only)

In the Proxmox web interface open a shell on any node (node, then `>_ Shell`) and paste this block. It changes nothing.

```sh
pveversion
pvesh get /cluster/nextid
pvesh get /cluster/resources --type node --output-format text
pvesm status
ip -br addr
grep -E '^(auto|iface)|bridge-ports|bridge-vlan-aware|address|gateway' /etc/network/interfaces
pve-firewall status
cat /etc/pve/jobs.cfg 2>/dev/null
cat /etc/pve/replication.cfg 2>/dev/null
```

**Paste back** the whole output.

**Agent checks and decides:** the Proxmox version (VE 8 or later for the appendix A options); the node with the most free memory that has local VM storage (normally `local-lvm`) and an ISO storage; the next free VM ID; the bridge of the server LAN; whether the datacenter firewall is on (if it is off, the VM firewall waits; see the plan's appendix A caution); which backup jobs would include a new VM (any job with `all 1`). The agent then proposes an address in the LAN's subnet and writes the exact commands for steps 2 to 4 with all values filled in.

## Step 2. Confirm the address (the operator)

**Do:** look in the router's DHCP settings and confirm the proposed address is outside the range it hands out (or add a reservation for it). Then, in the node shell, `ping -c 2 -W 1 <proposed address>` and check that nothing answers.

**Paste back:** "outside the DHCP range" (or the range itself) and the ping output.

## Step 3. Download the installer (the operator)

**Do:** in the web interface, the chosen node, then its ISO storage, then **ISO Images**, then **Download from URL**:

- URL: `https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso`
- Hash algorithm: SHA-512, checksum: the value above
- Verify certificates: on

If the URL gives "not found", Debian has published a newer point release; tell the agent, which checks the new file's signature the same way and gives a new name and checksum.

**Paste back:** the task log's last lines (it must end with the checksum verified and `TASK OK`).

## Step 4. Create the VM (the operator)

**Do:** in the shell of the chosen node, paste the `qm create` command the agent wrote (appendix A with the values filled in), then:

```sh
qm config <vmid>
```

**Paste back:** the `qm config` output.

**Agent checks:** `bios: ovmf`, `machine: q35`, `efidisk0` with `efitype=4m` and `pre-enrolled-keys=1`, `tpmstate0` with `version=v2.0`, 2 cores, 2048 MB with `balloon: 0`, the disk size and storage, `net0` with `firewall=1` on the right bridge, `agent: enabled=0` or absent, `onboot: 1`.

## Step 5. Keep it out of backups (the operator, only if step 1 showed a job that would include it)

**Do:** the agent writes the exact command for each such job, adding this VM ID to that job's existing exclusions (for example `pvesh set /cluster/backup/<job id> --exclude <existing ids>,<vmid>`), so no other VM's setting changes. Run it, then `cat /etc/pve/jobs.cfg` again.

**Paste back:** the new `jobs.cfg`. **Agent checks** that the VM is excluded and nothing else changed.

## Step 6. Install Debian (the operator, in the VM's console)

**Do:** start the VM (`qm start <vmid>` or the Start button), open its **Console**, choose **Install** (not graphical), and answer:

| Installer question | Answer |
| --- | --- |
| Language, location, keyboard | yours |
| Network | let it use DHCP for now (the agent sets the fixed address later) |
| Hostname, domain | `trinium`, `home.arpa` |
| Root password | **leave empty** (this disables root login and gives the next user `sudo`) |
| User | full name `Trinium admin`, user name `<admin-user>`, a strong password saved in your password manager |
| Partitioning | Guided, use entire disk, all files in one partition (the agent removes swap afterwards) |
| Software selection | only **SSH server** and **standard system utilities**; untick every desktop |
| GRUB | install to the disk |

When it says installation complete, let it reboot.

**Paste back:** "installed".

## Step 7. Take out the installer and check the TPM (the operator)

**Do:** in the node shell, `qm set <vmid> --ide2 none,media=cdrom`. In the VM's console, log in as `<admin-user>` and run:

```sh
sudo bootctl status 2>/dev/null | grep -i 'secure boot'
ls -l /dev/tpmrm0
systemd-analyze has-tpm2
ip -br addr
```

**Paste back:** the output.

**Agent checks:** "Secure Boot: enabled", `/dev/tpmrm0` present, `has-tpm2` reports yes for firmware, driver and system, and the VM's current DHCP address. If Secure Boot is off or no TPM appears, stop: the VM settings are fixed with `qm set` and the VM rebooted, before anything else is installed.

## Step 8. Give the agent SSH access (the operator)

**Do:** the agent shows its public key (one line starting with `ssh-ed25519`, and its fingerprint; the key pair is made for this VM only). From your own computer, where pasting works, run `ssh <admin-user>@<the VM's current address>`, log in with the password, and paste:

```sh
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '<the agent key line>' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
```

Then allow `sudo` without a password for the build only. Appendix B needs it for the key ceremony. **Remove the file when the build is finished** (`sudo rm /etc/sudoers.d/trinium-build`), and take the agent's key out of `authorized_keys` when it no longer needs access:

```sh
echo '<admin-user> ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/trinium-build && sudo chmod 440 /etc/sudoers.d/trinium-build && sudo visudo -c
```

**Paste back:** the last line (`parsed OK`).

**Agent checks:** it can log in with its key and `sudo -n true` works. From here the agent continues with the plan's section 3: it sets the fixed address, asks the operator for the DNS record, removes swap, then runs step 3.1 (`provision.py preflight`). The next step that needs the operator is the Proxmox firewall file (plan section 2 / appendix A) and then the key ceremony evening (appendix B).
