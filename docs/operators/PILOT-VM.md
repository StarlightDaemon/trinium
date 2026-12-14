# Pilot server plan: a dedicated VM on Proxmox

> **Worked example.** This is the plan for one pilot deployment, kept as an example of a complete installation. `client-host` stands for the one enrolled client machine, which in this example also pulls the snapshots and runs the health check; "the operator" is the person who owns the deployment and holds every secret. Addresses, node and storage names are placeholders.

Plan, written 2026-12-12, before the first build. Decision record: [ADR 0006](../adr/0006-pilot-host-proxmox-vm.md). The pilot server is a dedicated virtual machine on a Proxmox cluster with a virtual TPM 2.0. The [server guide](SERVER.md) is the procedure; this document fixes the choices it leaves open for this host and says who does each step.

**Read [the corrections from the first build](PILOT-BUILD-CORRECTIONS.md) first.** The build of 2026-12-13 found steps below that are wrong or incomplete; they are listed there by step and are not yet worked into this text.

Who does what:

- **The operator** — anything in the Proxmox web interface, the network firewall, GitHub, every secret (seal key, TLS key, recovery shares, root token, App private key) and every approval.
- **Agent** — once the VM exists and the operator has given an agent SSH access to it (and only to it), the steps marked *Agent*. An agent never sees a secret: steps that handle one are the operator's even when they run on the VM.

Values in angle brackets are facts read off the cluster at build time; every other choice is settled in [section 8](#8-settled-defaults).

To build it together, follow the [guided run sheet](PILOT-BUILD-RUN.md) (VM creation to agent access), then section 3 below. After the build, day-to-day care and every recovery case are in the [pilot server runbook](PILOT-RUNBOOK.md).

## The operator's part, in plain words

Everything else is done by an agent. These are the only things that need you, in order. Set aside about two hours, with both escrow drives at hand.

1. **Make the VM.** Paste the command from appendix A into the Proxmox shell, with the values the agent reads off the cluster for you. Install Debian 13 from the ISO, create one admin user, and give the agent that user's SSH access. Then take the ISO out of the virtual CD drive.
2. **Firewall in Proxmox.** Save the rule file from appendix A. If the cluster firewall is off, let the agent check the host rules with you first.
3. **Two escrow drives, one evening.** Follow appendix B with the agent disconnected:
   - make the Trinium CA (one passphrase, saved in your password manager);
   - make the seal key and send it into the VM;
   - make the server key on the VM and sign its certificate;
   - start the vault and initialize it, putting one recovery key on each drive and one in your password manager.
   Afterwards, store the drives in two different places.
4. **GitHub.** Create the pilot GitHub App with the permissions the agent lists, install it on the one pilot repository, protect that repository's main branch, and load the App key into the vault with the one command in step 3.10. Then delete the key file.
5. **Say yes when asked.** The agent asks before it opens the firewall to your machines, before it changes anything on client-host, and before each write window.
6. **Power test.** When the agent asks, shut the VM down fully in Proxmox and start it again, so the cold-boot test runs without anyone logging in.
7. **Keep it that way.** Never back up, snapshot or replicate this VM in Proxmox. Once a month, when the agent says an update needs it, have an escrow drive ready.

## 1. The VM

| Setting | Value | Why |
| --- | --- | --- |
| Type | QEMU/KVM virtual machine, not an LXC container | A container shares the host kernel and cannot have a virtual TPM |
| Name, ID | `trinium`, the next free VM ID | Section 8 |
| Node | `<node>`; pin it there (no HA group) for the pilot | A single node keeps the TPM state in one place |
| OS | Debian 13 (trixie) amd64, minimal, no desktop | Same OS family and systemd (257) as the lab; `systemd-creds --with-key=tpm2` is supported |
| Machine, firmware | `q35`, BIOS **OVMF (UEFI)** | A vTPM is only measured into PCRs with UEFI |
| EFI disk | Add, **pre-enrolled keys on** (Secure Boot enabled) | The seal key is bound to PCR 7, the Secure Boot state; see section 5 for what that does and does not protect |
| TPM | **Add TPM State, version v2.0** | Required by the server guide's step 3 |
| CPU | 2 vCPU, type `x86-64-v2-AES` (or `host` if the VM never migrates) | OpenBao is light; AES-NI for TLS |
| Memory | 2 GiB, ballooning off | Stable memory; no swap is used (below) |
| Disk | 20 GiB, VirtIO SCSI single, on local storage of the pinned node; discard on | Raft data, audit log and local snapshots are small |
| Swap | none inside the VM | The service unit sets `MemorySwapMax=0`; no swap avoids secrets on disk |
| Network | one VirtIO NIC on the server LAN `<vlan/bridge>`, static address `<ip>`, DNS name `trinium.home.arpa` | The name goes into the server certificate and `server.hcl` |
| Proxmox firewall | on for this VM (rules in section 2) | Second layer behind the network firewall |
| Guest agent | off for the pilot | It lets the host run commands in the guest; not needed |
| Backups, snapshots, replication | **none** for this VM: no vzdump job, no `qm snapshot`, no replication job, see section 5 | Each of these copies the TPM state with the disk |

*The operator:* create the VM with these settings (the command is in [appendix A](#appendix-a-proxmox-commands-for-the-operator)), install Debian from the official ISO (verify its checksum and signature), create one admin account with SSH key login only, and tell the agent the address.

## 2. Network and firewall

Inbound to the VM:

| Port | From | Purpose |
| --- | --- | --- |
| TCP 8200 | During set-up: the operator station only. After initialization: the operator station, the enrolled client machines `<list, e.g. client-host>`, the health-check host and the notifier host | OpenBao API (client-certificate TLS) |
| TCP 8201 | nobody | Cluster port; single node |
| TCP 22 | the operator station, the host that pulls the snapshots (step 3.14), and the agent's host while the operator allows it | Administration and the daily snapshot pull |

Outbound from the VM: TCP 443 to `api.github.com` (token minting), DNS to the LAN resolver, NTP to the LAN time source. Everything else denied. OS updates: either open the Debian mirror for a maintenance window and close it again, or use a LAN apt proxy; the operator chooses.

Set the rules in three places: the network firewall and the Proxmox VM firewall (*the operator*; appendix A has a Proxmox rule file), and inside the VM with nftables (*Agent*). The VM's ruleset is `deploy/openbao/nftables.example.conf`. Firewalls cannot match a host name, so outbound HTTPS inside the VM is limited to GitHub's published API address ranges, loaded by `scripts/github-egress.py`. Loading the ruleset empties those sets, so a drop-in for `nftables.service` (`nftables-trinium-egress.conf`, installed by `provision.py`) reloads them after every start or reload, and the `trinium-egress` timer refreshes them daily. Use `systemctl reload nftables`, never restart: Debian's stop step removes all rules for a moment. The loader accepts only public ranges no wider than /16 (IPv4) or /24 (IPv6), refuses the whole list on one bad entry, and keeps a DNS answer only if GitHub's published list covers it. The Proxmox layer allows outbound 443 more broadly, and the VM's own ruleset narrows it to GitHub. Tested locally (`tests/egress_test.py`): the ruleset with loaded ranges passes `nft -c` and a broken file fails it; malformed, too wide and private lists are refused; resolved addresses outside the published ranges are dropped. It also runs the DNS step with fixed answers (private and link-local answers dropped, a private-only answer refused). The test checks syntax and the loader's choices, not the firewall's behaviour on a running host.

## 3. Install, in the order of the server guide

| # | Step | Who |
| --- | --- | --- |
| 3.1 | `python3 -I scripts/provision.py preflight`: UEFI with Secure Boot, TPM 2.0 usable by systemd, no swap, systemd version, clock synchronised, OpenBao version | Agent |
| 3.2 | Download OpenBao 2.7.3 amd64, run `scripts/verify-server.sh`, install `/usr/local/bin/bao` (server guide step 1) | Agent |
| 3.3 | Set a GRUB password and remove the installation ISO (section 5). From the 1.0.0 deployment package (checked against the digest table in the [release checklist](../RELEASE-CHECKLIST.md)): `python3 -I scripts/provision.py install --package <dir> --address <ip> --name <dns name>` creates the service accounts and the directories and installs `server.hcl` with this VM's address and name, the units, `backup.sh`, the firewall loader and examples. It never writes a credential and starts nothing; it stops before writing anything if a file already exists with other contents (step 2). Then install the reviewed firewall ruleset as `/etc/nftables.conf` and enable `nftables` and `trinium-egress.timer` | Agent |
| 3.4 | Create the dedicated Trinium CA on the operator station ([appendix B](#appendix-b-key-ceremony-commands-for-the-operator-step-35)); it signs the server request made in step 3.5 | **The operator**, following appendix B (the CA key is a secret) |
| 3.5 | Seal key ceremony: generate 32 random bytes on a trusted machine, escrow them (section 4), and stream them into `systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=7 --name=seal-key - /etc/credstore.encrypted/trinium-seal-key` on the VM; encrypt the TLS key the same way under the name `tls-key` (step 3) | **The operator** |
| 3.6 | `bao operator validate-config`, enable and start `trinium-openbao.service`, check it is listening and sealed-or-uninitialized as expected (step 4) | Agent |
| 3.7 | `bao operator init` with recovery shares (appendix B; no PGP for this one-person pilot, section 8); set up the operator login; revoke the root token (step 5) | **The operator** |
| 3.8 | Verify and install the plugin, `scripts/bootstrap.py check`/`apply --arch amd64` with an admin token the operator types at the prompt | Agent runs, the operator types the token |
| 3.9 | GitHub App for the pilot: create it with the least permissions needed, install it on the one pilot repository, protect that repository's main branch | **The operator** |
| 3.10 | Load the App key: `bao write trinium-github/config app_id=... prv_key=@<file>`, then delete the file (server guide "Configure the App on the mount") | **The operator** |
| 3.11 | Request limit: `bao write sys/quotas/rate-limit/trinium-requests 'path=trinium/data/requests/*' rate=6 interval=1m` | Agent, with an operator token from the operator |
| 3.12 | `grants.py define` for the pilot repository; machine role and certificate for client-host (`bootstrap.py machine`) | Agent prepares, **the operator** confirms the prompts |
| 3.13 | Open the inbound allowlist to the enrolled machines (section 2) | **The operator** |
| 3.14 | Backups: `backup.sh`, its certificate and timer on the VM (the pull account exists since step 3.3; once the key below exists, run `provision.py install` again with `--pull-key <public key file>` to install that key with its restriction); on client-host a `trinium-pull` account and group, its SSH key in `/etc/trinium/snapshot-pull.key`, the VM's host key in `/etc/trinium/snapshot-pull.known_hosts` (checked against the fingerprint shown on the VM's console with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), `snapshot-pull.py`, `/etc/trinium/snapshot-pull.conf` and the `trinium-snapshot-pull` timer; the health check's account joins the `trinium-pull` group (section 8) | Agent; **the operator** approves the change on client-host |
| 3.15 | Health check on another host (client-host): `health.py` with its timer, `expected_version` 2.7.3, the backup folder | Agent |
| 3.16 | Client: install the 1.0.0 package on client-host, enroll, add the route, run `triniumctl doctor`, a read and (with the operator's window approval) one write | Agent; **the operator** approves the window |
| 3.17 | Pilot checks from the [acceptance guide](ACCEPTANCE.md#pilot-decision): client refusals, a restart, a full power-off and cold boot with no operator present, then a restore rehearsal (section 6) | Agent runs, the operator powers the VM off and on in Proxmox |

Stop and report on any surprise, as the acceptance guide's stop conditions say.

## 4. How the two key secrets get in, and where they are kept

- **Seal key (32 bytes).** Generated by the operator on a trusted machine, never on the agent's host. Two escrow copies outside the VM and outside Proxmox storage: two removable drives kept apart, as appendix B does it (a password manager that stores binary files can replace one drive). Inside the VM it exists only encrypted by the vTPM, bound to PCR 7. With the escrow copy a new VM can be built and the vault restored from a snapshot; without it, a snapshot cannot be opened. Record the generation ID (`generation-1`) with it.
- **GitHub App private key.** Downloaded by the operator from GitHub, written into OpenBao from a protected file (step 3.10), then deleted. GitHub keeps only the public half; if it is ever lost, generate a new key at GitHub (server guide "Rotate the App private key").
- **Recovery shares and root token.** The server guide's general procedure PGP-encrypts them at `init` to holders the operator names. This one-person pilot uses three plain shares kept in three places instead (section 8 and appendix B); they need the same care as the seal key escrow.

## 5. Backups, and what the virtual TPM does and does not protect

There are two kinds of backup, and they protect different things.

- **Trinium's own snapshots (use these).** `backup.sh` takes a Raft snapshot on a timer with its own read-only certificate, and client-host pulls it off the host (section 8). A snapshot alone cannot be read: restoring it needs the seal key from escrow. This is the backup the recovery guide is written for.
- **Proxmox copies of the VM (none).** A vzdump backup, a `qm snapshot` and a replication job all copy the TPM state together with the disk; a snapshot taken with RAM also contains the unsealed keys from memory. Anyone who can read such a copy can start a VM whose vTPM releases the seal key: a working copy of the vault. The acceptance guide's gate 3 fails exactly in that case. So this VM has no backup job, no snapshots and no replication. Proxmox's own backup encryption does not change this, because Proxmox keeps that key on the cluster. A rebuild from escrow plus a Trinium snapshot replaces a whole-VM backup (section 8).

**What the vTPM binding protects, and what it does not.** The seal key is sealed to the virtual TPM and to PCR 7 (the Secure Boot state). That stops it being read from a copy of the disk alone, or from the VM booted without Secure Boot. It does not stop someone who can work the VM's console or boot media: booting the same Debian with an edited kernel command line, or a signed live image through the same boot path, leaves PCR 7 unchanged and the TPM would release the key. The protection is therefore the same as the Proxmox permissions: only the operator may use this VM's console, change its CD drive, snapshot or back it up. Two hardening steps reduce the console path, and the agent does both in step 3.3:

- a GRUB password, so boot entries cannot be edited at the console;
- no ISO left in the CD drive after installation.

**Upgrades that change PCR 7.** Updates to the shim boot loader or to the Secure Boot revocation list (dbx) change PCR 7. The vault then refuses to start until the seal key is put in again from escrow (appendix B, the same command). The monthly update procedure therefore checks whether `shim-signed` or a dbx update is among the upgrades. If one is, the operator has an escrow drive at hand before the reboot.

## 6. Proving it before use

Run these before the vault holds any real credential, that is, after step 3.7 and before the GitHub App key goes in at step 3.10. The VM is then still disposable, which is what the acceptance guide asks for. The acceptance gates that apply on this host (release checklist P4):

- **Gate 1:** protected unseal with the vTPM, and with the credential missing nothing is served.
- **Gate 2:** a restart and a full cold boot without an operator. Then the binding: with Secure Boot turned off in the VM's firmware the vault must refuse to start; with it back on it starts again. Then recovery: delete `/etc/credstore.encrypted/trinium-seal-key`, confirm the vault refuses to start, put the key back from an escrow drive with the appendix B command, and confirm it starts.
- **Gate 4, reduced:** a fresh VM rebuilt from escrow plus a snapshot, then a read.
- **Gate 3:** only as the check that no backup job, snapshot or replication covers the VM.

Gate 5 (Windows) and gate 6 (agent harnesses) apply only if those clients join the pilot.

## 7. Moving later to another host

The move does not copy the VM. It rebuilds the server on the new host and restores a snapshot, following the recovery guide's restore procedure:

1. **Check the new host first.** On the new host, create a VM with UEFI, Secure Boot and a TPM 2.0, if it can provide one. If it can only run containers, or has no virtual TPM, Trinium cannot move there without a new decision about unseal protection.
2. **Build the new server.** Install as in section 3, with two differences:
   - stream the **escrowed** seal key into the new vTPM instead of making a new one;
   - make a new server TLS key in the new vTPM and have the Trinium CA sign a new certificate for the same DNS name. The old key never left the old vTPM.
3. **Initialize the empty server.** It gets a temporary identity only, as the recovery guide's step 3 says.
4. **Restore.** Take a final Trinium snapshot on the Proxmox VM and stop that VM. Restore the snapshot on the new server with `bao operator raft snapshot restore` (with `-force` if the key-consistency check refuses it). Then move the DNS record, and check health, a read and the audit log.
5. **Retire the old VM.** Keep it stopped until the new one has run cleanly for a while, then delete it and its TPM state.

Nothing changes on the clients: they trust the Trinium CA, and the DNS name stays the same.

## Appendix A. Proxmox commands for the operator

Written from the Proxmox VE 8 documentation before the first build; the [corrections](PILOT-BUILD-CORRECTIONS.md) list what that build changed. Check each option against your version before use. Replace the values in angle brackets.

Create the VM (on the node it will be pinned to):

```sh
qm create <vmid> --name trinium --ostype l26 --machine q35 --bios ovmf \
  --efidisk0 <storage>:1,efitype=4m,pre-enrolled-keys=1 \
  --tpmstate0 <storage>:1,version=v2.0 \
  --cpu x86-64-v2-AES --cores 2 --memory 2048 --balloon 0 \
  --scsihw virtio-scsi-single --scsi0 <storage>:20,discard=on,iothread=1 \
  --net0 virtio,bridge=<bridge>,firewall=1 \
  --ide2 <iso-storage>:iso/<debian-13 netinst iso>,media=cdrom \
  --boot 'order=scsi0;ide2' --agent enabled=0 --onboot 1
```

Then, in the web interface: do not add the VM to an HA group; under Datacenter → Backup, open every backup job and make sure the VM is not selected and that no job set to "all" includes it (exclude it there); under Datacenter → Replication, add no job for it; never take a snapshot of it. After installing Debian, remove the ISO from the CD drive.

VM firewall rules, as the file `/etc/pve/firewall/<vmid>.fw`:

```
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP

[IPSET trinium-operator]
<operator station address>

[IPSET trinium-clients]
<client, health-check and notifier addresses>

[IPSET trinium-pull]
<snapshot-pull host address>

[RULES]
IN ACCEPT -source +trinium-operator -p tcp -dport 22
IN ACCEPT -source +trinium-pull -p tcp -dport 22
IN ACCEPT -source +trinium-operator -p tcp -dport 8200
IN ACCEPT -source +trinium-clients -p tcp -dport 8200
OUT ACCEPT -p tcp -dport 443
OUT ACCEPT -dest <resolver> -p udp -dport 53
OUT ACCEPT -dest <resolver> -p tcp -dport 53
OUT ACCEPT -dest <time server> -p udp -dport 123
```

Leave `trinium-clients` empty until step 3.13. **Caution:** VM firewall rules only take effect when the firewall is enabled at datacenter level, and enabling it there also applies default rules to the Proxmox hosts themselves. If the datacenter firewall is off, check its host rules (management access to the web interface and SSH, cluster traffic) before turning it on, from a console you can still reach if it goes wrong.

## Appendix B. Key ceremony commands for the operator (step 3.5)

Written before the first build; the [corrections](PILOT-BUILD-CORRECTIONS.md) list what that build changed. The `openssl` commands, CA through signing and verification, were run on a workstation with a dummy passphrase and names and gave the expected results (a server certificate valid for its name, a client certificate valid only as a client). Run every line yourself; an agent should not be connected to the VM during the ceremony. `<vm>` is your SSH login to the VM.

**Before starting.** `sudo` on the VM must not ask for a password during this step, because the seal key is piped through it and a password prompt would read the key bytes as the password. Check with `ssh <vm> sudo -n true`; if that fails, allow passwordless sudo for your account for the ceremony only.

**Trinium CA (step 3.4), once.** On the operator station, with both escrow drives mounted. `openssl` asks for a passphrase for the CA key; keep it in the password manager.

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc -out <escrow-1>/trinium-ca.key
cp <escrow-1>/trinium-ca.key <escrow-2>/
openssl req -x509 -new -key <escrow-1>/trinium-ca.key -sha256 -days 3650 -subj "/CN=Trinium CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out trinium-ca.pem
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:trinium.home.arpa\n' > server.ext
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext
```

`trinium-ca.pem` is public: it becomes `/etc/trinium/client-ca.pem` on the server and `ca.pem` in each client profile. To sign a request (the server's from below, or a machine's from `triniumctl enroll`):

```sh
openssl x509 -req -in <request>.csr -CA trinium-ca.pem -CAkey <escrow-1>/trinium-ca.key \
  -set_serial 0x$(openssl rand -hex 12) -days 397 -sha256 -extfile server.ext -out <name>.pem   # client.ext for a machine
openssl verify -CAfile trinium-ca.pem -purpose sslserver -verify_hostname trinium.home.arpa <name>.pem   # for a machine: -purpose sslclient and no -verify_hostname
```

The extensions are set from these files, never copied from the request, so a request cannot ask for more than it should get.

**Seal key.** On the operator station, with two removable drives mounted at `<escrow-1>` and `<escrow-2>`:

```sh
umask 077
head -c 32 /dev/urandom > <escrow-1>/trinium-seal-generation-1.bin
cp <escrow-1>/trinium-seal-generation-1.bin <escrow-2>/
cmp <escrow-1>/trinium-seal-generation-1.bin <escrow-2>/trinium-seal-generation-1.bin
ssh <vm> 'sudo systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=7 --name=seal-key - /etc/credstore.encrypted/trinium-seal-key' \
  < <escrow-1>/trinium-seal-generation-1.bin
```

The bytes go from the drive through the SSH connection straight into the VM's TPM-bound credential; they are never shown, encoded or written to the VM's disk unencrypted. Unmount both drives and store them apart. The same last command, run again later from either drive, is how a new VM or a VM whose PCR 7 changed gets the key back (gate 2 and section 7).

**Server TLS key.** On the VM, the private key is created in `/run` (memory, and the VM has no swap), encrypted for the TPM, then removed:

```sh
sudo -i
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /run/trinium-tls.key
openssl req -new -key /run/trinium-tls.key -subj "/CN=<dns name>" \
  -addext "subjectAltName=DNS:<dns name>" -addext "extendedKeyUsage=serverAuth" -out /root/trinium-server.csr
systemd-creds encrypt --with-key=tpm2 --name=tls-key /run/trinium-tls.key /etc/credstore.encrypted/trinium-server-key
shred -u /run/trinium-tls.key
```

Copy `/root/trinium-server.csr` to the operator station (the request is not secret), sign it as above with `server.ext`, and install the result as `/etc/trinium/server.pem`, and `trinium-ca.pem` both as `/etc/trinium/client-ca.pem` (which machines may log in) and as `/etc/trinium/ca.pem` (which server `backup.sh` trusts). The backup leaf certificate goes to `/etc/trinium/backup.pem`; `provision.py` has already written `/etc/trinium/backup.conf` with the server address. The backup certificate's key is made the same way with `--name=tls-key` into `/etc/credstore.encrypted/trinium-backup-key`, and its leaf is registered with the snapshot-read policy only (server guide, "Monitoring and backup").

**Initialization (step 3.7).** On the operator station with `BAO_ADDR=https://trinium.home.arpa:8200` and `BAO_CACERT=trinium-ca.pem`:

```sh
bao operator init -recovery-shares=3 -recovery-threshold=2
```

It prints three recovery keys and the initial root token, once. Put key 1 in a file on escrow drive 1, key 2 on escrow drive 2, key 3 in the password manager. Use the root token only for step 3.7 (setting up the operator login), then `bao token revoke -self`, and clear the terminal's scrollback. This replaces the PGP example in the server guide for a one-person pilot (section 8).

## 8. Settled defaults

Defaults chosen for the pilot on 2026-12-12. Each can be changed later; the reason says what would justify that.

| Choice | Default | Reason |
| --- | --- | --- |
| VM name and ID | name `trinium`; ID: the next free ID on the cluster | The name matches the project; the ID has no meaning |
| DNS name | `trinium.home.arpa`, an A record in the LAN's DNS server | `home.arpa` is the zone reserved for home networks (RFC 8375). `.local` names are reserved for multicast DNS and can resolve inconsistently, which matters for a name inside a certificate |
| Disk and storage | 20 GiB on the pinned node's local VM storage (normally `local-lvm`), not shared or network storage | Raft data, audit log and two weeks of local snapshots stay far below 5 GiB; local storage keeps the disk and TPM state on one node and out of shared storage others can read |
| Memory, CPU | 2 GiB, 2 vCPU | OpenBao for a handful of machines uses well under 512 MiB; the rest is headroom for the OS and upgrades |
| Certificate authority | A dedicated Trinium CA: an offline EC P-256 root made once on the operator station (appendix B), whose key lives only on the two escrow drives. It signs the server certificate and every machine's client certificate | No public CA: the name is internal, and Let's Encrypt would publish it in certificate transparency logs and need DNS challenges. A separate CA rather than a shared one: OpenBao trusts the client CA for machine logins, so only certificates made for Trinium should be able to log in |
| Certificate lifetimes | Server certificate 397 days; machine certificates 397 days; CA 10 years | Matches common practice; `health.py` warns 14 days before the server certificate ends and `triniumctl doctor` does the same for machines |
| OS updates | No standing internet access. Once a month (with the upkeep calendar's monthly check), and at once when Debian announces a security fix for OpenSSH, OpenSSL, systemd, glibc or the kernel: enable the commented update rule, `apt update && apt full-upgrade`; if `shim-signed` or a dbx update is among the upgrades, have an escrow drive ready (section 5); reboot if needed, disable the rule, run `provision.py preflight` and `health.py` | The VM only answers on two ports to a short allowlist, so a short delay in updates is a small risk; a standing mirror rule would open outbound HTTP/HTTPS to content-delivery networks that cannot be pinned. An apt proxy on another host was not chosen because it adds a service to keep running |
| Where snapshots go | `backup.sh` keeps the newest 14 on the VM (`/var/lib/trinium-backups`, readable by the `trinium-snapshots` group). client-host pulls them once a day over SSH (`scripts/snapshot-pull.py` with the `trinium-snapshot-pull` timer) into `/var/lib/trinium-snapshots`, keeping 14 daily and one per week for 8 weeks; its `health.py` (in the `trinium-pull` group) watches their age. On the VM the pull key may run only one command, which streams the current snapshots as a tar archive, and the key file is root-owned. The pull side does not trust the server: it accepts a copy only if it is a valid snapshot archive, newer than everything it already holds and not dated in the future, takes at most 3 per run, caps the download, and never overwrites. A compromised VM can add recent copies but cannot wipe or backdate the older history. The key's restriction was tested under a real OpenSSH server (`tests/pull_sshd_test.py`) | Pulling means the vault holds no credential to any other storage. Only `ssh` and `tar` are needed. A snapshot cannot be opened without the seal key, so the copies may sit with ordinary backups |
| Recovery shares | 3 shares, any 2 recover: one on each escrow drive, the third in a password manager; no PGP | Losing one place is survivable, finding one is not enough. For a single operator, PGP keys add a tool without adding a second person. The shares are only needed to make a new root token, never for a normal start |
| Root token | Revoked at the end of step 3.7; a new one only through the recovery shares | As the server guide requires; no application ever uses it |
| Whole-VM backup | None, and no snapshots or replication | A rebuild from this plan, the deployment package, a snapshot and the escrowed seal key takes about an hour and keeps gate 3 clean. Any Proxmox copy holds the TPM state, and Proxmox keeps its backup-encryption key on the cluster, so even an encrypted backup would be a second working copy of the vault |
| Notifier | Not installed for the pilot | Requests are few; the agent relays the approve command. Revisit when phone notifications are wanted (OL-012) |

To read off the cluster when the VM is built (facts only the cluster and the LAN can give): which node and storage, the next free VM ID, the server LAN bridge or VLAN, a free static address outside the DHCP range, the LAN resolver and time source, client-host's address for the allowlist, and whether the LAN's DNS server already has a `home.arpa` zone (if not, add one).
