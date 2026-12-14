# OpenBao server and credential administration

This guide covers Trinium 1.0.0.

> **Pilot host.** The pilot server is a dedicated VM on Proxmox with a virtual TPM ([ADR 0006](../adr/0006-pilot-host-proxmox-vm.md)); the [pilot server plan](PILOT-VM.md) fixes the VM settings, the order of these steps, who does each, and why the VM is kept out of Proxmox backups.

These are operator procedures for an authorized dedicated Linux VM. Verify the lab acceptance gates before using production credentials. Paths below match the files under `deploy/openbao/`. Stored-PAT administration is unchanged from 0.1. The section [GitHub App routes](#github-app-routes) covers what 0.2 adds: the token plugin, the GitHub App, role settings for minted tokens and the operator duties around access windows. The procedures in that section are written from the design and the OpenBao and plugin documentation. The policy, request, approval and window mechanics have been run in the local lab against real OpenBao 2.7.3 with a stand-in for the token engine. The plugin registration, mount, key configuration and token minting were run against real GitHub on 2026-12-10 (gate 8, see [current state](../CURRENT_STATE.md)). [Current state](../CURRENT_STATE.md) holds the details.

## Install and initialize

1. Install the upstream 2.7.3 Linux amd64 binary at `/usr/local/bin/bao` after running `sh /path/to/trinium/scripts/verify-server.sh` with the download directory as the working directory, or verifying the detached signature on the checksums using the independently verified OpenBao public key, then compare the archive digest. The validated tarball SHA-256 is `131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd`. Recheck advisories before deployment. [Upstream distribution verification](https://openbao.org/docs/install/)
2. Create dedicated no-login system accounts `openbao` and `trinium-backup`, and the system group `trinium-snapshots` that `trinium-backup.service` runs with (`scripts/provision.py install` creates all three). Install root-owned configuration in `/etc/trinium` and the supplied units in `/etc/systemd/system`. Substitute the VM's private IP and private DNS name in `server.hcl`. During initialization restrict TCP 8200 to the trusted bootstrap operator at both the VM and network firewall. Open the private client allowlist only after initialization, audit, named operator login, root-token revocation and ACL validation. Deny outside ingress. Keep 8201 inaccessible to clients. Issue a serverAuth certificate with a matching DNS SAN. Provision the public server chain and the client trust CA at the template paths.
3. Provision the TLS private key through systemd encrypted credentials and an approved secret input channel. Encrypt the server key under the embedded name `tls-key`. For the static seal, generate 32 cryptographically random **raw bytes** inside the protected ceremony. Escrow the exact bytes independently under dual control, outside the VM, along with their generation ID. From the protected source stream those bytes into `systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=7 --name=seal-key - /etc/credstore.encrypted/trinium-seal-key`. Do not echo, hex-encode, put them in an environment variable or save an intermediate key on disk. Protect vTPM state independently from the VM's disks and exports. Validate firmware measurement and update/recovery policy on the intended platform. Lack of independent protection holds production.
4. Install the server HCL and encrypted TLS credential, then run `bao operator validate-config -config=/etc/trinium/server.hcl`. Enable the supplied server unit with the VM's systemd manager. Its private service account has dedicated state and audit directories, an encrypted-credential mount, core dumps disabled and a no-swap cgroup. Verify effective cgroup limits, encrypted or disabled swap and protected crash dumps. The default raw audit log option is disabled. Alert on disk exhaustion. Use OS log rotation with restricted permissions and SIGHUP for reopening. Restrict log access and send a protected off-host copy through existing operations tooling.
5. On a trusted operator console set `BAO_ADDR` to the private HTTPS origin and `BAO_CACERT` to the trusted CA. Remove insecure TLS, proxy, debug and token-helper settings. Initialize once with independently checked PGP public-key files for recovery holders and the bootstrap operator. Example with three holders and a quorum of two:

```sh
bao operator init -recovery-shares=3 -recovery-threshold=2 \
  -recovery-pgp-keys=holder1.pub,holder2.pub,holder3.pub -root-token-pgp-key=bootstrap.pub
```

Distribute encrypted outputs to the named holders over protected channels. Decrypt only within the approved ceremony. Feed a short-lived operator token to the CLI through a protected session. In a private Bash console `read -rsp 'Operator token: ' BAO_TOKEN; export BAO_TOKEN` avoids command-line values and token files. Disable shell tracing, use a dedicated account and unset the variable at session end. Configure the existing human operator auth method, assign scoped policies and verify access before revoking the initial root token with `bao token revoke -self`. Establish quorum-based emergency root generation and revocation. No application uses a root token.

## Bootstrap with the script

`scripts/bootstrap.py` does the repeatable part of the manual steps in the following sections. It talks to a server that is already running, initialized and unsealed. It never initializes or unseals, never sees unseal or recovery keys, and never touches the GitHub App private key. It reads the admin token at a prompt, like `grants.py`, and finds the server through the station's profile (`triniumctl routes` and `ca.pem`) unless `--address` and `--ca-file` are given.

```sh
python3 scripts/bootstrap.py check --arch amd64
python3 scripts/bootstrap.py apply --arch amd64 --plugin-file openbao-plugin-secrets-github_linux_amd64
python3 scripts/bootstrap.py check --arch amd64
```

- `check` changes nothing. It prints `present`, `missing` or `conflict` for the audit device, the `trinium/` KV mount and its settings, certificate login, the plugin catalog entry and its digest, the `trinium-github/` mount, and the three operator policies. It exits 0 only when everything is present.
- `apply` creates what is missing, in the order of this guide, after printing the plan and asking for `yes` once. It refuses to start while anything is a conflict and overwrites nothing, except operator policies when `--replace-policies` is given. A second run reports nothing to change.
- Use `--arch arm64` and the arm64 file name on an ARM server. Use `--skip-plugin` on a server that only stores PATs.
- **The audit device must come from `server.hcl`.** OpenBao 2.7.3 refuses to create an audit device through the API, so `apply` stops at that step on a server started without the audit stanza in the supplied configuration. Nothing else has been changed at that point.
- After `apply`, load the App private key yourself as described under "Configure the App on the mount".

Issue operator tokens for the three duties:

```sh
python3 scripts/bootstrap.py operator-token approver --out /run/user/$UID/approver.token --ttl 8h
```

The token is written to a new mode 0600 file and never printed; the screen shows only its accessor, expiry and policies. The tool refuses to overwrite a file. Lifetimes run from 15 minutes to 24 hours. **These tokens are children of the admin token used to create them, so revoking that admin token also ends them.** Issue them with a named administrator's token, not with the initial root token you are about to revoke.

Onboard a machine once its certificate is signed. Run this on the operator station that holds the machine's reviewed profile:

```sh
python3 scripts/bootstrap.py machine --certificate build-linux.pem
python3 scripts/grants.py define --route 0 --installation 12345678
```

`machine` writes the role's standing policy exactly as `triniumctl policy` prints it, and the certificate login with the right session policies: the role's own policy, plus `trinium-grant.<role>` when the profile has a short-lived token route. Sessions last 15 minutes with token routes and 45 seconds otherwise; `--session` changes that between 30 seconds and one hour. It shows every path it will grant and asks for `yes`. If the role already exists it stops unless `--replace` is given. `define` without `--level` then writes a permission set for every level of the route that has default permissions, API levels included, in one step. Finish by running `triniumctl doctor` on the machine.

Checked in the lab against OpenBao 2.7.3 on Intel hardware, with and without the plugin, and used to set up the pilot server (amd64). Not yet run on an ARM host.

## Notify the operator of pending requests

`scripts/notify.py` tells you when an agent has filed an access request. It is a one-shot script run every minute by a systemd timer. It can only list and read requests; it cannot approve, grant, mint, delete a request or read any token. Approval stays with `grants.py` at the operator station.

What a message contains, and nothing else: the role, the repository, the level and duration, a short request ID with the filing time, and the approve command to run at the operator station. The reason the requester typed is never included, because it is unchecked text written by the party asking for access. Treat a notification as "go and look": anyone who can reach the channel can forge one, and the approval screen shows the scope stored on the server.

Install, on the host that will run it:

1. Create the account: `useradd --system --no-create-home --shell /usr/sbin/nologin trinium-notify`.
2. Give it its own client certificate, signed by the Trinium CA, and register a certificate role for it with the policy in `notifier.example.hcl`, no default policy and a session of two minutes (five at most, as the example's header shows). Register the leaf certificate, never a CA.
3. Copy `notify.example.json` to `/etc/trinium/notify.json` and set the server address, CA, certificate, key, role, the ntfy topic URL and the state file. Unknown keys are refused. If the ntfy server needs a token, put it in a file and name that file in `token_file`; a token written into the configuration is refused.
4. Copy `scripts/notify.py` to `/usr/local/lib/trinium/notify.py`, root-owned, where the unit runs it. Install `trinium-notify.service` and `trinium-notify.timer`, store the client key (and the ntfy token) as encrypted systemd credentials as the unit expects, then `systemctl enable --now trinium-notify.timer`.
5. Try it first with `python3 -I scripts/notify.py --config /etc/trinium/notify.json --dry-run`, which prints what would be sent and changes nothing.

Things to know:

- **The channel URL must be https.** Plain http is accepted only for a loopback address or with `"allow_plain_http": true`. On a LAN without TLS, anyone on that network can read role and repository names and the ntfy token, and can forge or suppress messages.
- **Rate limit.** One message per request, at most six per role per hour (`hourly_limit`), then one summary per hour. Malformed requests are reported only as a count.
- **Queue size.** When a role has `queue_warn` requests waiting (default 50, the number `grants.py pending` shows), one warning names the count, repeated at most once a day while the queue stays that large, and not counted against `hourly_limit`. The request limit slows filing but does not cap the queue, so this is how a flood that could hide a genuine request comes to your attention. It uses the notifier's existing list permission; nothing new is granted. Purge a flooded queue within a few weeks: the notifier remembers every request it has seen, and after roughly 175,000 (about 20 days of one machine filing at the full limit) its state file passes 8 MiB and the notifier stops with a message saying to purge the queue and remove the state file.
- **Failures.** If ntfy cannot be reached the request stays unannounced and is retried on the next run; the journal has one line and the unit does not fail. The unit fails when the configuration or state file is unusable, OpenBao refuses the login or the listing, a request record cannot be read, or one role's queue cannot be listed. In the last case the other roles are still processed. A damaged state file stops the run and is left as it is.
- **One run at a time, as its own account.** A run takes a lock beside the state file, and refuses to run as an account that does not own the state file. For a manual check as another account use `--dry-run`.
- **The repository line is what the requester asked for.** The notifier cannot see what the machine is eligible for, so the message says "not yet checked". The approval screen shows the scope stored on the server.
- **If the notifier's credential is stolen** the thief can read pending requests, including requesters' reasons, and nothing else.
- **Without a TPM** an encrypted systemd credential protects the key against being copied off the disk, not against root on the host.
- **Away from home.** A self-hosted ntfy reaches your phone only when the phone can reach your network.

Checked in the lab against OpenBao 2.7.3 with a loopback stand-in for ntfy (`tests/notify_lab.py`). Not yet run with a real ntfy server, over https, under systemd, or on an ARM host.

## Configure grants

Use bootstrap or the separately authorized provisioning operator for these initial operations. Check mount and policy state before re-running, especially on an existing server. Separate policy/role provisioning, credential registration, audit inspection and read-only snapshot duties.

```sh
bao secrets enable -path=trinium -version=2 kv
bao write trinium/config max_versions=1 cas_required=true
bao auth enable cert
bao policy write build-linux reader.example.hcl
bao write auth/cert/certs/build-linux certificate=@verified-client-leaf.pem \
  token_policies=build-linux token_no_default_policy=true token_ttl=45s token_explicit_max_ttl=45s
```

The role settings above are for a profile that has only PAT routes. A role whose profile has an app route needs the two-policy, 15-minute settings described under [Machine roles for app routes](#machine-roles-for-app-routes). Produce the exact reader policy with `triniumctl policy` from an independently reviewed public profile. The supplied `reader.example.hcl` is that output for `profile.example.json`, which has one app route and one PAT route. Register an exact leaf per role. A machine must never submit an unreviewed policy or a CA certificate as its own grant. Each data path includes provider, literal host/port, namespace, repository, username and credential type. Ordinary clients get `read` only on assigned data paths, with no default policy, listing, editing, administration or personal mounts. Test denial of sibling data and metadata paths with the actual identity. A new precise route and ACL are required for each additional repository.

Use `registrar.example.hcl` as a per-path registrar policy. Use `backup.hcl` only for the backup identity. Grant audit readers OS-level access only to the necessary protected audit stream. Restrict privileged provisioning to named operators using existing strong human authentication. [OpenBao policies](https://openbao.org/docs/concepts/policies/)

## Register, replace and revoke

On a trusted Linux operator station, install both client tools on PATH and provision the public profile and CA. Run `python3 scripts/credential.py put --route 0 --cas 0 --expires 2027-01-01T00:00:00Z`. It prompts without echo for a scoped registrar token and the PAT. Supply a UTC timestamp with four-digit year and two-digit month, day, hour, minute and second, ending in Z. The registrar checks it before prompting. Omit the option for unknown expiration. For replacement use the exact current KV version as CAS, verify an authorized read, then revoke the superseded credential at the provider. For suspected compromise revoke at the provider immediately. Deletion, KV retention and restore do not invalidate a provider credential. Use fine-grained, repository-specific GitHub permissions and provider-side expiration. Rotation requires an operator or a separately approved provider integration.

The registrar handles PAT routes only. It refuses `put` for an app route, which has no stored credential, and `expiry` skips app routes.

Run `python3 scripts/credential.py expiry` to report versions and operator-recorded 30/14/7-day intervals or missing dates for configured routes. This reads the record under a scoped operator grant and emits only path, version and warning status. Verify actual expiry/revocation independently in the provider's administration facility. Set an operations reminder for certificate, backup and PAT expiry reviews.

To withdraw machine access, remove its cert role, revoke the leaf through the CA, update any OpenBao CRL/OCSP configuration, and eliminate every alternate matching role. Disable its exact KV grant as needed. The helper uses inline auth for each PAT read and for `triniumctl request`, which leave no session. `triniumctl access` logs in and revokes its own session when it has its answer. For each Git operation on an app route the helper performs an ordinary login and leaves that session token to expire, so a machine with app routes normally has live sessions. A different authorized process could also have performed ordinary login. Use the privileged token accessor inventory and protected audit logs to identify existing service tokens and revoke their accessors with `bao token revoke -accessor <accessor>`. Verify both a fresh login and a pre-existing token are refused, including tokens associated with prior roles. Preserve hashed audit accessor handling; use the native audit hash comparison when correlating logs. Confirm legitimate neighboring grants still work. Withdraw provider access separately if a PAT may have escaped. For app routes, revoking a session accessor also revokes the GitHub tokens minted under that session, because they are its leases; see [Withdrawing a machine with app routes](#withdrawing-a-machine-with-app-routes).

## GitHub App routes

An app route makes OpenBao mint a GitHub App installation token for each Git operation. The pieces are: a GitHub App that you create and install on chosen repositories, the third-party plugin that holds the App private key and mints tokens, one *permission set* per repository and level that fixes what a token can do, and two policies per machine role that decide when a role may mint from a set. Day-to-day approval is described in the [approvals guide](APPROVALS.md). The [design](../DESIGN.md) is the reference for behaviour and limits.

### Create the GitHub App

Do this in GitHub's settings for the account or organization that owns the repositories. Creating an App and installing it are provider changes and need the account owner's authorization.

1. Create a new GitHub App owned by that account. It needs no webhook, no callback URL and no user authorization; disable the webhook. Restrict installation to the owning account.
2. Under repository permissions grant **Contents** and **Metadata** and, only for the API levels you will use (see [API levels](APPROVALS.md#api-levels)), the permissions below. Metadata is read-only. Set Contents to read-only if agents will only ever read, or read and write if you intend to approve write windows. A minted token can never exceed what the App itself holds, so this is the outer limit for every permission set. Grant no organization or account permissions.

   | App permission | Access | Needed for |
   | --- | --- | --- |
   | Contents | Read, or read and write | `read` and `write` (Git) |
   | Metadata | Read | Every level |
   | Pull requests | Read and write | `ci` (read) and `pr` (write) |
   | Checks | Read | `ci` |
   | Commit statuses | Read | `ci` |
   | Actions | Read | `logs` |
   | Issues | Read and write | `issues` |

   Grant none of Actions write, Checks write, Commit statuses write or Workflows. No level uses them. Whether to widen an existing App or to create a second one is the account owner's decision. A wider App raises what a compromised server exposes, because the server holds the App key: it can then mint these permissions on every repository the App is installed on. When GitHub asks the account owner to accept new permissions for each installation, review them before accepting.
3. Install the App on **selected repositories only**, never on all repositories. A compromised server exposes everything the App is installed on, so install it only where agents should reach.
4. Record the numeric App ID and the installation ID. Neither is secret.
5. Generate a private key. GitHub downloads it once as a PEM file in PKCS#1 form (`BEGIN RSA PRIVATE KEY`), which is the only form the plugin accepts. Treat the file as a credential from that moment: keep it on a protected, access-controlled filesystem on the operator station, do not copy it elsewhere, and remove it after the configuration step below.

**Protect the main branch of every repository that has a `write` level.** A token with `contents=write` can merge a pull request through the API and can push to the default branch unless GitHub prevents it. On each such repository, enable branch protection or a ruleset on the main branch that requires a pull request with human approval, applies to administrators, and does not let the App bypass it. Trinium does not check or set this. Gate 10 proves it for a test repository. **GitHub does not enforce rulesets or branch protection on private repositories of a personal account on the free plan** (GitHub's ruleset form said so in December 2026). There the brake does not exist: use write windows with no standing `write` or `merge`, make the repository public, or move it to an organization on a plan that enforces rules.

For gate 8 and for a pilot, use a separate test App installed on one disposable repository.

### Verify and install the plugin

The plugin is `github.com/rknightion/openbao-plugin-secrets-github` v0.1.7, Apache-2.0. It is third-party code and runs inside the server's trust boundary with the App private key. Read its entry in the [dependency inventory](../security/DEPENDENCIES.md) and the [security assessment](../security/THREAT-MODEL.md) before installing it. Its review verdict is: acceptable for an isolated lab and a private pilot with a low-privilege, single-repository App; not yet for production.

1. Download the Linux amd64 release binary `openbao-plugin-secrets-github_linux_amd64` for v0.1.7 into an empty directory and run `sh /path/to/trinium/scripts/verify-plugin.sh` there. The script compares the file with the SHA-256 recorded during source review, `89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213`, and fails on any difference. A matching digest proves the file is the one that was reviewed. It does not prove who built it. The release carries a GitHub build-provenance attestation and no cosign signature; verifying the attestation or rebuilding from the reviewed commit is [acceptance gate 9](ACCEPTANCE.md) and is required before production.
2. `server.hcl` sets `plugin_directory = "/usr/local/lib/trinium/plugins"`. Create that directory owned by root, not writable by the `openbao` account, and not a symbolic link. Copy the verified binary into it, root-owned, readable and executable by the service account. Keep nothing else there. OpenBao loads plugins only from this directory.
3. Restart the service if `plugin_directory` was added to an already running server, then register the binary in the plugin catalog with its digest. The catalog entry records the digest, and OpenBao refuses to run a file that does not match it:

```sh
bao plugin register \
  -sha256=89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213 \
  -command=openbao-plugin-secrets-github_linux_amd64 \
  secret openbao-plugin-secrets-github
bao plugin info -version=v0.1.7 secret openbao-plugin-secrets-github
```

`-command` is the file name inside `plugin_directory`; the last argument is the name the catalog will know the plugin by. Check that `plugin info` reports the same digest. The plugin reports its own version, so OpenBao 2.7.3 files it as `v0.1.7` and `bao plugin info` without `-version=v0.1.7` returns 404 even though registration worked (seen in the gate 8 run).

4. Enable one mount per GitHub App. The mount name is `trinium-` followed by the `provider` value used in client profiles, so the provider `github` needs exactly `trinium-github`:

```sh
bao secrets enable -path=trinium-github openbao-plugin-secrets-github
```

Registration, mounting and the configuration write below are privileged one-time operations for the bootstrap or provisioning operator, like the KV and auth setup above. The supplied `provisioner`, `approver` and `revoker` policies do not cover them.

### Configure the App on the mount

Write the App ID and private key to `trinium-github/config`. The key must reach OpenBao from a protected file or from standard input, never as a command argument, where it would be visible in the process list and shell history:

```sh
bao write trinium-github/config app_id=<app-id> \
  prv_key=@/protected/path/app-private-key.pem \
  exclude_repository_metadata=true
```

`@file` makes the CLI read the value from the file. Alternatively use `prv_key=-` and supply the PEM on standard input from a protected source. Afterwards run `bao read trinium-github/config`: the plugin never returns the key and shows `<configured>` in its place. Then remove the key file from the operator station with the method approved for credential files there. The copy inside OpenBao's encrypted storage is now the only one you need; GitHub keeps only the public half.

**Without a standing administrator login** (for example where the root token is revoked after setup) use the admin helper on the server instead. It makes a root token from two recovery keys on the server-only admin listener, runs the jobs and revokes the token:

```sh
python3 -I scripts/admin-session.py app-config <app-id> /dev/shm/app-private-key.pem -- scripts/grants.py define --route 0 --installation <id>
```

A `grants.py` job run this way finds the server as it does on an operator station, so the account that runs the helper needs `triniumctl` on PATH and the public profile and `ca.pem` in its Trinium configuration directory. The `app-config` job refuses a key file that belongs to another account, is readable by others or is not in PKCS#1 form, before any recovery key is asked for. It writes the configuration, reads back `<configured>`, then overwrites and deletes the key file. If the key is staged in `/dev/shm`, keep one login session of that account open from the copy until the job has run: systemd-logind (`RemoveIPC=yes`, the default) deletes an account's files there when its last session ends.

- `exclude_repository_metadata=true` is recommended. It makes token responses carry bare repository names instead of full repository metadata, which keeps responses small. Trinium does not use the metadata.
- Leave `base_url` unset so the plugin uses `https://api.github.com`. The plugin accepts an `http` URL there; never supply one.
- Always identify the installation by its numeric `installation_id`. The plugin can also look an installation up by organization name, and when it does it follows redirects and pagination with the App's signed JWT attached. `grants.py define` only ever writes `installation_id`.
- The plugin reads proxy settings from its environment. Do not set `HTTP_PROXY`, `HTTPS_PROXY` or similar variables on the server unit unless an egress proxy is an intended and trusted part of the deployment.

### Network

The server now needs outbound HTTPS (TCP 443) to `api.github.com` and nothing else. Add that single destination to the VM and network firewall using whatever method the firewall supports for a named host, and keep all other outbound traffic denied. Inbound rules are unchanged: 8200 from the private client allowlist only, 8201 not reachable by clients. If the server cannot reach GitHub, mints fail and the helper reports a backend error; windows and policies are unaffected.

The plugin serves two paths without authentication: `trinium-github/info` (build metadata) and `trinium-github/metrics` (Prometheus text). `metrics` shows installation IDs and mint counts to anyone who can reach port 8200. An OpenBao policy cannot close an unauthenticated path. The control is the network: keep the API on the private network and keep the inbound allowlist as narrow as the enrolled machines and operator stations. Where that exposure matters more than that, block the path in a device in front of the listener that can filter by URL, and check that client-certificate login still works through it before relying on it.

### Operator duties and their policies

Three example policies split the work that `scripts/grants.py` does. Install each under a name of your choice, for example:

```sh
bao policy write trinium-provisioner provisioner.example.hcl
bao policy write trinium-approver approver.example.hcl
bao policy write trinium-revoker revoker.example.hcl
```

| Policy | Used for | What it can do |
| --- | --- | --- |
| `provisioner.example.hcl` | `grants.py define` | Write and read permission sets, read the App's installation list, and write the eligibility records that say which role may be given which set. It cannot open a window or mint a token. |
| `approver.example.hcl` | `grants.py pending`, `approve`, `deny`, `purge`, `grant`, `active`, `revoke`, `history` | Read and delete requests, read eligibility records and permission sets, write the grant ledger and the history records, and write the `trinium-grant.*` policies. |
| `revoker.example.hcl` | `grants.py revoke --now` | Revoke outstanding token leases under `trinium-github/token/`. This is a `sudo` operation in OpenBao, so it is kept apart and added to an approver's token only when needed. |

**The approver token is an administrative credential.** Its holder can write any rule into any `trinium-grant.*` policy, and every machine role with app routes carries one of those policies. The tool only ever writes token-path stanzas with an end time, but the policy grant itself does not enforce that. Issue it to a named person, through the existing human operator authentication, with a short lifetime, and never to an agent or a machine account. The same care applies to the provisioner: whoever defines permission sets decides what a token can do.

Attach these policies to named operators through the human auth method already in use. `grants.py` prompts for the token without echo; do not put it in an environment variable or a command argument, or in any file other than the mode 0600 token file that `bootstrap.py operator-token` writes. The tool needs `triniumctl` on PATH and the public profile and `ca.pem` in the operator's own Trinium configuration directory, as the registrar does.

The example policies name the mount `trinium-github`. Add the matching paths for each further `trinium-<provider>` mount.

### Define permission sets

For each app route and level in a reviewed profile, a provisioner runs, on the operator station with that profile installed:

```sh
python3 scripts/grants.py define --route 0 --level read --installation <installation-id>
python3 scripts/grants.py define --route 0 --level write --installation <installation-id>
```

`define` checks that the installation belongs to the owner named in the route's path, shows what it will write, and asks for `yes`. It writes a permission set that fixes that installation, that one repository and the level's permissions (`contents=read,metadata=read` for `read`; `contents=write,metadata=read` for `write`; and for the API levels `checks=read,statuses=read,pull_requests=read,metadata=read` for `ci`, `actions=read,metadata=read` for `logs`, `pull_requests=write,metadata=read` for `pr`, `issues=write,metadata=read` for `issues` and `contents=write,pull_requests=write,metadata=read` for `merge`; `--permissions name=read|write,...` overrides, and is required for any other level name). Without `--level`, `define` now covers every level of the route that has a default, API levels included, so leave `logs` out of the route's `api` list, or define levels one at a time, for a repository where CI logs may hold secrets. Do the same with `merge` unless the repository has the branch rule that level depends on ([approver's guide](APPROVALS.md#api-levels)). It reads the set back from the server and deletes it again if the stored content differs. Finally it records the profile's role as *eligible* for the set; `--role` names a different role. Eligibility is what later allows `approve` and `grant` to open a window for that role and nothing else. Defining a set grants nothing by itself.

The plugin would accept a permission set with no repository or no permission list and would then mint a token for the whole installation. `grants.py` refuses to define, approve or grant such a set. Do not write permission sets by hand with `bao write`.

### Machine roles for app routes

`R` below is the `role` value in the client profile: the certificate role name, or the RoleID for AppRole. It must be lower case and must not start with `trinium-grant`.

1. Install the standing policy under the name `R` from reviewed `triniumctl policy` output, as for PAT routes. For a profile with app routes the output contains `read` on the token path of each *standing* level, the PAT paths, `create` on `trinium/data/requests/R/+`, and `update` on `sys/capabilities-self` and `auth/token/revoke-self`. The request path is the one place a client can write: it can create a new record under its own role and cannot read, list, change or delete anything there. Never widen a token path with a glob. The bare `trinium-github/token` path mints any scope the App holds and must not appear in any client policy; nor may `config`, `permissionset`, `installations` or any list capability.
2. Give the auth role both policies and a 15-minute fixed lifetime:

```sh
bao policy write build-linux reader.example.hcl
bao write auth/cert/certs/build-linux certificate=@verified-client-leaf.pem \
  token_policies=build-linux,trinium-grant.build-linux token_no_default_policy=true \
  token_ttl=15m token_explicit_max_ttl=15m
```

`trinium-grant.build-linux` is the window policy. It does not need to exist when the role is written: OpenBao accepts a role that names a missing policy, and `grants.py` creates the policy when the first window is approved and deletes it when the last one ends. Only `grants.py` writes it. For AppRole set the same four values on the AppRole role. There the window policy is named after the RoleID, `trinium-grant.<role-id>`, because that is the `role` value the client and `grants.py` use, and requests are filed under `trinium/data/requests/<role-id>/`.

`token_ttl` and `token_explicit_max_ttl` must be equal. Together they are how long a minted GitHub token stays usable: when the session expires OpenBao revokes the lease and the plugin revokes the token at GitHub. They are also the longest a token can outlive the end of a window. Raise both, up to GitHub's own one-hour limit, only if single Git transfers genuinely need to re-authenticate after more than 15 minutes. PAT routes in the same profile are unaffected because they create no session.

3. Verify with the actual identity: `triniumctl access` on the client shows standing levels as `granted` and the others as `not granted`; a read of a sibling token path, of `trinium-github/config`, and a list of `trinium/metadata/requests/` are all refused.

### Limit the request queue

Clients can file requests without limit, and each one is a stored record. Add a rate-limit quota for the request path so a faulty or hostile client cannot fill the queue quickly. This is the API call `POST sys/quotas/rate-limit/<name>` with a `path` of the `trinium/` mount followed by the suffix `data/requests/*`, a `rate` and an `interval`. The trailing `/*` is required: without it the quota matches only that exact path and no request is counted.

```sh
bao write sys/quotas/rate-limit/trinium-requests 'path=trinium/data/requests/*' rate=6 interval=1m
bao read sys/quotas/rate-limit/trinium-requests
```

Trinium's chosen limit is 6 requests per minute per machine (decided 2026-12-11), which is what the command above sets. The lab confirmed on OpenBao 2.7.3 that this form refuses requests beyond the rate with HTTP 429 while other paths of the mount and Git access are unaffected, and that the same command without `/*` limits nothing. A client over the limit is told `the server's request limit is reached; wait a minute and try again` by `triniumctl request`. The rate is counted per client address (lab-confirmed on 2026-12-11: with the limit used up from one loopback address, another address was not limited), so each machine has its own 6 per minute, and machines that reach the server through one shared address, such as behind NAT or a proxy, share one limit; raise the rate for such a group. The limit is applied before authentication, so any caller from the same address counts against it, logged in or not. It is a rate, not a ceiling: over a day one machine can still file thousands of requests, so review and purge the queue as the [upkeep calendar](UPKEEP.md#calendar) says. If the notifier runs, it also warns when a role's queue reaches its `queue_warn` level (above). `grants.py pending` shows at most 50 requests per role and `grants.py purge <role>` empties a role's queue.

### Rotate the App private key

Rotate on schedule and immediately on suspected exposure of the server, a backup with its seal material, or the key file.

1. In the GitHub App's settings generate a new private key. GitHub allows more than one active key, so tokens keep being minted with the old one meanwhile.
2. Write the new key to `trinium-github/config` exactly as in the first configuration, from a protected file or standard input, with the same `app_id`. A successful write makes the plugin build a fresh GitHub client for the next mint.
3. Mint once through a real client (`git ls-remote` on an app route) to prove the new key works.
4. Delete the old key in the GitHub App's settings, then remove the new key file from the operator station.

Rotating the key does not invalidate tokens already minted; they end with their sessions. If the key may have been copied, also review the App's installations and recent activity at GitHub, since the key can mint for every repository the App is installed on. Old Raft snapshots still contain old keys, which is harmless once those keys are deleted at GitHub.

### Withdrawing a machine with app routes

Follow the withdrawal procedure under [Register, replace and revoke](#register-replace-and-revoke): remove the auth role, revoke the leaf, close alternate roles, then revoke existing sessions by accessor. Three things differ from a PAT-only machine.

- There are more sessions to find. Every Git operation on an app route leaves one session token and one lease until they expire, so expect several accessors per active machine.
- Revoking a session accessor revokes its leases, and the plugin then revokes those GitHub tokens at GitHub. This is the intended way to end a machine's outstanding tokens.
- Also end its windows and clear its queue: `python3 scripts/grants.py revoke <role> --all` and `python3 scripts/grants.py purge <role>`. Add `--now` to revoke every outstanding token for the affected permission sets at once; note that this works per permission set, so it also ends tokens that other roles minted from the same set.

Revocation at GitHub is best effort. If GitHub cannot be reached, the plugin retries about six times and then gives up without raising an alarm, and the token stays valid until GitHub's own expiry, at most one hour after it was minted. After withdrawing a machine during a GitHub or egress outage, treat its tokens as live for that hour.

## AppRole alternative

Enable `approle` only when required. Create a dedicated role with the same exact ACL, mandatory SecretID, finite SecretID TTL/use count, short explicit service-token TTL and no default policy. Supply the public RoleID in the profile's `role` field and set `auth` to `approle`. Issue a single-use wrapping token using `bao write -wrap-ttl=5m -f auth/approle/role/<role>/secret-id` in the protected provisioning workflow. Deliver it through an independent authenticated channel. At the enrolled account use the wrapping token from protected input and pipe only the unwrapped SecretID directly from `bao unwrap -field=secret_id` into `triniumctl protect-approle`. Verify both exit statuses. The helper reads the protected SecretID in memory per request. Track its accessor separately. Renew before expiry through a staged profile. Destroy the old SecretID by accessor, remove the role and revoke outstanding tokens during withdrawal. Never pass a SecretID, wrapping token or PAT in command arguments. [AppRole practices](https://openbao.org/docs/auth/approle/)

## Monitoring and backup

Probe `GET /v1/sys/health` using validated TLS on the private network. For this single active node expect HTTP 200. Alert on sealed, uninitialized, unavailable or unexpected standby state, repeated denials, audit write errors, certificate lifetime, disk capacity and missed backup deadlines. Monitor notification delivery independently and run a periodic synthetic read under a dedicated test policy. Avoid logging credentials or full API response bodies. With app routes also watch outbound reachability of `api.github.com`, repeated mint failures in the audit log, the size of the request queue (`grants.py pending`) and open windows (`grants.py active`).

`scripts/health.py` does the basic probe for you. It uses no credential and changes nothing: it reads `sys/health` over validated TLS and prints one line per check, starting with `ok`, `warn` or `FAIL`. It checks that the server is active and unsealed, how long the server certificate has left, the clock difference between this host and the server, optionally that the server version is the one you expect, and optionally the age of the newest `*.snap` file in a backup folder. Exit status is 0 when all is well, 1 for warnings only and 2 for a failure. Run it from a host other than the server, by hand or with the supplied `trinium-health.service` and `trinium-health.timer` (every five minutes; the unit runs `/usr/local/lib/trinium/health.py`, so copy the script there, root-owned); `health.example.json` shows the configuration. The units report through the journal and `systemctl --failed` only; add `OnFailure=` or your own alerting to be told. It does not look at denials, audit errors, disk space, the request queue or reachability of GitHub.

```sh
python3 -I scripts/health.py --config /etc/trinium/health.json
```

```
ok   server: active and unsealed, version 2.7.3
ok   server certificate: 212 days left
ok   clock: 0 s apart from the server (limit 30)
ok   backup: newest snapshot is 3.2 hours old (limit 26)
```

Install `backup.sh` as root-owned `/usr/local/lib/trinium/backup.sh`, set the private HTTPS `BAO_ADDR` in `/etc/trinium/backup.conf`, install `ca.pem`, the isolated backup leaf as `backup.pem` and its TPM-encrypted key under embedded name `tls-key` at the backup unit's credential path. Register that exact leaf with only the snapshot-read policy. Enable `trinium-backup.timer`. The script checks HTTP success, compressed stream integrity and the Raft checksum member before publishing a timestamped file. Replicate successful snapshots off-host through separately protected storage (for the pilot: `scripts/snapshot-pull.py`, see the [pilot server plan](PILOT-VM.md) section 8); limit operators and retain matching seal generations, configuration, PKI dependencies and verified binaries. Set retention to the approved RPO, test restoration against the RTO and monitor age of the latest verified off-host copy. Audit logs are separate from Raft snapshots.
