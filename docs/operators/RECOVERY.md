# Recovery, upgrade and rollback

Use disposable, isolated machines and synthetic records for rehearsals. Work on the restore target only. A snapshot can bring back old policies, identities, service tokens and PATs. Keep restored systems off client networks until those grants have been reconciled against a separate revocation record.

## Rehearse a restore

1. Record the active node ID, private addresses, OpenBao version, configuration generation, current seal key ID and backup time. Collect a completed off-host snapshot, its authenticated transfer/digest record, independently held seal material for that generation, the operator recovery quorum, approved CA chain, service configuration and verified matching binary. Verify the snapshot digest and test its gzip integrity. Record elapsed time and compare backup age against the operator's RPO.
2. Bring up an empty isolated recovery VM with matching OpenBao and Raft configuration. Obtain approval from the seal custodians. Use their protected channel to re-encrypt the original raw seal bytes for this VM's independent protector with the correct embedded systemd credential name. Issue a recovery listener certificate through the CA. Use isolated DNS/firewall rules. Never attach the original database volume or enable the recovered backup timer against production storage.
3. Initialize the empty target with its own protected ceremony and temporary privileged identity. On a trusted console verify the destination's TLS name, address and empty state. Use `bao operator raft snapshot restore <verified.snapshot>`. If the independently initialized cluster rejects the original snapshot's key-consistency check, only on this disposable confirmed target use `bao operator raft snapshot restore -force <verified.snapshot>`. Force permits replacing the target state. It cannot decrypt a snapshot without the matching source seal.
4. After restore, wait for active/unsealed health and authenticate using an identity valid in the snapshot. Verify the expected synthetic record through Git, an unassigned repository denial, audited access and the restart path. Reapply revocations, reconcile later credential replacements and revalidate any restored PAT against the provider's current state. The initial target token may cease to work when the source token store is restored. For emergency access, quorum holders run `scripts/admin-session.py` on the server: on OpenBao 2.5.3 and later the `bao operator generate-root` command needs a token and the normal listener refuses recovery-key root generation, so the ceremony goes through the server-only admin listener in `server.hcl`. Protect the temporary token and revoke it once named operator access works.
5. Repeat on a separate disposable target with the seal credential deliberately absent. Verify service startup or authorized reads fail. Record status codes and artifact digests only. Measure recovery duration and review who could obtain both backup and seal material. A valid restore on the original VM alone does not test loss of that VM.

## Rotate the static seal

Take and independently restore a pre-change snapshot first. Escrow the new 32-byte key using a new permanent generation ID. Keep both protected key generations available during transition. Add a second encrypted systemd credential named `previous-seal-key`, put the original key under that embedded name and set `previous_key_id` plus `previous_key = "file:///run/credentials/trinium-openbao.service/previous-seal-key"` in the HCL. Set the new generation as current and confirm the unit maps both names to the intended encrypted blobs. Rehearse on an isolated copy first. Check native seal migration/rewrap state, restart, read the fixture, take a new snapshot and restore it on another isolated node. Retry in the lab with only the new key. Remove the previous live credential only after a clean cold boot and read. Retain separately protected old material for every snapshot that still needs it. A PCR or firmware change may require re-enrollment from escrow. [Static seal rotation](https://openbao.org/docs/configuration/seal/static/)

### Local rotation rehearsal

The Linux regression suite exercises both seal generations with the pinned server. To repeat it, extract the deployment package, install the Linux client package under a disposable account, and run this command from the source directory with the verified server executable:

```sh
python3 tests/lab.py --bao /path/to/bao --bin /path/to/installed/client --deployment /path/to/extracted/deployment
```

The lab tries an absent key and incorrect bytes under the original generation ID, then restarts with the original key and checks the latest record. It restores the pre-change snapshot on an empty node, verifies Git access and a withdrawn certificate, restarts with both seal generations, and restarts again with only the new generation. It takes a second snapshot and restores it on another empty node with only the new key. Synthetic keys stay in memory. The [platform procedure](ACCEPTANCE.md) covers TPM release after a cold boot and independent escrow custody.

## Upgrade and rollback

Review upstream security notes, migrations and plugin changes for every intervening minor version. Verify signatures and exact digests for both old and new binaries. Restore the latest backup into a lab using the old version first. Stop the lab service, preserve that pre-upgrade snapshot, configuration, seal generations and trusted binary, replace the binary, validate its configuration, and restart. Exercise health, TLS auth, audit, exact routing, denial, backup, reboot and isolated restore. A single node has downtime during this operation.

If upgrade fails, fence the failed instance and restore the old binary, old configuration and pre-upgrade snapshot together in isolation. Running an older binary directly on upgraded data risks incompatible storage. Record any post-snapshot changes that must be safely replayed. Production upgrade, rollback and traffic cutover each require operator authorization. [Upstream release notes](https://openbao.org/community/release-notes/)

## Failure diagnosis

| Observation | Operator check |
| --- | --- |
| Unit fails before OpenBao starts | Check protected systemd credential name, TPM availability, measurement policy and read permissions. Consult sanitized service status. Recover from independent escrow under the ceremony. |
| OpenBao is sealed despite a running listener | Check the seal generation and original snapshot dependencies. Recovery shares authorize administrative operations. Decryption requires the actual auto-seal key source. |
| Reads fail on an unsealed node | Check the restricted audit device, filesystem capacity, TLS trust, ACLs, certificate expiry and mounted KV version. Restore the audit destination and retest. |
| Snapshot exists but restore fails | Verify authenticated digest, archive integrity, binary/configuration version, key ID and recovery target. Keep the source intact and test a separately retained generation. |
| VM disk copy can unseal independently | Hold deployment. Audit vTPM export, hypervisor backup, clone and key-custody settings. Re-run the copy test after remediation. |
