# ADR 0005 — Trinium 1.0 as a pilot-ready release

Accepted on 2026-12-11. The planned pilot host changed on 2026-12-12 from a small ARM board without a TPM to a VM with a virtual TPM ([ADR 0006](0006-pilot-host-proxmox-vm.md)); the decisions below are unchanged. Since 2026-12-14 the current version is 1.1.0 ([ADR 0007](0007-version-1.1.0.md)), pilot-ready in the same sense. Decisions recorded from the [release checklist](../RELEASE-CHECKLIST.md). [ADR 0004](0004-app-tokens-and-grants.md) and the [design](../DESIGN.md) remain in force; this record changes no behaviour.

## Context

By 0.4.0 the planned features were built and tested in the isolated lab with the real plugin (gate 7) and against real GitHub (gates 8 and 10), and the plugin was rebuilt from source (gate 9). The platform gates 1 to 6 have not run, the server was then planned for a host without a TPM, and the pinned OpenBao 2.7.3 and plugin v0.1.7 builds carry published Go advisories with no fixed releases yet. The specification forbids presenting Trinium as production-ready before the platform gates pass.

## Decisions

1. **1.0 means pilot-ready.** Version 1.0.0 is complete and tested enough for the private pilot on one LAN server. Production stays on hold, and the release notes say so.
2. **Advisories accepted for the pilot.** The risk of the OpenBao 2.7.3 and plugin v0.1.7 advisories ([OL-007 recheck](../security/OL-007.md#recheck-2026-12-11)) is accepted for the private pilot. They are checked again before production.
3. **Service tokens stay (OL-010).** Machine sessions remain service tokens, so each session can be revoked on its own and its minted GitHub tokens are revoked with it. Batch tokens are not adopted; the cost is one stored session per Git operation, which the health check and upkeep calendar can watch.
4. **Request limit: 6 per minute per machine (OL-011).** Set with the rate-limit quota on `trinium/data/requests/*` given in the [server guide](../operators/SERVER.md#limit-the-request-queue). The lab confirmed on 2026-12-11 that OpenBao counts it per client address; machines behind one shared address share the limit.
5. **No CI and no package signing for the pilot.** Packages are verified against the SHA-256 digest table in the release checklist, which serves as the trusted copy. The [CI proposal](../release/ci-proposal.yml) stays inactive. Both were to be decided again before any public release. The source was published on 2026-12-13 with neither in place, so both remain open in the release checklist.

## Consequences

Production needs, at least: the platform gates that still apply to the pilot host, a fresh check of OpenBao and the plugin, a human sign-off on the plugin provenance review, and a decision on CI and signing.
