# ADR 0007 — Version 1.1.0, and when the version number changes

Accepted on 2026-12-14. The maintainer left the choice of number to the agent doing the work (an AI agent, Claude); this record says what was chosen and why. It closes part (e) of OL-021 in the [open items](../OPEN-LOOPS.md) and changes no behaviour.

## Context

Version 1.0.0 was set on 2026-12-11, and packages with that number were built and installed for the pilot on 2026-12-12. After that, still under the same number, the tree gained the admin helper `scripts/admin-session.py` with its server-only listener, the `merge` API level, the pull request tool `scripts/trinium-pr.py`, a second agent snippet and guide corrections (2026-12-13), and then the fixes from the review after publication. All of these are in the deployment package, and the client guide is in every client package. So packages built from the current tree differ from the ones installed for the pilot while carrying the same name, and the digest table in the release checklist no longer matched what the pilot holds. Nothing was ever tagged or released as 1.0.0. The client programs behave the same in both: the Go code differs only in license headers, the module path and one test line.

## Decisions

1. **The current tree is version 1.1.0.** A new number, because two different sets of packages must not share one: an operator comparing digests could not tell which set they hold. The minor number rather than 1.0.1, because the additions are new functions (an API level and two operator tools), not only fixes.
2. **1.0.0 names the pilot build of 2026-12-12 only.** It was never tagged or published, and no 1.0.0 package will be. The first tag, when it is decided (D14 in the [release checklist](../RELEASE-CHECKLIST.md)), is `v1.1.0` or later.
3. **Rule from here on.** Once packages built under a version number have been installed on a real machine or published, a change to any packaged file takes a new number before the next build is installed: the patch number for fixes and corrections to the guides, the minor number for a new function, the major number for a change that breaks existing profiles, records or commands. Until then, the digest table in the release checklist follows the tree.
4. **What the 1.x line promises is unchanged.** 1.1.0 is pilot-ready in the sense of [ADR 0005](0005-pilot-release.md). Production stays on hold.

## Consequences

`scripts/build.py`, both installers and the guides name 1.1.0, and the release checklist holds the 1.1.0 digests. Client packages install into a new `1.1.0` directory beside 1.0.0; a working 1.0.0 client does not need reinstalling. A server built from the 1.0.0 deployment package takes the changed files as the [1.1.0 release notes](../RELEASE-NOTES-1.1.md) describe. Everything 1.1.0 adds has passed the local checks only.
