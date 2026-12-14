# Third-party notices

Trinium's own source is licensed under the Mozilla Public License 2.0 ([LICENSE](LICENSE)).

## In this repository

No third-party source code is copied, adapted or vendored into this repository. There is no `vendor/` directory and no bundled binary. The Python tools use only the Python standard library.

## Linked into the built programs

`scripts/build.py` compiles two Go programs. The resulting binaries contain code from the projects below, and each client package carries their license texts in its `licenses/` folder.

| Component | Version | License | How it is used |
| --- | --- | --- | --- |
| Go standard library and runtime | 1.27.5 | BSD-3-Clause, with the Go patent grant | Compiled into both programs. The package also carries the notices of the `golang.org/x` code the standard library vendors (crypto, net, sys, text) |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause, with the Go patent grant | The only direct module dependency (`go.mod`), fetched by the Go tool at build time. Linux file checks and Windows DPAPI bindings |

Both are compatible with distribution alongside MPL-2.0 code. BSD-3-Clause requires that their copyright notice and license text accompany binary distributions, which the `licenses/` folder in each package does.

Copyright notices: Go and `golang.org/x/sys` are Copyright 2009 The Go Authors. The full texts ship with the Go toolchain (`$(go env GOROOT)/LICENSE`, `PATENTS`) and with the module (`$(go list -m -f '{{.Dir}}' golang.org/x/sys)/LICENSE`).

## Used but not distributed

Trinium runs alongside these separate programs. They are installed from their own publishers, are not part of this repository or its packages, and keep their own licenses.

| Component | License | Relationship |
| --- | --- | --- |
| [OpenBao](https://github.com/openbao/openbao) 2.7.3 | MPL-2.0 | The server. Used unmodified, through its network API and command line |
| [openbao-plugin-secrets-github](https://github.com/rknightion/openbao-plugin-secrets-github) v0.1.7 | Apache-2.0 | Server plugin that mints GitHub App tokens. Downloaded and verified by digest, not redistributed |
| Git | GPL-2.0 | Calls the credential helper as a separate program |
| systemd, OpenSSL, curl, nftables, OpenSSH | their own licenses | Operating system tools the units, scripts and labs call |

The complete inventory, with versions and development-only tools, is in the [dependency and license inventory](docs/security/DEPENDENCIES.md).

## Prior work consulted

[git-credential-vault](https://github.com/Luzifer/git-credential-vault) (Apache-2.0) was reviewed as a possible starting point and not used ([ADR 0002](docs/adr/0002-upstream-and-validation.md)); no code was taken from it.
