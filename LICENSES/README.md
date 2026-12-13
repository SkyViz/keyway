# Licenses

Keyway uses two licenses (decision [0006](../docs/decisions/0006-panel-2026-12-11.md), accepted 2026-12-12):

| License | Applies to |
|---|---|
| **AGPL-3.0-only** | `src/Keyway.Server/`, `src/keyway-server/`, `web/` (control plane, relay, console) |
| **Apache-2.0** | Everything else: `src/Keyway.Core/`, `src/Keyway.Node/`, `src/keyway/`, `src/keyway-connector/`, `src/keyway-agent/`, `tests/`, `tools/`, the protocol spec and docs |

Each source file starts with an `SPDX-License-Identifier` line, which is what counts for that file.

The full texts, copied verbatim from the official sources on 2026-12-13 with the owner's OK:

| File | Source | SHA-256 |
|---|---|---|
| [AGPL-3.0-only.txt](AGPL-3.0-only.txt) | https://www.gnu.org/licenses/agpl-3.0.txt | `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0` |
| [Apache-2.0.txt](Apache-2.0.txt) | https://www.apache.org/licenses/LICENSE-2.0.txt | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |

The top-level `LICENSE` is a short pointer to this folder. Contributions are accepted under the Developer
Certificate of Origin (`Signed-off-by:`); there is no CLA.

## Third-party code in the packages

- **BouncyCastle.Cryptography 2.7.0**, MIT license: [BouncyCastle-MIT.txt](BouncyCastle-MIT.txt). Used for ML-KEM and
  ML-DSA only where the OS lacks them (decision 0007).
- **.NET 10 runtime** (in the self-contained packages), MIT license, © .NET Foundation and contributors. `tools/package.sh`
  copies the runtime pack's `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` into each self-contained package as
  `LICENSES/dotnet-runtime-*.TXT`.
