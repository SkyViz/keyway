# Licenses

Keyway uses two licenses (decision [0006](../docs/decisions/0006-panel-2026-12-11.md), accepted 2026-12-12):

| License | Applies to |
|---|---|
| **AGPL-3.0-only** | `src/Keyway.Server/`, `src/keyway-server/`, `web/` (control plane, relay, console) |
| **Apache-2.0** | Everything else: `src/Keyway.Core/`, `src/Keyway.Node/`, `src/keyway/`, `src/keyway-connector/`, `src/keyway-agent/`, `tests/`, `tools/`, the protocol spec and docs |

Each source file starts with an `SPDX-License-Identifier` line, which is what counts for that file.

**To do before publishing:** the full license texts aren't here yet. Downloading them waits for the owner's OK
(panel round 6, arbitration C2.1). Add them as `LICENSES/AGPL-3.0-only.txt` (from https://www.gnu.org/licenses/agpl-3.0.txt) and
`LICENSES/Apache-2.0.txt` (from https://www.apache.org/licenses/LICENSE-2.0.txt). The top-level `LICENSE` is already a short pointer to this folder. Contributions are accepted under the Developer
Certificate of Origin (`Signed-off-by:`); there is no CLA.

## Third-party code in the packages

- **BouncyCastle.Cryptography 2.7.0**, MIT license: [BouncyCastle-MIT.txt](BouncyCastle-MIT.txt). Used for ML-KEM and
  ML-DSA only where the OS lacks them (decision 0007).
- **.NET 10 runtime** (in the self-contained packages), MIT license, © .NET Foundation and contributors. `tools/package.sh`
  copies the runtime pack's `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` into each self-contained package as
  `LICENSES/dotnet-runtime-*.TXT`.
