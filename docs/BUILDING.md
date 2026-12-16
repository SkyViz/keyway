# Building and running Keyway

## Build

Keyway is C# written at language level 5 on .NET 10. It has exactly one third-party dependency: BouncyCastle.Cryptography
2.7.0 (MIT, signed NuGet package), used for ML-KEM/ML-DSA where the OS has no native support (decision 0007; it
replaced the "no NuGet, no third-party code" rule of 0006). There are two ways to build it.

**With the .NET 10 SDK** (on PATH or in `~/.dotnet`):

```
tools/build.sh                 # bin/*.dll, run with `dotnet bin/<name>.dll`
tools/build.sh test            # build, then the 55 tests (KEYWAY_CRYPTO=bc dotnet bin/keyway-tests.dll: same on BouncyCastle)
tools/e2e.sh                   # 20 process-level checks on 127.0.0.1 (KW_PKG=<unpacked package> tests a package)
tools/package.sh [RID ...]     # self-contained packages for every OS into dist/, plus dist/SHA256SUMS
```

Every project is `LangVersion 5` (Directory.Build.props), so the code also builds **without an SDK** on Windows with
the C# compiler that ships with Windows: `tools/build-nosdk.sh` (no BouncyCastle, so only where the OS has ML-KEM/ML-DSA,
and without the BouncyCastle cross-provider tests in `tests/CryptoInteropTests.cs`).
The only third-party dependency is BouncyCastle.Cryptography 2.7.0 (MIT, signed by its authors and nuget.org), used
only for ML-KEM/ML-DSA where the OS lacks them. Supported systems and install steps: [PLATFORMS.md](PLATFORMS.md).

Runs on Windows, Linux, macOS and (portable build) any OS with a .NET 10 runtime; see [PLATFORMS.md](PLATFORMS.md).
Keyway refuses to run without post-quantum support; it never falls back to classical-only crypto.

## Try it on one machine

```
dotnet bin/keyway-server.dll init  --data data/srv          # prints the console token once
dotnet bin/keyway-server.dll serve --data data/srv          # control 127.0.0.1:7443, relay :7444, console http://127.0.0.1:7480/

# in another terminal: describe a site and a resource, then allow someone
dotnet bin/keyway-server.dll policy set my-policy.json --data data/srv     # see policy/examples/org.json
dotnet bin/keyway-server.dll token create --kind connector --site home --data data/srv
dotnet bin/keyway-connector.dll enroll --server 127.0.0.1:7443 --token <token> --name home-gw
dotnet bin/keyway-connector.dll run

dotnet bin/keyway-server.dll token create --kind user --user alice --data data/srv
dotnet bin/keyway.dll enroll --server 127.0.0.1:7443 --token <token>
dotnet bin/keyway.dll ls
dotnet bin/keyway.dll open workstation-rdp --port 13389     # then point any RDP client at 127.0.0.1:13389
```

Every listener binds to 127.0.0.1 by default. Exposing the server to other machines is a deliberate choice: pass
`--listen 0.0.0.0:7443` and `--relay-listen 0.0.0.0:7444` (or put it behind your own reverse proxy), and open the
firewall yourself.

## Layout

| Path | License | What |
|---|---|---|
| `src/Keyway.Core` | Apache-2.0 | Crypto suite, KWP/1, multiplexing, tickets, policy engine, TOTP, SSH CA, small HTTP server, key files |
| `src/Keyway.Node` | Apache-2.0 | Enrollment and home folder, client tunnels, connector, agent |
| `src/Keyway.Crypto.Bc` | Apache-2.0 | ML-KEM/ML-DSA through BouncyCastle for systems whose OS crypto lacks them |
| `deploy/packaging`, `tools/package.sh` | Apache-2.0 | Install scripts and per-OS packages |
| `src/Keyway.Server` | AGPL-3.0-only | Control plane, store, audit log, relay, console backend, alerts, GitHub sync |
| `src/keyway`, `src/keyway-connector`, `src/keyway-agent` | Apache-2.0 | Command-line programs |
| `src/keyway-server` | AGPL-3.0-only | Server and admin CLI |
| `web/` | AGPL-3.0-only | Console: ES modules, HTML and CSS, no build step and no third-party code (see `console/README.md`) |
| `tests/` | Apache-2.0 | Test runner, unit tests, end-to-end tests |
