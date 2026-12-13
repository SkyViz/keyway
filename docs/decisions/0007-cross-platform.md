# 0007. Every desktop and server OS

Status: **accepted (2026-12-12)**, at the owner's request: "make sure that this tool will be used for each and every
type of desktop and server OS (linux, unix, mac, windows, etc)". The owner approved the three downloads.

Changes to [0006](0006-panel-2026-12-11.md):
- **Build:** .NET 10 SDK 10.0.405, in the user folder (`~/.dotnet`). SHA-512 checked against Microsoft's release
  metadata. Code stays C# 5 (`LangVersion 5`), so the SDK-less build (`tools/build-nosdk.sh`) still works.
- **One third-party library, BouncyCastle.Cryptography 2.7.0** (MIT; author and nuget.org signatures verified). It
  is used only for ML-KEM-1024 and ML-DSA-65/87 where the OS lacks them: macOS, the BSDs, Windows before 24H2, and
  Linux with OpenSSL below 3.5. The crypto is reached through `IPqProvider`. Private keys are FIPS seeds, so both
  providers produce identical keys and interoperate; this is tested both ways.
- **Packages:** self-contained for win-x64/arm64, linux-x64/arm64, linux-musl-x64/arm64 and osx-x64/arm64, plus a
  portable framework-dependent build for any OS with a .NET 10 runtime.
- **Services:** systemd (hardened), OpenRC, launchd, FreeBSD/OpenBSD/NetBSD rc.d, and the Windows SCM (own small
  advapi32 host, no extra package). Machine installs use DPAPI machine scope plus a SYSTEM/Administrators-only
  folder on Windows, and root-owned 0700/0600 elsewhere.
- **Systems .NET can't run on** (AIX, Solaris/illumos, HP-UX, OpenBSD, NetBSD, appliances): reached through
  connectors, and watched agentlessly by an agent over OpenSSH with strict host-key checking and one fixed,
  read-only script.

Not done: code signing and notarization, native installers (.msi, .deb, .rpm, .pkg), and FreeBSD/macOS/Linux test
runs. See [../PLATFORMS.md](../PLATFORMS.md).
