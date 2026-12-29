# Distributions and compatibility

KnightBus ships independent native artifacts. The default application integration
uses the C/C++ SDK to connect to an authenticated local service. The same SDK can
host the engine in process when its application has the required native permissions.
Neither mode requires the desktop manager.

| Artifact | Contents | Installation ownership |
| --- | --- | --- |
| `sdk` | Shared and static libraries, Windows import library, C/C++ headers, example, API documentation | Owned by the consuming application; bundle before application signing |
| `service` | `knightbus`, `knightbusd`, platform launcher/setup, documentation | Shared component, installed and removed explicitly by its owner |
| `desktop` | macOS app bundle, Windows per-user installer/executable, or Linux Debian package with documentation | Optional UI; connects to an existing compatible service |
| Native drivers | Separately installed OS or third-party components | Never removed by a desktop-only uninstall |

Every artifact includes `release.json`, `SHA256SUMS`, an SPDX 2.3 build dependency
SBOM, declared-license inventory, original license texts, and corresponding source
archives for MPL dependencies. The inventory includes target-filtered normal and
build dependencies; it is not a claim that every listed crate is linked into the
binary. Rust runtime copyright/license texts are included separately under
`licenses/rust-runtime`; operating-system frameworks are external prerequisites. Existing Windows adapters use independently installed usbip-win2
and UsbDk; they are third-party drivers, not original KnightBus implementations.
Their signing and licensing are independent of KnightBus publisher signing.

## Choose a download

Each [GitHub release](https://github.com/marcosmmb/knightbus/releases) provides
the following files. Replace `<platform>` with `macos-arm64`, `macos-x64`,
`windows-x64` or `linux-x64`.

- `knightbus-service-<platform>.zip` supplies the background service and CLI.
  Reuse a compatible installed service when possible.
- `knightbus-desktop-macos-arm64.dmg`, `knightbus-desktop-macos-x64.dmg`,
  `knightbus-desktop-windows-x64.exe` and `knightbus-desktop-linux-x64.deb`
  install only the optional UI.
- `knightbus-sdk-<platform>.zip` supplies the development files.
- The top-level `release.json` lists all twelve downloads with their exact URLs,
  SHA-256 digests, target triples, runtime requirements and publisher signing
  status. It also records product, source and API versions. `SHA256SUMS` covers
  the downloads and this index.

**Check publisher status before installing.** An `adhoc` Mac build has no verified
publisher or notarization. macOS may block it and it cannot install the privileged
USB service. Windows may warn about or block an `unsigned` installer. Publisher
signed builds are marked `developer-id-notarized` or `authenticode`. Linux
downloads have no publisher signature. Never disable OS protections for setup.

### Pin an SDK in a build

Select a tag and record the approved digest for the matching asset in your
project's dependency configuration. For example, after choosing a version
and setting `SDK_SHA256` to that pinned digest, a Linux build can run

```sh
tag=v0.2.0
asset=knightbus-sdk-linux-x64.zip
base=https://github.com/marcosmmb/knightbus/releases/download
curl -fL "$base/$tag/$asset" -o "$asset" &&
  printf '%s  %s\n' "$SDK_SHA256" "$asset" | sha256sum -c - &&
  unzip "$asset" -d "sdk-$tag"
```

Use the extracted `include/` and `lib/` together. Dependency update tools can
read `$base/$tag/release.json` and select an entry in `assets` by `component`,
`os` and `architecture`. Review its `sha256` before updating the pin.
Release candidates use tags such as `v0.2.0-rc.1`.

### Linux SDK discovery

The Linux SDK includes a relocatable `lib/pkgconfig/knightbus.pc` file.
From the extracted SDK directory, run these commands to check the version
and get the C compiler and linker flags.

```sh
export PKG_CONFIG_PATH="$PWD/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
pkg-config --modversion knightbus
pkg-config --cflags --libs knightbus
```

Applications using the C++ runtime loader can query the `includedir` and `libdir`
variables separately and load `libknightbus.so` by absolute path.

## Native deployment matrix

| Target | Artifacts | Service mode | Embedded mode |
| --- | --- | --- | --- |
| macOS 13+, Apple Silicon / Intel | SDK, service, desktop | Signed privileged broker; network worker runs unprivileged; same-account IPC | Host must arrange native USB permissions; ordinary sandboxed apps cannot assume access |
| Windows 11 x64 | SDK, service, desktop | Installing administrator's login task and filtered worker; not SYSTEM | Native importer/exporter privileges and separately installed drivers required |
| Linux x64, glibc | SDK, service, desktop | Unprivileged account with explicitly provisioned USB/sysfs permissions; optional systemd user unit | Same native permissions as service mode |

Release CI builds the Linux SDK, service and desktop on Ubuntu 22.04 (glibc 2.35).
The desktop uses GTK 3 and WebKitGTK 4.1. Install current distribution updates
before installing the desktop package. Check `runtime_baseline` in each release.
The v0.2.0-rc.1 and v0.2.0-rc.2 Linux packages were built on Ubuntu 24.04 and
lack pkg-config metadata. Windows and Linux ARM64 packages are currently unavailable.
macOS import is experimental and excludes ISO, SuperSpeed and remote wakeup.
See [adapter limits](architecture.md#native-adapters).
CI exercises native HID control/feature/interrupt forwarding for all nine OS pairs;
that does not establish compatibility with every physical device class. Shared
contract tests cover Embedded/Service semantics; native parity and performance
must be validated for each application's actual privileges and hardware.

## Install and remove components

Verify the archive's SHA-256 against a trusted published release, then its internal
`SHA256SUMS`. Checksums detect corruption; they do not establish publisher identity.
Extract each component into a separate versioned directory. A consumer must pin an
immutable release and checksum, never a moving `latest` download.

On each exporter, permit the configured USB and control TLS listener ports
(defaults TCP 3337 and 3338) through the firewall only on the intended trusted
network. The Windows installer configures LAN discovery and PIN pairing rules;
forwarding requires a separate rule for the installed daemon and those listener
ports. An importer normally needs only outbound access to the exporter. Keep these
rules explicit when using custom ports, and remove rules you created when removing
the shared service. Pairing alone does not configure network access or grant devices.

**SDK:** copy `include/` and `lib/` into the consuming application's dependency
layout. Use the dynamic library for the simplest native linkage. The static library
requires the platform's Rust/native system libraries. macOS dylibs have install name
`@rpath/libknightbus.dylib`; set the application's rpath to its bundled library
location. Windows applications load `knightbus.dll` from their private application
directory. Preserve notices and source archives when redistributing. The C++ wrapper
checks required exports and API versions before use. The C caller must check the
version functions before opening a handle. See `examples/control.c` in the SDK.

**Windows service:** install the VC++ v14 x64 runtime separately. From the extracted
service directory, open 64-bit administrator PowerShell under the account that will
use KnightBus and run:

```powershell
./install-windows.ps1 -Headless -SkipDriverInstall
```

This uses the existing guarded service installer and does not require WebView2 or
install a driver. Install the signed USB/IP UDE driver for import and UsbDk for export
separately; see [native prerequisites](../tools/install/INSTALL.md). The service
starts at that account's login, uses `\\.\pipe\knightbus-control`, and preserves
pairings in that account's LocalAppData. Use `uninstall-windows.ps1` from the installed
service directory to stop/drain and remove it. Keep the extracted distribution and
notices while installed. The legacy combined installer remains available, but is
not the independently owned desktop distribution described here.

**macOS service:** privileged setup requires Developer ID signing with the same
publisher Team ID pinned into the SDK/daemon and successful Apple notarization.
From your normal login terminal, create or reuse a private identity and run:

```sh
mkdir -p -m 700 "$HOME/Library/Application Support/KnightBus-headless"
./knightbus identity "$HOME/Library/Application Support/KnightBus-headless/identity"
./knightbusd --setup-native-service "$HOME/Library/Application Support/KnightBus-headless/identity"
"/Library/Application Support/KnightBus/knightbus-launcher" &
```

The setup command requests administrator authentication through `sudo`, refuses a
running system service, snapshots credentials under the original account, and uses
the same verified root-private installer as the desktop. It cannot replace a helper
owned by another identity. Keep the original identity for upgrades/rollback. The
launcher retains the login audit session; do not launch the network daemon as root.
Storage capture may require privacy permission for the initiating application.
Ad-hoc signatures are insufficient for this privileged setup.

Stop with `knightbus manage /var/run/knightbus/control shutdown` and wait for the
process to exit before upgrading. Shared native helpers live outside the app bundle;
deleting KnightBus.app does not remove them. For full service removal, after verified
shutdown an administrator can remove only `knightbusd` and `knightbus-launcher` from
`/Library/Application Support/KnightBus`. Retain `/var/db/knightbus` identity and owner
records for recovery. Never remove these files while other applications use the
service. No launchd job is installed by the current headless setup; start the launcher
explicitly from the intended login session after reboot.

**Linux service:** extract the service at `$HOME/.local/lib/knightbus/service`, create
`$HOME/.local/share/knightbus` with mode 700, then optionally install its supplied user
unit with `systemctl --user link "$HOME/.local/lib/knightbus/service/knightbus.service"`
and `systemctl --user enable --now knightbus.service`. The endpoint is
`$XDG_RUNTIME_DIR/knightbus/control`. Provision native device permissions separately;
the unit grants no USB capture or vhci permissions. To remove, disconnect devices,
run `systemctl --user disable --now knightbus.service`, verify it has stopped, unlink
only this user unit, run `systemctl --user daemon-reload`, and remove its executable
directory. Retain the private identity directory. Do not force-kill a host that has
not completed native cleanup.

**Linux desktop** installs separately from the service. Install the matching
service as described above, then run `sudo apt install ./knightbus-desktop-linux-x64.deb`.
Open **KnightBus** from your applications menu or run `knightbus-desktop` as
your regular user. It looks for the service at `$XDG_RUNTIME_DIR/knightbus/control`.
**Start local service** starts the linked systemd user unit. For a manually
started service, choose its socket in **Connection settings**. Closing the
window leaves the service and active sharing running. **Quit KnightBus**
requests service shutdown. Close the window before upgrading or running
`sudo apt remove knightbus-desktop` to remove just the UI.

**macOS and Windows desktop** installations also use a separate service.
On macOS open the DMG and copy `KnightBus.app` to Applications.
On Windows run `knightbus-desktop-windows-x64.exe` as your normal account.
Windows desktop requires WebView2. Configure the installed service endpoint in
Settings. These distributions contain no daemon; **Start local service** requires
an already installed service. Closing the window leaves the tray running. Choose
**Quit UI (sharing continues)** before replacing/removing the UI. Remove only its
app bundle, use the **KnightBus Desktop** uninstaller, or remove its portable
directory/shortcut; do not run the shared service uninstaller.
This retains running forwarding, native drivers, pairing state and other consumers.
Startup is opt-in through login items/Startup shortcuts. No automatic updater is
included. Keyboard navigation, visible focus, labels and connection-error flows
are covered by the browser suite; assistive-technology validation on packaged apps
remains a release checklist item.

## Upgrades, rollback, and versions

The product uses SemVer; pre-1.0 minor releases may change compatibility. Product
version, USB/IP framing, C ABI, JSON/activity APIs and IPC schema are separate:

- USB/IP data-plane framing remains 1.1.1; control extensions never alter its wire layout.
- `KB_ABI_VERSION` changes for incompatible C ownership/layout/calling conventions.
- `KB_JSON_VERSION` and `KB_ACTIVITY_VERSION` version their respective schemas.
- `KB_CONTROL_VERSION` versions the binary control/IPC contract. SDK and daemon
  must match it exactly; mismatches fail before a mutating operation.
- Native driver compatibility is adapter-specific; a new SDK does not authorize
  silently replacing a shared signed driver. There is no universal driver ABI number.
- `release.json` records these versions, target, source commit, lockfile digest,
  toolchain and signing status. `kb_version()` / `--version` report the built product.

Before replacing a shared service, stop all consuming applications' forwarding,
verify every session is Closed, and request graceful shutdown. Never infer safety
from a vanished UI. Keep the previous signed distribution and identity backup.
On failure, keep the service stopped, restore the previous executables, and restart
under the original account. Do not downgrade across an incompatible persisted-state
format: a future change must provide a tested migration and recovery procedure.
GUI and SDK updates must check compatibility with the retained daemon. Windows
setup refuses active sessions and retains a protected backup if startup fails;
inspect that backup rather than deleting the installation. Driver upgrades are
separate explicit administrator operations.

## Build and release

Python 3.11+, the pinned Rust toolchain, and native platform build tools are required
only by builders. Packaging uses lipo on Mac, objdump on Linux and Visual Studio
dumpbin on Windows to check the architecture of executables and libraries.
When a published crate omits license files, the packager retrieves the missing
texts from GitHub using the exact dependency versions, upstream commits and
SHA-256 hashes in `tools/release-notices.json`. Packaging requires network access
for these files and stops if verification fails. The ZIP contains the texts
so users can read them offline.

NSIS 3.08+ is required for Windows desktop installers; SDK and headless service
builds do not require NSIS. For example:

```sh
python3 tools/release.py --component sdk --target-dir target --output lab/releases/sdk
python3 tools/release.py --component service --target-dir target --output lab/releases/service
python3 tools/release.py --component desktop --target-dir target --output lab/releases/desktop
```

Use the [release PR workflow](../CONTRIBUTING.md#publish-a-release) to publish.
For a local versioned build, add `--release-version` on a clean checkout at the
matching version tag. On Mac pass `--sign`, `--team-id` and `--notary-profile`.
On Windows pass `--windows-certificate` and an HTTPS `--timestamp-url`. Pass
`--allow-unsigned` explicitly to build without a publisher certificate on these
platforms. Signing and notarization failures stop the build.

Cargo lockfiles and toolchains are pinned. Archive ordering, modes and timestamps
are normalized using `SOURCE_DATE_EPOCH` (default: source commit time), and archive
recreation is tested. This makes the container reproducible for identical payloads;
compiler, SDK, absolute debug paths and timestamped publisher signatures can still
change binary bytes. Do not claim bit-for-bit cross-host reproducibility without
comparing independent builds using the same toolchain/OS SDK. SBOM generation follows
[Cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html) and
[SPDX package fields](https://spdx.github.io/spdx-spec/v2.3/package-information/).
