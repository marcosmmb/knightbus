# Contributing

Product versions come from the workspace package version in `Cargo.toml`.
Development builds append the first seven Git commit characters, including
optimized builds: for example, `v0.1.0-512514d` or `v1.2.3-512514d`.
Use `KNIGHTBUS_RELEASE=1` for an official version without the suffix, or
`tools/package.py --release-version` when packaging an official release.
For source snapshots without `.git`, set `KNIGHTBUS_GIT_COMMIT` to the original
commit hash. Without Git metadata or that override the suffix is `unknown`.
Packages record the built CLI's actual version in `BUILD_VERSION`; protocol and
C ABI version numbers are maintained independently.

Read the [architecture](docs/architecture.md) before changing crate boundaries.
Keep changes focused and explain the resulting behavior and validation in the PR.
Bug reports should include the OS, device and steps to reproduce the problem.

## Build and check

Install Rust and native build tools: Xcode Command Line Tools on macOS, Visual
Studio C++ Build Tools on Windows, or a C/C++ toolchain on Linux. The repository
pins Rust 1.88.0. The desktop app uses macOS's system webview, WebView2 on
Windows and WebKitGTK on Linux. For builds on updated Ubuntu 22.04 or 24.04, install
`pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libssl-dev`.
Building the desktop Debian package also requires `dpkg-dev desktop-file-utils`.
The Linux release smoke test uses `dbus-daemon xvfb xauth xdotool iproute2`.

The Makefile needs GNU Make and a POSIX shell. On Windows, use Git Bash with GNU
Make installed, or run the Cargo commands directly. From the repository root:

```sh
make help             # List commands
make check            # Workspace formatting, lint, tests and API docs
make desktop-check    # Desktop formatting, lint, tests and release build
make ui-setup         # Install UI test dependencies and Chromium
make ui-test          # Node and browser tests
make package-test     # Python packaging tests
```

UI tests use Node.js 22 and npm; packaging tests use Python 3. On Linux, install
Chromium's system dependencies with
`make ui-setup PLAYWRIGHT_INSTALL_ARGS="--with-deps chromium"` (this may need
administrator access). Windows installer recovery checks run with
`make windows-install-test`.

Use `make fmt` and `make desktop-fmt` to apply Rust formatting. Commands can be
overridden, for example `make check CARGO="cargo +stable"` or
`make package-test PYTHON=python`. Cargo honors `CARGO_TARGET_DIR`; the desktop
targets keep the app and its companion daemon in the same build directory.

CI runs workspace checks on Linux, macOS and Windows with the pinned and stable
Rust toolchains, and treats documentation warnings as errors. `make check` covers
one local toolchain and OS; desktop, UI, installer and fuzz checks are separate.
Ordinary workspace tests need no USB hardware or administrator access. Generated
API docs describe individual types and methods; keep those comments beside the code.

## Native USB CI

The native USB workflows use disposable GitHub-hosted runners for macOS → Windows,
macOS → Linux, Linux → Windows, and Linux → Linux. Each pair uses separate hosts.
The macOS fixture creates an OS-visible HID peripheral through
IOUSBHostControllerInterface. The Linux fixture uses a kernel HID gadget and a
loopback-only system USB/IP connection to expose that peripheral to the real
libusb exporter. The system tool is a fixture dependency, not a KnightBus runtime
dependency. The Windows importer uses the pinned, signed USB/IP controller;
the Linux importer uses the kernel `vhci_hcd` controller.

Native HID APIs check exact interrupt IN/OUT payloads, device removal, and zero
retained importer resources. Exporter shutdown must complete, and Linux must
restore the original local HID driver. The macOS fixture also checks HID feature
control transfers; the kernel HID gadget does not implement feature echo. These
fixtures implement peripheral behavior, not forwarding logic, and do not establish
physical-device compatibility.

The paired runners communicate over Tailscale using the normal KnightBus TLS
connection. Configure repository variables `TS_CLIENT_ID` and `TS_AUDIENCE`
for a Tailscale OIDC trust credential with Auth Keys write access and
`tag:knightbus-ci`. Grant tagged peers TCP access to ports 39472 (test
coordination), 39473 (KnightBus data), and 39474 (KnightBus control).
Keep this CI tag isolated from unrelated tailnet nodes in the tailnet policy.
Configure the Actions secret `KNIGHTBUS_NATIVE_TEST_SEED` as 32 random bytes
encoded as 64 hexadecimal characters. The harness derives an authorization token
bound to repository, run ID, attempt, and platform pair; both jobs receive the seed through
Actions secrets, and remove it from the environment before launching native hosts.
Tokens are not included in endpoint artifacts or logs. Every coordination endpoint
requires this token and an overlay source address; the first authenticated peer
is pinned for the run, with one enrollment and one result submission permitted.
The workflow fails before hardware setup if the secret is missing. Repository
configuration does not itself verify the tailnet's external ACL policy.
The credential's subject must match GitHub's actual repository identity and the
workflow event. Inspect the repository's subject prefix with:

```sh
gh api repos/OWNER/REPOSITORY/actions/oidc/customization/sub
```

Newer GitHub subjects include permanent owner and repository IDs. The Tailscale
action authenticates with short-lived GitHub tokens and removes its temporary
nodes during job cleanup. Native E2E runs automatically for relevant main/master pushes and
same-repository pull requests when those variables are configured. Fork pull
requests run the ordinary tests and native macOS component checks; their native
E2E jobs are skipped. A maintainer can test reviewed changes on a repository
branch. Restrict the Tailscale credential's `workflow_ref` claim to this
repository's `.github/workflows/native-tailscale.yml@*`.
Client binaries are cached; the first macOS run builds
the client from source. The workflows preserve the hosted Mac's DNS settings
and address peers by their overlay IPs.

Each native job uploads its assertion results and diagnostic logs. Private
identity keys are excluded. The macOS component workflow also checks native
transfers independently, without Tailscale. Neither workflow depends on `lab/`.
Native fixtures require privileges provided by the hosted runner images; they
are separate from the unprivileged workspace tests. Current device coverage is
vendor-defined USB 2 HID peripherals with control and interrupt
IN/OUT endpoints. Bulk, isochronous, desktop UI, and physical-hardware behavior
require separate coverage.

## Packaging

On macOS or Windows, `make package` builds the real app and daemon, then creates
a native package and ZIP under `lab/packages/`. It does not install them. Choose
a new destination for each build; the packager refuses to overwrite an existing
directory:

```sh
make package PACKAGE_OUTPUT=lab/packages/KnightBus-test
```

Packaging needs Python 3 (3.13 or newer on Windows for private staging ACLs) and the platform's native build tools. Windows also needs
NSIS 3.08 or newer (`makensis`) and Windows SDK SignTool on PATH. Its signed usbip-win2 driver
is downloaded and verified automatically, with its license and matching source.
To use an already prepared driver package, pass
`PACKAGE_ARGS="--driver-package /path/to/driver"`.

Development macOS packages receive a local integrity signature; development
Windows packages are unsigned unless signing is requested. Official packaging
(`--release-version`) requires `--sign` and `--team-id` on macOS, or
`--windows-certificate` and an HTTPS `--timestamp-url` on Windows. Windows signing
covers the applications, installer and embedded uninstaller. macOS notarization
is a separate step selected with `--notary-profile`; public distribution requires
it in addition to Developer ID signing. All application version stamps must agree
with the selected release mode, including with `--skip-build`. Use a packaged app
and the [installation guide](tools/install/INSTALL.md) for native USB setup;
`make desktop` runs the development executable without installing it.

## Implementation rules

- Put reusable protocol, scheduling and lifecycle behavior in the shared crates.
  Keep OS handles and API calls in native adapters.
- Prefer small public interfaces and short, clear functions and comments.
- Validate input and reserve resources before allocating or submitting work.
  Keep native buffers alive until the OS has finished using them.
- Cover behavior changes with unit or integration tests. Add a regression test
  for each bug fix, including failure and cancellation cases where relevant.
- Implement forwarding logic independently from specifications and OS contracts.
  Do not copy or translate another project’s forwarding implementation. The
  Windows package uses the pinned, unmodified usbip-win2 UDE driver through its
  public device interface and private loopback USB/IP, with its license and corresponding source included.
  Review new dependencies, their licenses and build scripts.

## Adding an OS adapter

Implement [`core::exporter::Driver`](crates/knightbus-core/src/exporter.rs) for a
physical device, or [`core::importer::Driver`](crates/knightbus-core/src/importer.rs)
for a virtual device. These traits require capability limits, native operations,
notifications and retirement. Their API comments define ownership and wakeup rules.

Exporters must implement configuration selection and an `InterfaceDriver` owning
one interface's native handles. Core decodes configuration, alternate-setting and
clear-halt requests, validates their targets and drains the affected transfers.
These requests never reach `submit`. Alternate changes receive only the targeted
interface; preserve other interfaces and report native USB errors through
`ControlError`. Failed topology changes retire the device through the shared worker.

Compose an exporter worker inside `Engine::new` and serve connections with
`transport::host::Host`. Importers keep a `transport::host::Remote` control link
and use its authenticated stream with `transport::importer::connect` to
validate descriptors, create the worker and forward requests using one budget.
Implement new cross-platform behavior in the shared contract and its tests first.

Test notification races, cancellation, removal and failed cleanup as well as normal
transfers. Portable regression tests belong with the crates.

## Fuzzing

The fuzz workspace tests whole-frame USB/IP, incremental USB/IP and control decoding. Its shared
assertions also run against synthetic fixtures in the ordinary test suite.
On Linux or macOS with a C++ compiler, run from the repository root:

```sh
rustup toolchain install nightly-2026-05-25 --profile minimal
cargo +1.88.0 install cargo-fuzz --version 0.13.1 --locked
cargo +nightly-2026-05-25 fetch --manifest-path tests/fuzz/Cargo.toml --locked
cargo test -p knightbus-usbip --locked --offline --test protocol write_fuzz_seeds -- --ignored
```

Then run each target (`decode`, `stream` and `control`) using:

```sh
ASAN_OPTIONS=quarantine_size_mb=32 CARGO_NET_OFFLINE=true cargo +nightly-2026-05-25 fuzz run --fuzz-dir tests/fuzz decode -- -max_total_time=45 -max_len=8192 -rss_limit_mb=512
```

Keep generated corpora and crash artifacts untracked. Minimize failures and add
regression tests. Contributions to KnightBus are licensed under [MIT](LICENSE);
third-party code retains its own license and notices.

Windows packaging runs the SHA-256-pinned third-party `innounp.exe` from
[Inno Unpacker](https://github.com/jrathlev/InnoUnpacker-Windows-GUI) to extract
the upstream driver installer. Use an unprivileged, disposable build account.
The installer itself is not run; every extracted driver file is also hash checked.

Release packaging supports Developer ID signing with `--sign`, `--team-id`, and
`--notary-profile` on macOS, or Authenticode with `--windows-certificate` and
`--timestamp-url` on Windows. The macOS Team ID is compiled into the helpers;
unsigned development builds cannot install privileged capture helpers.
Publish the generated ZIP checksum file through your trusted release channel.

### C++ SDK client checks

The C++17 wrapper regression test uses an isolated real daemon without selecting
or capturing USB devices. Build the SDK and service, then run:

```sh
cargo build -p knightbus -p knightbusd -p knightbus-ffi --locked
python3 tests/sdk-client/run.py
```

Set `CXX` to select a C++17 compiler or pass `--binaries PATH` for another build
directory. Rust tests cover activity cancellation, ambiguous mutations, ownership,
renewal, and the C ABI; the C++ test covers dynamic loading and response ownership.

## Publish a release

Use a clean clone with Git, GitHub CLI authenticated for write access, Python
3.11+ and GNU Make. The example versions below illustrate two separate PRs.

```sh
make release-preview VERSION=0.2.0-rc.1
make release-pr VERSION=0.2.0-rc.1
# After testing the candidate, prepare the stable release.
make release-pr VERSION=0.2.0
```

Preview checks the current HEAD without changing files or contacting GitHub.
The PR command fetches `origin/main`, creates and checks out
`release/v<version>`, commits the workspace and desktop versions and three
lockfiles, pushes the branch and opens a PR with generated notes. Use a version
newer than the one on main. Candidate numbers start at one. `make release`
continues to build optimized local binaries.

Review the PR and the native, packaging, API, UI and dependency checks before
merging. Keep code changes in separate PRs. CI verifies the exact version diff
against the first parent. Use a merge commit, squash merge or single-commit
rebase. Closing without merging, pushing a tag, or merging an ordinary feature
branch cannot publish a release.

After a same-repository release PR merges into main, **Publish release** checks
the merged commit again, rebuilds and tests all four native targets, and checks
the [download set](docs/releases.md#choose-a-download). Only the final job has
write access. It creates a tag at the merged commit, uploads to a draft, checks
GitHub's asset digests and publishes. Candidates stay prereleases. A stable
release becomes Latest unless a newer stable version already exists.

If a job fails, fix configuration or infrastructure and rerun the failed jobs
on the original workflow run. Keep any matching draft and tag intact. Retries
can resume an incomplete upload. A conflicting tag, an unrelated draft or an
already published version stops publication. Ship source corrections with a
higher version. The normal PR workflow exercises the complete download assembly
without using signing credentials or publishing. The longer Linux soak runs on
manual dispatch.

### Optional publisher signing

With signing variables unset, builds use ad-hoc signatures on macOS and ship
unsigned Windows and Linux downloads. The release notes and index disclose
the actual status. An ad-hoc Mac package cannot install the privileged USB
service. Configure signing in the repository's Actions settings as needed.

| Platform | Variables | Secrets |
| --- | --- | --- |
| macOS | `MACOS_SIGNING=enabled`, `MAC_TEAM_ID` | `MAC_CERTIFICATE` (base64 Developer ID Application P12), `MAC_CERTIFICATE_PASSWORD`, `MAC_APPLE_ID`, `MAC_APP_PASSWORD` (app-specific) |
| Windows | `WINDOWS_SIGNING=enabled`, `WINDOWS_TIMESTAMP_URL` (HTTPS) | `WINDOWS_PFX` (base64 code signing PFX), `WINDOWS_PFX_PASSWORD` |

Use this setup only for certificates permitted to be imported on ephemeral
runners. Keep private keys out of the repository. Enabling either platform
requires working credentials for it. Missing credentials, an invalid setting,
a failed signature check or rejected notarization aborts publication.
Native driver installation and signing remain separate.

## Independent distribution checks

`make package-sdk`, `make package-service`, and `make package-desktop` build separate
native artifacts. See [release policy](docs/releases.md) for signing and platform
requirements. `make package-test` includes the release inventory/archive regressions.
`python3 tests/release/build.py --output lab/releases/check` builds supported native
components, and `python3 tests/release/run.py --packages lab/releases/check` tests them through the
real C ABI and IPC. It selects no USB device. On Linux the test also extracts
the Debian package, opens the manager under Xvfb and checks its connection to a
private service. CI additionally tests Windows desktop
installation/removal under a disposable ordinary account while the independent
service stays available. The manually triggered control soak complements fuzzing, dependency
audit and the native nine-pair USB matrix; it does not replace hardware endurance
validation. Generated local reports belong under `lab/`.
