# Architecture

KnightBus carries USB requests between a virtual device on the importing computer
and a physical device on the exporting computer. Applications use their normal
USB drivers; KnightBus translates between native USB operations and USB/IP.

## Data flow

```mermaid
flowchart TB
    subgraph Importing computer
        App[Application and USB class driver] <--> Virtual[Native virtual USB adapter]
        Virtual <--> IW[Shared importer worker]
        IW <--> IT[USB/IP transport]
    end
    subgraph Exporting computer
        ET[USB/IP transport] <--> EW[Engine and shared exporter worker]
        EW <--> Physical[Native physical USB adapter]
        Physical <--> Device[USB device]
    end
    IT <-->|Mutually authenticated TLS 1.3| ET
```

Connection setup discovers the remote device, validates its descriptors and
capabilities, and publishes it through the importer's native USB stack. The
exporter checks access and acquires the physical device before confirming import.

For each transfer, the importer reads a native request and assigns its USB/IP
sequence. The exporter submits it to the physical device and returns the result.
The importer matches that result to the original native request and completes it.
Cancellation follows the same ownership rules as completion.

## Code map

Paths below are relative to the repository root. Crates live under `crates/`.

| Component | Owns |
| --- | --- |
| [`knightbus-usb`](../crates/knightbus-usb/src/lib.rs) | USB constants, setup packets and allocation-free descriptor validation; usable without the Rust standard library |
| [`knightbus-usbip`](../crates/knightbus-usbip/src/lib.rs) | USB/IP wire encoding, decoding and validation, with explicit allocation admission |
| [`knightbus-core`](../crates/knightbus-core/src/lib.rs) | Access policy, sessions, memory/request budgets, descriptor inventory and device workers |
| [`knightbus-transport`](../crates/knightbus-transport/src/lib.rs) | TLS identities, control liveness, USB/IP forwarding, deadlines and backpressure |
| [`knightbus-ipc`](../crates/knightbus-ipc/src/lib.rs) | OS-authenticated local management, protected host storage and the core control framing |
| [`exporters/knightbus-macos-exporter`](../crates/exporters/knightbus-macos-exporter/src/lib.rs) | IOUSBHost discovery, capture, transfers and native callbacks |
| [`importers/knightbus-windows-importer`](../crates/importers/knightbus-windows-importer/src/lib.rs) | Virtual controller ownership, driver channel encoding and Windows notifications |
| [`exporters/knightbus-windows-exporter`](../crates/exporters/knightbus-windows-exporter/src/lib.rs) | UsbDk discovery, temporary exclusive capture and overlapped USB transfers |
| [`exporters/knightbus-linux-exporter`](../crates/exporters/knightbus-linux-exporter/src/lib.rs) | sysfs inventory, libusb interface ownership and asynchronous transfers |
| [`importers/knightbus-macos-importer`](../crates/importers/knightbus-macos-importer/src/lib.rs) | IOUSBHost virtual controller, control-stage assembly and native request lifetimes |
| [`importers/knightbus-linux-importer`](../crates/importers/knightbus-linux-importer/src/lib.rs) | Kernel vhci_hcd attachment and bounded native USB/IP channel |

The core has no sockets or OS USB bindings. The transport uses the core and wire
codec. Native adapters implement core traits; the shared crates do not depend on
an OS adapter. The upstream Windows driver ships as a separate signed binary dependency.

## Shared workers and native ownership

The core's exporter worker preserves endpoint order, serializes configuration
changes, and tracks cancellation and retirement. Its importer worker correlates
native tokens with wire requests, manages endpoint credits, and tracks selected
interface settings. The transport drives these workers and forwards messages.

Native adapters own handles, OS buffers and callbacks. They report capabilities
before device publication and implement required notifications. Normal transfer
work wakes on events; deadlines and failed cleanup can still require timed checks.

Memory and request credits are reserved before allocation or submission and stay
with their owners. Bounded queues push back on producers. A cancellation request
or timeout does not prove that an OS callback has stopped: storage remains alive
until native retirement is confirmed. Failed cleanup retains affected resources
instead of freeing memory the OS may still access.

Peer admission includes retained replies and reserves headroom for a later peer;
existing native ownership is never revoked to rebalance shares. A late peer may
still receive a temporary resource error when existing reservations exceed its
new allowance. Each transport connection prepays bounded control storage. An
unfunded SUBMIT is discarded within the normal frame deadline, with ISO ranges
validated and retained for a correlated error reply. This keeps the stream
synchronized so subsequent cancellation can proceed without closing the session.
Malformed frames and unauthorized sequence/device references remain fatal.

## Native adapters

All exporters use the same [one-session storage approval](control-api.md#one-session-storage-approval)
contract. The SDK matches the live USB selection and asks the exporter for a
read-only media snapshot. After peer authentication, the shared plan checks
the snapshot before and after native preparation. Each exporter checks the disk
again when the lazy worker takes control. A missing or ambiguous mapping fails
closed. Only platform adapters interpret disk names and native identifiers.

Windows exporter discovery reads UsbDk's cached descriptors without capturing.
Device selection combines the driver identity with the Windows PnP arrival time;
ambiguous PnP matches fail closed. The broker creates a lazy capture worker, and
attachment rechecks the identity and descriptors before forwarding. The installed
System32 UsbDk helper is loaded with a restricted DLL search path. Each overlapped
request retains its buffers, packet results and event until terminal completion;
cancellation targets that exact request. Release returns the device to Windows.

The Windows exporter accepts one configuration and control, bulk, interrupt and
ASAP isochronous transfers. UsbDk cannot change configurations, so switching or
unconfiguring is rejected. Storage requires a single direct PnP disk child.
The exporter checks the USB and disk arrival times and verifies the offline
attribute on the disk interface. It holds the queried handle through UsbDk
redirection. Install the signed UsbDk runtime separately.

Linux exporter discovery reads kernel-cached sysfs metadata without claiming
interfaces. Authorized acquisition opens the exact selected USB device node,
checks its incarnation, detaches interface drivers, and submits asynchronous
libusb transfers. Cancellation retains each buffer until its terminal callback.
Release drains transfers, restores the original configuration, and reattaches
drivers detached by that owner. A crash may require rebinding or replugging the
device. Storage selection resolves the USB sysfs path to a single whole disk
and checks its disk sequence, device number and partition identities. The
mount table provides an early rejection. An exclusive whole-disk open guards
the actual driver handoff against local mounts.

The macOS importer uses Apple's `IOUSBHostControllerInterface`. A private serial
queue owns the controller, endpoint state machines and mapped kernel buffers.
The shared importer worker exchanges copied data and monotonic request tokens
with this queue. Endpoint pause and destruction invalidate tokens before a late
remote completion can touch a replacement request. Control setup, data and status
stages form one remote control request; native stage boundaries are preserved.
Controller destruction closes the user client and drains callbacks before native
storage and notification owners are released.

The provider supports one configuration, USB low/full/high speed, and control,
bulk and interrupt transfers up to 1 MiB. Isochronous, SuperSpeed and remote-wakeup
devices fail capability admission before publication. Creating a controller requires
the privileged broker or Apple's host-controller-interface entitlement. Normal
workspace tests do not create a controller or require administrator access.

The Linux importer uses the system `vhci_hcd` controller through its sysfs
attachment API. A private loopback socket connects that controller to the shared
importer worker; TLS still terminates in KnightBus userspace. Kernel request
identities are translated to the shared worker's tokens, with bounded queues,
per-endpoint ordering, and cancellation acknowledged only after remote retirement.
Closing the attachment's own socket requests removal; cleanup checks that its
port has retired and never detaches another client's port by number. Kernel and
libusb internal allocations are outside KnightBus's userspace admission budget.
The adapters do not invoke `usbip`, `usbipd`, or another forwarding application.

On macOS, the exporter uses IOUSBHost to access the physical device. On Windows,
the importer opens the signed usbip-win2 UDE controller. Each attachment owns a
private loopback socket with a random, one-use bus identifier. The adapter translates
USB/IP requests into the shared worker contract, preserving sequence IDs,
cancellation and replies. The LAN connection and access policy remain in KnightBus:
the driver's unencrypted TCP connection never leaves the local machine.
Admission checks USB 2 and USB 3 capacity separately and is serialized across
KnightBus processes. The pinned driver also checks exhaustion under its kernel lock.

The macOS desktop app requests removable-drive consent before sending a share
request to its root helper. The permission check uses the selected USB drive's
OS-reported raw device with a read-only open; it reads no drive data. The helper
checks access again before registering the device. Administrator setup installs
a small root-owned setuid launcher with one fixed operation: start the installed
daemon for the installing account. It rejects other accounts, arbitrary arguments
and writable executables, and clears inherited environment and file descriptors.
The app invokes this launcher directly, retaining its user-session identity for
removable-drive consent. The daemon itself is not setuid. The elevated supervisor owns native USB handles and starts a worker as the
installing user. TLS, pairing, discovery, policy and management run in that worker.
An inherited, bounded private channel carries validated USB operations to the
supervisor, which drains native requests before terminating the worker. The
control socket authenticates the installing account; its fixed root-owned alias
points to a private directory created for each worker launch. On Windows, the
supervisor similarly creates a medium-integrity worker with administrator groups
disabled and privileges removed, retaining native controller ownership itself. A system launch daemon
has no logged-in user session and cannot request this consent on the app's behalf.
Closing the UI leaves the helper running. After a reboot or full quit, start the
helper from the app. Administrator authorization is needed for installation or repair.

The Windows importer accepts one configuration, descriptor trees up to 4 KiB, transfers
up to 1 MiB, and up to 1,024 ISO packets. Bulk and interrupt endpoints have one
forwarded request per endpoint; ISO may use spare slots. Requests awaiting a slot
have a separate bounded queue. When that queue fills, the adapter stops reading
until completions free space, applying backpressure without detaching the device.
These budgets cover KnightBus userspace, not the upstream kernel driver's allocations.

The driver selects a virtual USB 2 or USB 3 port from the negotiated speed.
SuperSpeed and physical SuperSpeedPlus use USB 3 ports; KnightBus preserves physical
device descriptors, endpoint companions and BOS. This does not imply a 10 Gbit/s
virtual link or network throughput. Remote wake, bulk streams and scheduled ISO are
not supported. ISO uses ASAP scheduling and preserves packet lengths and errors.
Frame scheduling is handled by the upstream driver.

A clean detach verifies the attachment's private location, removes its virtual
device and stops reconnect attempts for that location. Pending control I/O retains
its storage until completion or acknowledged cancellation. If retirement cannot
be confirmed, the session is quarantined. Socket loss makes the driver retire the
virtual device; KnightBus does not persist attachments in the driver's registry.

Core also owns configuration changes, alternate-setting changes and halt recovery.
It validates each target and drains only the affected requests. Native adapters
implement explicit device/interface operations; each interface owns its own pipe
handles, so unrelated interfaces can keep their outstanding transfers.

To add an adapter, implement the core's native driver trait and reuse the workers
and transport. See [Contributing](../CONTRIBUTING.md#adding-an-os-adapter).

## Management path

```mermaid
flowchart TB
    Host[Host application] --> Direct[ControlConnection]
    Host --> Local[Unix socket / Windows named pipe]
    Local --> Framed[OS authority and versioned framing]
    Framed --> Direct
    Direct --> Engine[Core engine]
    Engine --> Policy[Grants, leases, attach / detach, events]
```

Management operations use the same engine through direct calls or OS-authenticated
IPC. Unix sockets check peer credentials inside a private directory; Windows
pipes reject remote clients and use an explicit owner/SYSTEM ACL. The C ABI and
installed daemon are separate hosting layers; this crate supplies their shared
control contract and native IPC boundary.

USB forwarding uses Mio readiness alongside native USB wakeups. Local management
uses Tokio for asynchronous Unix sockets and Windows named pipes with I/O
deadlines; its runtime does not schedule USB transfers.

Remote peers enroll certificates explicitly. TLS verifies the certificate chain,
exact paired identity and channel type, with resumption and early data disabled.
Pairing does not grant access: the engine filters device discovery and checks every
import against exporter grants. Administrators can inspect or revoke those grants.

```mermaid
flowchart TB
    Identity[Confirmed peer certificate] --> Control[Authenticated control link]
    Control --> Ticket[Short-lived, one-use import ticket]
    Ticket --> Data[Authenticated USB/IP connection]
    Data --> Grants[Exporter grants and native acquisition]
    Control --> Events[Exporter events and importer heartbeats]
    Events --> Lease[Expiring device lease]
    Grants --> Lease
    Lease --> Cleanup[Disconnect or revoke: drain native ownership]
```

Control and USB/IP use separate TLS connections bound to the same identity and a
one-use ticket. Heartbeats and bounded change notifications never enter USB/IP
frames. Losing control liveness drains the associated device even if its USB
socket stays open. Standard USB/IP compatibility connections use filtered
DEVLIST requests to refresh discovery instead of the separate event channel.

Control heartbeats wait for socket readiness, the next heartbeat, or an explicit
close wake. Local management admission has its own cancellable accept task, so
idle network listeners do not delay local commands. Native retirement uses wake
notifications and lifecycle deadlines, with a bounded retry for incomplete OS
notifications. Standalone forwarding retains a 10 ms host-check fallback when its
caller supplies cancellation only as a predicate; this is separate from heartbeat
and cleanup scheduling.

Connection counts, handshakes, management frames, event queues and transfer
storage have independent limits. Authentication and management limits do not
throttle normal USB transfers. A restart uses a fresh host epoch and requires
new authentication and acquisition; it never resumes stale native handles.

## Pairing and sharing

Each runner accepts `identity STATE_DIR` to create account-bound credentials on
macOS (Keychain) and Windows (DPAPI), and owner-only filesystem credentials on
Linux, which has no keystore provider. `identity STATE_DIR --owner-only` explicitly
selects filesystem protection for headless or service contexts. Use
`fingerprint STATE_DIR` to display the public identity. Exchange the generated
`certificate.der` files through a trusted channel, confirm the full fingerprints,
and enroll each side with `pair STATE_DIR CERTIFICATE.der FINGERPRINT`.
Pairing alone grants no device access. Keep the state directory private; never
copy `identity.bin` to another computer.

Account-bound creation verifies the sealed key before publishing it and writes no
plaintext identity file. User-mode companion startup migrates existing plaintext
identities, publishing and verifying the envelope before removing the plaintext.
A published envelope is authoritative: decryption failure never falls back to a
leftover plaintext file. Repeating startup finishes interrupted plaintext removal.
A failed initialization does not silently replace a partial identity.

`knightbusd --desktop STATE ENDPOINT` uses account-bound storage on macOS user
sessions and Windows, with an explicit `--identity-protection account|owner-only`
override for headless deployments. The macOS network worker owns identity storage
as the installing user and uses that user's Keychain in desktop app context.
Installation resolves the user identity before elevation and verifies the private
transfer snapshot under root; supervisor startup transfers validated private records
to the worker account before launching it.
Windows DPAPI binds to the scheduled task's account; changing that account requires
an explicit identity migration, not copying the envelope. Root/headless filesystem
protection and Linux's owner-only storage do not provide equivalent encryption at
rest. Neither mode protects against code already executing as its owning account.

The macOS exporter accepts:

```text
serve REGISTRY_ID USB_ADDRESS:PORT CONTROL_ADDRESS:PORT STATE_DIR IMPORTER_FINGERPRINT --capture MANAGEMENT_SOCKET [--storage-unmounted]
```

This explicitly grants the selected importer access to that physical device.
Capture requires OS permission; storage volumes must first be cleanly unmounted.
The management socket belongs in a separate private directory owned by the exporter
account, outside `STATE_DIR`. The credentials directory contains only identity and
peer records.
The Windows importer accepts:

```text
--tls USB_ADDRESS:PORT CONTROL_ADDRESS:PORT STATE_DIR EXPORTER_FINGERPRINT BUS_ID SECONDS
```

Local management uses `manage SOCKET list`, `permissions DEVICE_ID GENERATION`,
`grant DEVICE_ID GENERATION PEER`, `deny DEVICE_ID GENERATION PEER`, or `shutdown`
after the `manage SOCKET` prefix. Device IDs accept decimal or `0x`-prefixed hexadecimal values. Local management is
restricted to the host account. `unpair STATE_DIR FINGERPRINT` removes trust;
running exporters reload it and drain affected devices. Rotating an identity
requires new state and explicit re-pairing. Disconnections never silently reattach.

Traffic is encrypted between paired hosts, but a permitted importer controls the
USB device and can read its data. Ordinary logs contain status and metadata,
not USB payloads or private keys.

## Application hosting

`knightbus-core::platform` defines exporter discovery, inspection and capture
preparation, and importer capabilities and backend construction. Each native
crate implements these setup contracts as well as the existing transfer-driver
contract. Native handles, storage-consent mechanisms and controller APIs stay
inside those crates. Preparation creates a lazy backend; an authorized attachment
still owns physical capture.

`knightbus-platform` selects the available providers and broker-supported roles
at compile time. `knightbus-sdk` composes these providers with the existing
core/transport hosts and privileged broker proxies. Shared hosting does not
select OS APIs. Broker-issued device generations remain authoritative, and broker
errors never cause a fallback to direct native access.

Native packages with a standalone executable keep it beside their library.
The Linux and Windows exporters are also available through the shared daemon and SDK.
The `standalone` feature enables the executable and its optional transport
dependency; ordinary backend-library builds leave that feature disabled.
Build the standalone tools with `cargo build -p knightbus-macos-exporter
--features standalone` or `cargo build -p knightbus-windows-importer
--features standalone`. Their networking code uses the same provider contracts
as the SDK.

`knightbusd` adds an authenticated local listener and process shutdown handling;
`knightbus-ffi` adds opaque C handles, explicit response ownership and panic
containment. Neither adapter implements USB forwarding. Service management clients
can disconnect while native forwarding continues. Embedded owners retain the
host until shutdown and confirmed cleanup. See the [control API](control-api.md)
and [standalone commands](standalone.md).

The optional `knightbus-sdk/mdns` feature supplies untrusted address hints only.
It never changes identity enrollment or device authorization. User configuration
selects one native role; starting an importer does not automatically attach.

Windows controller mutations share an immutable byte-lock record at the OS-known
64-bit Program Files root (`KnightBusUsbipAdmission.lock`). Elevated
administrators and SYSTEM share one lock across accounts; ordinary users cannot
precreate its namespace. Opening validates the actual file owner and exact
administrator/SYSTEM ACL, rejects reparse points and hard links, and excludes
delete sharing. The record remains after shutdown; OS process exit releases the
lock. Do not remove it while any importer is running. The driver bootstrap uses
bounded concurrent loopback candidates with separate deadlines and accepts only
the random import token issued for that attach. Other administrators remain
inside the machine's trust boundary.

The macOS root launcher sends daemon stdout/stderr to a dedicated pipe reader.
It retains `service.log` and `service.log.1`, each limited to 8 MiB, under the
root-owned state directory. Rotation preserves recent output across starts and
uses one persistent lock record for concurrent launchers. Log files reject
symlinks, hard links and non-owner access. A busy lock or unavailable log storage
causes records to be dropped while the pipe continues draining; aggregate dropped
bytes are reported through the OS log at most once per minute, with a final report
on shutdown. The launcher imposes no regular-file size limit on identity or other
daemon writes.

On macOS, storage capture holds a scoped Disk Arbitration claim and mount-approval
callback from before the final unmounted-state check until the USB device and its
native operations are released. Claims use the physical USB incarnation and exact
IOMedia registry identities, so a reused BSD disk name does not authorize a
replacement drive. The macOS provider can request a clean unmount before the
claim. Mount and competing-claim attempts are rejected while the guard
is held. Synthesized APFS layouts currently fail closed as Unsupported pending
validation of their complete physical-store mapping; a consent flag cannot bypass
that check.
