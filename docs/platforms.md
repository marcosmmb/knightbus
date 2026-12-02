# Platform capabilities and installation

Backend availability is separate from device compatibility. The daemon reports
compiled exporter/importer roles through `host-status`; acquisition still checks
permissions, descriptors, resources, and the current device incarnation. Embedded
and Service modes use the same native adapters and need the same OS privileges.

| OS / architecture | Exporter | Importer | Availability |
| --- | --- | --- | --- |
| macOS / Apple Silicon, Intel | IOUSBHost | None | Existing exporter; OS capture permissions apply |
| Windows 11 / x64 | None | Signed usbip-win2 controller | Existing importer; separately installed driver required |
| Ubuntu 22.10 / x86_64, Linux 6.8.0-149 | libusb / usbfs | Kernel `vhci_hcd` | Experimental; native virtual-device interoperability tested |
| Linux / aarch64 | libusb / usbfs | Kernel `vhci_hcd` | Build and automated regression tests; native attachment not validated |
| Other Linux versions / architectures | Same adapters where available | Same adapters where available | Not yet validated; matching sysfs ABI and native permissions required |
| Android | None | None | Not implemented |

Windows export, macOS import, and Android USB Host integration remain unsupported.
No desktop installer or background service package is provided for Linux yet;
the supported entry points for these experimental adapters are the CLI, daemon,
and SDK. Physical-device validation of the Linux directions is pending.

| Direction | Native virtual-device validation |
| --- | --- |
| Linux KnightBus exporter → Windows 11 Pro x64 (10.0.26300) importer | Paired TLS; native HID enumeration; exact interrupt IN/OUT round trip; detach with no retained request or byte credits |
| Linux KnightBus exporter → external Linux `usbip` / `vhci_hcd` | Native HID enumeration, cancellation, detach, and restoration of the original local interface driver |
| External Linux `usbipd` / kernel USB gadget → Linux KnightBus importer | Native HID enumeration, exact interrupt IN/OUT round trip, and confirmed virtual-port retirement with no retained byte or request credits |
| macOS exporter → Linux importer | Paired TLS; native HID enumeration; exact interrupt IN/OUT round trip; confirmed removal with no retained byte or request credits |
| Linux exporter → Linux importer on a separate host | Paired TLS; native HID enumeration; exact interrupt IN/OUT round trip; confirmed removal and restoration of the exporter interface driver |

External peers are system installations used for interoperability, never bundled
or invoked by the KnightBus adapters. Virtual fixtures do not establish physical
USB ownership, timing, or device compatibility.

## Linux transfer limits

| Capability | Exporter | Importer |
| --- | --- | --- |
| Control, bulk, interrupt | Implemented | Implemented |
| Isochronous | ASAP only, up to 1,024 packets | ASAP only, up to 1,024 packets |
| Scheduled ISO, bulk streams | Unsupported | Unsupported |
| Device speeds | Low, full, high, SuperSpeed, SuperSpeedPlus | Low, full, high, SuperSpeed |
| Configurations | Up to 16; configuration changes supported | Exactly one |
| Configuration descriptor bytes | Up to 65,535 | Up to 65,535 |
| Transfer bytes | Up to 1 MiB | Up to 1 MiB |
| Outstanding native requests | Up to 64 | Up to 31, plus 64 bounded queued requests |
| Remote wake | Physical feature requests forwarded | Remote-wakeup-capable configurations rejected |

The native fixture coverage currently establishes control and interrupt behavior,
class-driver enumeration, cancellation, and detach. Bulk, ISO, SuperSpeed,
suspend/resume, and physical hardware need separate native validation. Compiling
an adapter or accepting a descriptor does not establish those compatibility claims.
Remote wake across machines is not provided by USB/IP. Disconnect before sleep;
there is no automatic reattachment after connection loss or restart.

The importer supports the Linux 6.8 `vhci_hcd.0` sysfs attachment/status layout and
selects a free port in the appropriate USB 2 or USB 3 hub. Additional controllers
and changed sysfs layouts are not advertised as supported. It never loads a module,
installs a driver, or elevates privileges automatically.

## Build and run on Linux

Install the repository's pinned Rust toolchain and a C compiler, then build:

```sh
cargo build --workspace --release --locked
```

The Linux exporter dependency builds libusb from its pinned general-purpose USB
library source. It does not require a system libusb development package and does
not bundle a third-party forwarding application. The Rust adapter owns device
selection and coordination; the existing core owns USB/IP and authorization.

For import, enable the system controller explicitly:

```sh
sudo modprobe vhci_hcd
cat /sys/devices/platform/vhci_hcd.0/status
```

The service account needs write access to the controller's `attach` attribute.
For export it needs read/write access to the selected `/dev/bus/usb/BBB/DDD` node.
An administrator must grant narrowly scoped USB permissions to the dedicated
service account. The daemon rejects execution as root before opening network
listeners. Avoid
world-writable USB device nodes or control sockets. A device node's permission
does not grant another account access to the daemon's authenticated local socket.

Follow [standalone operation](standalone.md) to create private identity and endpoint
directories for the account running the daemon, pair computers, and explicitly
grant a selected device. Use the same account for the CLI and daemon. On Linux,
the existing `registry` configuration field takes the sysfs incarnation identifier
printed by `knightbus local-list`; it is not a VID/PID or a reusable bus address.
An importer configuration uses an absolute Unix path for `state` in place of the
Windows path in the example.

`capture=true` authorizes taking interfaces from their local drivers only when an
authorized importer attaches. Stop local users of the device first. For storage,
cleanly unmount every volume and explicitly set `storage_unmounted=true`; KnightBus
does not unmount filesystems for you. Hubs and USB billboards are not offered for
sharing. Release returns captured interfaces to their drivers; after a process
crash, replugging the device may be necessary.

Use `knightbus manage ENDPOINT host-status` for setup guidance and
`knightbus manage ENDPOINT sessions` to distinguish `Acquiring`, `Active`,
`Draining`, `Quarantined`, and `Closed`. Missing modules, denied USB access,
unsupported descriptors, and exhausted ports return errors rather than falling
back to input emulation or unencrypted networking.

The system `usbip` and `usbipd` tools may be used as external interoperability
peers in isolated tests. They are not runtime dependencies. Production daemon
connections use paired, mutually authenticated TLS and separate device grants.
