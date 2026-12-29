# Control API and C ABI

`KnightBusControl` in `knightbus-core` is the application contract. Both adapters
use its `Command`, `Reply`, stable `Error`, session state and bounded events.
`knightbus-sdk::Embedded` calls the same host that `knightbusd` exposes through
OS-authenticated `knightbus-ipc`. `Runtime::exporter` also accepts an application
provided engine/backend without introducing a second forwarding implementation.

The current control schema is version 5; the independently versioned C ABI is 1.
`Info` returns the control version, restart epoch and monotonic milliseconds.
`Version` returns the product build, such as `v0.1.0-512514d`; it does not change
the control or ABI version. Older hosts can reject this optional metadata command.
The CLI exposes it as `knightbus manage ENDPOINT version`; `knightbus --version`
reports the local executable instead. C callers can use `kb_version()` for the
library's immutable NUL-terminated product version (do not free it).
The SDK negotiates before exposing operations, translates relative timeout
milliseconds to the host clock, and never automatically replays failed calls.
`KnightBusControl::call` itself takes an absolute **host-clock** deadline. Do not
pass a wall-clock timestamp or another process's uptime. The C `kb_call` timeout
is relative and replaces the frame's deadline field.

The IPC client has a five-second I/O bound. Expired/ambiguous I/O invalidates its
connection; create a new connection and inspect state before retrying a mutation.
Queued deterministic services can cancel undispatched request IDs. Live endpoints
execute in order; accepted asynchronous attach is cancelled with `Detach`, followed
by events/status until retirement. No successful cancellation implies that native
buffers have already retired.

Local callers derive authority from OS credentials, never request fields. Unix
listeners require a private parent and same-UID peers; Windows pipes have a
protected owner/SYSTEM ACL and clients verify endpoint ownership. Events belong
to their connection. Another connection cannot poll a subscription even under the
same OS account. All pending subscriptions retire on disconnect; device leases
remain host-owned. Native drivers and entitlements are independent requirements.

## C ownership and threading

`kb_embedded_open` accepts UTF-8 configuration bytes. `kb_service_open` accepts a
UTF-8 local endpoint path. Both require the expected ABI version and set the output
handle to NULL on failure. They never retain input pointers. Each handle must be
used by one thread at a time; distinct handles can be used concurrently. C callers
must supply valid, aligned objects and correctly sized readable/writable buffers.
NULL and length validation cannot make an invalid C address safe.

`kb_call` accepts one bounded request frame with increasing nonzero request IDs.
A zero return means a `KbBuffer` response exists; the response itself contains the
operation result/error. A nonzero return is a validation/adapter failure and
produces no buffer. `kb_buffer_data` and `kb_buffer_len` borrow immutable bytes;
`kb_buffer_free` releases the buffer exactly once. Responses survive closing the
originating handle. All errors are owned numeric values; there are no borrowed
error strings or thread-local last-error pointers.

`kb_close` consumes a handle exactly once. For Embedded it stops and joins the
native host; for Service it closes only the management connection. NULL close/free
are no-ops. Panics at callable mutation boundaries are contained; a panicking
handle is poisoned and cannot be reused. A panic does not establish native cleanup.
Do not build this library with `panic=abort` if panic containment is required.

Subscribe/Poll/Unsubscribe provides asynchronous, bounded event delivery with no
application callbacks under engine locks. On overflow, a `Resync` event requires
new snapshots. USB reports, URBs and buffers have no representation in the control
request schema. Polling must respect the local rate limit (32 requests per second).

## Binary management schema

Use `knightbus-ipc::{encode_request,decode_response}` from Rust. C/C++ clients can
encode the following fixed widths; native struct padding is never transmitted.
All management integers are little-endian. Complete frames, including the prefix,
are limited to 64 KiB. Unknown tags, trailing bytes, invalid booleans, excessive
counts and non-increasing request IDs fail closed.

A request contains `u32 body_length`, `u16 version`, `u64 id`, `u64 deadline`, then
`u8 command_tag` and its arguments. A device key is `(u64 id, u64 generation)`;
a session ID is `(u64 epoch, u64 serial)`; a peer fingerprint is 32 bytes.

| Tag | Command | Arguments |
| --- | --- | --- |
| 0 | List | none |
| 1 | Authorize | device key, peer, u8 allow (0/1) |
| 2 | Attach | u16 count, device keys (1–256, further host limits apply) |
| 3 | Detach | session ID |
| 4 | Status | session ID |
| 5 | Heartbeat | session ID |
| 6 | Subscribe | none |
| 7 | Poll | u64 subscription |
| 8 | Unsubscribe | u64 subscription |
| 9 | Forget | session ID |
| 10 | Shutdown | none |
| 11 | Permissions | device key |
| 12 | Info | none |
| 16 | Host | remaining payload: one UTF-8 host request JSON object |
| 17 | Version | none |
| 18 | LeaseGrant | device key, peer, u64 ownership token, u64 TTL milliseconds |
| 19 | RenewGrant | device key, peer, u64 ownership token, u64 TTL milliseconds |
| 20 | ReleaseGrant | device key, peer, u64 ownership token |
| 13 | Inspect | device key |
| 14 | Sessions | none |
| 15 | Unshare | device key |

A response contains `u32 body_length`, `u64 id`, `u16 error`. A nonzero error ends
the frame. A successful response then contains `u8 reply_tag` and its value.

| Tag | Reply | Value |
| --- | --- | --- |
| 0 | Done | none |
| 1 | Devices | u16 count; repeated device key, u8 busy, u8 shared, u16 vendor, u16 product, u32 speed, u8 class, u16 name length, UTF-8 name |
| 2 | Session | session ID, peer, u8 state, u16 terminal error, u16 device count, keys |
| 3 | Subscription | u64 ID |
| 4 | Event | u8 present; if present: u64 sequence, u8 kind, u8 session-present, optional session ID |
| 5 | Peers | u16 count, fingerprints (maximum 255) |
| 6 | Info | u16 version, u64 epoch, u64 monotonic milliseconds |
| 10 | Version | remaining payload: 1–64 ASCII alphanumeric, dot, hyphen or plus bytes |
| 7 | Inspection | device key and descriptor topology (below) |
| 8 | Sessions | u16 count, session IDs |
| 9 | Host | remaining payload: one UTF-8 `{kind,value}` host reply JSON object |

States: 0 Acquiring, 1 Active, 2 Draining, 3 Quarantined, 4 Closed. Event kinds:
0 Inventory, 1 Session, 2 Resync. Errors: 1 Invalid, 2 State, 3 Unsupported,
4 Unavailable, 5 Denied, 6 NotFound, 7 Version, 8 Deadline, 9 Cancelled,
10 Exhausted, 11 Internal, 12 Cleanup. Zero means no error.

Inspection encodes its device metadata using the canonical 320-byte USB/IP import
reply record (that record alone uses USB/IP network byte order), then a u8
configuration count. Each configuration contains u8 value and u16 interface count.
Each interface contains u8 number, alternate, class, subclass, protocol and endpoint
count. Each endpoint contains u8 address and kind, u16 maximum packet size, u32
service bytes, u8 interval and u32 supported flags. Endpoint kinds use USB values:
0 control, 1 isochronous, 2 bulk, 3 interrupt. A topology exceeding the bounded
management frame returns Exhausted. This metadata is not a USB transfer channel.

Exporter visibility and permissions remain enforced in the engine. The importer
host supports discovery, inspection after import, up to eight simultaneous single-device attachments, independent detach,
status, sessions, events, forget, info and shutdown. Exporter-only policy mutations
return Unsupported there. Importer liveness is maintained by its authenticated
transport; local UI clients need not send heartbeats.

## Sharing state (control version 4)

Device-list records include a `shared` boolean after `busy`, indicating whether
any access grant exists. A selected device with no grants is not shared.
Unshare clears this flag immediately and retires any active attachment.
Physical host records include a stable `id` separate from their registry
incarnation; capture generations advance on re-sharing after retirement.

## Device names (introduced in control version 3)

Device-list records append a u16 byte length and UTF-8 product name, limited to
128 bytes; zero means no name is available. Names are display metadata and use
the same grant filtering as device IDs. Authenticated network control handshakes
include this filtered inventory before USB discovery. Both computers and their
local app/service must use the current control version; older peers fail version negotiation.
The C calling ABI remains 1; `KB_CONTROL_VERSION` is 5.

## Host setup (introduced in control version 2)

Control version 2 adds request tag 16 (`Host`) and reply tag 9 (`Host`). Each
contains one UTF-8 JSON value occupying the remainder of the bounded frame.
The larger frame bound accommodates the existing maximum public certificate and
paired-peer limits; USB transfer payload limits are unaffected. Types are defined in `knightbus_core::host`; unknown fields/operations and trailing
bytes fail closed. Existing request tags retain their layouts. Device-list reply records now append
`vendor:u16`, `product:u16`, `speed:u32` and `class:u8` after the busy boolean,
all multibyte values little-endian. These are authorized display metadata, never
credentials. This lets importers identify devices before native attachment. Version 1 clients must
upgrade; the C calling ABI is unchanged, with the control version checked independently.
Identifiers in host JSON are decimal strings, preserving full 64-bit values.
Physical records include an optional OS product `name` (at most 128 UTF-8 bytes).
It is display metadata only; authorization still uses the exact device generation.

Status includes a `discovery` capability indicating whether the service supports
mDNS; older replies without this field are treated as unsupported. Advertise starts,
updates or withdraws computer presence independently of USB selection. It uses the
service's own public fingerprint and publishes no certificates or device inventory.
Discover returns at most 64 unverified nearby computer names, fingerprints and
configured USB/control addresses, excluding the service's own identity. Names are
bounded to 192 UTF-8 bytes. No advertised address implies a listening exporter or
a trusted peer. Browse retains its active-exporter address-hint behavior.

Host request objects use `operation` with a snake-case operation name. Supported
operations and their remaining fields are:

| Operation | Fields |
| --- | --- |
| `status`, `physical`, `clear`, `browse`, `discover`, `pairing_status`, `pairing_cancel` | none |
| `inspect` | `registry`: decimal-string OS incarnation |
| `pair` | `certificate`: hex DER, `fingerprint`: full lowercase SHA-256 hex |
| `revoke` | `fingerprint` |
| `export` | `registry`, `usb`, `control`, `capture`: bool, `storage_unmounted`: bool, optional `announce`: bool (default false) |
| `check_export` | `usb`, `control`; validate an already prepared export without capture |
| `check_import` | `fingerprint`, `usb`, `control`; authenticate both candidate endpoints as the enrolled peer without selecting a role or attaching devices |
| `import` | `fingerprint`, `usb`, `control` |
| `lease_import` | `fingerprint`, `usb`, `control`, `token`: nonzero decimal string, `ttl_ms`: integer |
| `renew_import` | `token`, `ttl_ms` |
| `release_import` | `token` |
| `advertise` | `enabled`: bool, `name`, `usb`, `control` |
| `pairing_start` | `name`, `usb`, `control` |
| `pairing_join` | `address`: pairing listener, `pin`: six-digit string, `name`, `usb`, `control` |

Unless annotated otherwise, fields are strings. `usb` and `control` are socket
addresses; importer tokens and TTL bounds are described below. Host replies use
`kind` (`status`, `physical`, `hints`, `nearby`, `pairing_offer`, or
`pairing_progress`) and the typed `value`. Mutations without a returned host value
use the ordinary Done reply. Only trusted local administrators may use them. The standalone
idle-capable service handles setup; raw engine hosts reject unsupported host
operations. Remote TLS peers cannot invoke administrative host operations.
Pairing persists public certificates after exact fingerprint confirmation; it
never grants device access. Runtime device grants remain core Authorize/Unshare
operations. Setup exposes neither private key material nor arbitrary filesystem
paths. Role selection uses the service's own identity directory and cannot spawn
programs or install drivers. Clear refuses active/draining/quarantined sessions, any remaining exporter grant,
and an unexpired activity-owned importer selection.
Selection and authorization mutations reserve one transition slot. A concurrent
mutation returns Exhausted immediately; it does not occupy an IPC worker waiting
for another request. Clear requests shutdown only after sessions are closed and ownership is idle, and
returns Exhausted while the background worker is retiring. Retry Clear to finish;
the retiring selection remains reserved and rejects new attachment/grant work.
Import lease expiry still cancels its runtime while another mutation is running.

The service's monotonic clock is independent of its selected native host. It
translates remaining deadlines before forwarding an existing control command.
It owns that runtime until explicit clearance or service shutdown, independent
of control connections and GUI lifetime. No automatic reattach occurs on restart.

PIN pairing is available when Status reports `pin_pairing=true`. PairingStart
returns a six-digit secret, a temporary listener address and a two-minute lifetime.
PairingJoin starts a bounded asynchronous exchange; PairingStatus reports Waiting,
Connecting, Paired or Failed, without returning the secret. PairingCancel closes
the local attempt and joins its worker. Host shutdown also cancels pending pairing.
The secret type redacts Debug output. Discovery includes an optional `pairing_port`
while an explicit offer is open; it never includes the PIN or certificate.

The protocol pins RustCrypto `spake2 = 0.5.0-pre.0` with Ed25519 and its
`getrandom` feature, then uses ring HKDF-SHA256 and
ChaCha20-Poly1305 with separate directional keys and sequence nonces. Encrypted
certificates must match their full fingerprints and existing store limits. Both
sides confirm the exchange before reporting success; an interrupted commit can
leave one-sided trust and must not be reported as completed. A valid PIN proof
consumes the offer even when later confirmation fails. Failed encrypted PIN proofs count toward the five-attempt limit. Bare connects,
truncated exchanges and malformed group elements do not consume guesses, but
remain bounded by the offer and per-attempt deadlines. All reads, writes and connection setup share
absolute deadlines and cancellation checks. The underlying SPAKE2 crate has not
had an independent security audit; these protocol tests are not a security audit.
Pairing never selects a backend, shares a device or starts a USB session.

Both declared USB and control addresses must use the same concrete IP. After
proof authentication, that IP must match the pairing TCP peer address observed
by the other computer; a mismatch returns Denied before enrollment. Use the
interface selected by the actual pairing route. Advertising one interface while
connecting through another, NAT that translates the declared address, proxies,
and mismatched IPv4/IPv6 addresses are unsupported by this pairing protocol.
A correct PIN with Denied can therefore indicate an address mismatch; reopening
the consumed offer requires an explicit PairingStart.

The exact prerelease pin preserves the currently tested PAKE implementation and
its `rand_core::TryRng` integration. It uses the newer curve25519-dalek/digest
family selected by the lockfiles. Fixed-entropy transcript and shared-secret
vectors check compatibility with the preceding 0.4.0 protocol. These facts do not
establish a security audit or a need to track future prereleases. Before replacing
the pin, review the candidate release and advisories, update all three lockfiles,
and run transcript/domain-separation, wrong-PIN, malformed-proof, source-binding
and cross-version enrollment tests. Keep an exact version after that review.

Host status includes `process_id` for waiting for complete service exit,
`capture_ready` for an available capture backend, and an optional Windows `driver`
preflight (`missing`, `staged`, or `unavailable`). Capture still requires access
to the selected device. Driver preflight queries a read-only SetupAPI
information set without creating a controller. The `staged`
value means a USB/IP UDE controller is present, not successful device attachment. Restart the
service after changing driver packages. Physical host inventory excludes USB hubs
and billboard devices; raw CLI enumeration remains available for inspection.

## Application grant lifetimes (control version 5)

Applications that share only during an activity should use `LeaseGrant`,
`RenewGrant`, and `ReleaseGrant` instead of persistent `Authorize` grants. Host
status reports `grant_leases=true`. Version 5 negotiates these semantics and the
status capability explicitly: update both network peers, local services, SDKs,
and other management clients together. The C calling ABI remains 1. There are no
changes to USB/IP framing or to native backends.

`LeaseGrant` takes an exact device key, paired importer fingerprint, nonzero
application-generated 64-bit ownership token, and relative TTL from 1 through
`MAX_GRANT_LEASE_MS` (15,000 milliseconds). Use a fresh cryptographically random
token per activity, retained only in memory. The token distinguishes application
ownership; it is not an authentication credential. Only administrators can manage
these grants. Service hosts check persistent peer enrollment before creation and
renewal, just as they check ordinary authorization.

Creation refuses any existing grant for that device/peer, including one with the
same token. It does not adopt standalone permissions. Renewal requires the
original token and an unexpired grant; an expired/revoked grant cannot be revived
by renewal. `Authorize(allow=true)` cannot silently convert an application grant
into a persistent one. An explicit administrator deny, unshare, peer revocation,
physical removal, or generation change can still invalidate a grant.

`ReleaseGrant` revokes only a matching device/peer/token and uses the existing
native drain path. An absent grant is an idempotent success; a stale device key
is NotFound, and a different owner or persistent grant is Denied. Release success
acknowledges revocation, not completed native release. Observe session status:
Draining and Quarantined never mean that native resources have retired.

Expiry uses the exporter's monotonic clock. It denies new admission immediately
and drains existing imports on the next engine tick, independent of control
connection lifetime and importer heartbeats. Hosts must keep ticking without a
management client; the shipped host also ticks during idle housekeeping. Restart
never restores these grants. Renew well before expiry, stop renewing as soon as
an activity ends, and explicitly release on normal completion. On an ambiguous
mutation failure, inspect state or release the original token; never automatically
replay creation with a new token. These operations have identical semantics in
Embedded and Service modes. Existing persistent grants keep their original
connection-independent semantics.

The CLI exposes `lease-grant ID GENERATION PEER TOKEN TTL_MS`,
`renew-grant ID GENERATION PEER TOKEN TTL_MS`, and
`release-grant ID GENERATION PEER TOKEN` through `manage ENDPOINT`.

## JSON C facade

`kb_json_version()` reports `KB_JSON_VERSION` (currently 1). The optional
`kb_call_json(handle, json_version, bytes, length, timeout_ms, &out)` entry point
parses and presents the same control commands, avoiding a binary management codec
in every C/C++ consumer. All three constructors support JSON commands. Host setup requires
`kb_service_open` or `kb_embedded_host_open`. The fixed-role `kb_embedded_open`
constructor accepts only runtime commands.
It uses the same thread, timeout, authentication and panic-containment rules as
`kb_call`. It never forwards USB data or starts an extra process.

Requests are UTF-8 JSON without a trailing NUL, at most `KB_MAX_JSON` (256 KiB):

```json
{"kind":"control","value":["list"]}
```

The `control` array uses the shared CLI command vocabulary, with at most six
string arguments of at most 256 bytes each. It also exposes `subscribe`,
`poll SUBSCRIPTION`, and `unsubscribe SUBSCRIPTION`. Every 64-bit identifier and
token is a decimal string, preserving values above JavaScript's safe integer
range. The host request form uses the existing typed host schema:

```json
{"kind":"host","value":{"operation":"status"}}
```

Successful calls return zero and an owned, non-NUL-terminated JSON `KbBuffer`;
release it with `kb_buffer_free`. Unlike `kb_call`, operation errors are returned
directly as the stable numeric error code, with `out=NULL`. There are no implicit
retries. Responses remain valid after the handle closes. The binary frame request
ID counter and the JSON facade may be used on the same serialized handle; SDK
transport correlation is internal.

Successful reply objects contain one of these fields:

- `done`: true for an accepted mutation.
- `host`: the existing `{kind,value}` typed host reply. Failed pairing progress
  retains its v1 `error` string and adds `error_code`, the stable numeric error.
  The binary host reply retains its original shape.
- `devices`: records with `key:{id,generation}`, `name`, `busy`, `shared`,
  `vendor`, `product`, `speed`, and `class`.
- `peers`: lowercase full hexadecimal fingerprints.
- `sessions`: `{epoch,serial}` identifiers.
- `session`: `id`, `peer`, lowercase `state`, optional numeric `error` (null on
  success), and `devices` keys.
- `subscription`: a decimal string; `event`: null or `{sequence,kind,session}`
  where kind is `inventory`, `session`, or `resync`.
- `key`, `text`, `storage`, `speed`, `device`, `configurations` for descriptor
  inspection. `text` is display text and is not a stable machine-readable format.
  `device` contains `vendor`, `product`, `revision`, `class`, `subclass`, `protocol`,
  and the active `configuration`. Each configuration has `value` and `interfaces`;
  each interface has `number`, `alternate`, `class`, `subclass`, `protocol`, and
  `endpoints`. Endpoints expose `address`, `kind` (`control`, `bulk`, `interrupt`,
  `isochronous`), `max_packet_size`, `service_bytes`, `interval`, `allowed_flags`.
  Readable descriptors do not establish native capture permission.
- `version`, `epoch`, `now` for Info; `buildVersion` for Version.

JSON presentation is implemented in the reusable `knightbus_sdk::json` module.
Unknown request fields (including nested identities) and trailing JSON are rejected.
JSON response consumers must ignore additional fields; existing fields retain
their types and semantics within a facade version. The management frame remains
bounded independently by the existing binary transport limit. A response that
cannot fit returns Exhausted. Raw transport credentials and USB payloads never
appear in this facade.

## Application importer ownership

Idle-capable hosts accept `lease_import` with the same `fingerprint`, `usb`, and
`control` fields as `import`, plus a nonzero decimal-string `token` and `ttl_ms`
(1–15,000). It requires an idle host and an enrolled peer; it never adopts a
standalone selection. It selects a runtime but attaches no devices. Older hosts
reject the optional operation; callers must not fall back to persistent import.
These host requests use the existing versioned JSON envelope and C ABI.

`renew_import` takes the original token and TTL. Expired ownership cannot be
revived. `release_import` takes the original token and requests shutdown of that
selection, including pending attachments. An absent selection is an idempotent
success; another owner or standalone selection is denied. Tokens distinguish
application ownership within the authenticated local account, not separate users.

The host expires ownership without an IPC connection and refuses new attachment
at expiry. Native resources drain through the existing runtime; draining and
quarantined selections remain unavailable until retirement. The listener continues
accepting management connections while the runtime worker finishes. Subscription
IDs from a retired runtime cannot poll or unsubscribe a replacement runtime's
subscriptions; clients must subscribe again after reselection. Restart never restores
an activity. Applications should release explicitly on normal exit, renew before
expiry and retain the same token after an ambiguous response. Pairing remains
persistent and grants no device permission. Embedded hosts are already scoped to
the owning handle; these operations address the independently-lived Service host.

## Managed application sessions

Use `knightbus::sdk::session` from `knightbus.hpp` to share devices for the
lifetime of an authenticated application connection. Pass an absolute library
path and either an absolute application profile directory or a simple app
name to `open`. The SDK creates a private `KnightBus` directory beneath the
profile for in-process state. A service uses its own existing identity.

With `KB_AUTOMATIC`, inventory runs in process. A standard Windows process
uses the local service for forwarding. A non-root macOS process uses it for
import and for export without the device-access entitlement. Direct macOS
capture requests permission for the selected USB instances. Linux uses
local USB permissions and prefers an existing per-user service for import
when the process cannot open the vhci attach attribute for writing.
`KB_EMBEDDED` and `KB_SERVICE` explicitly choose a host. An optional endpoint
overrides only the service address. No mode installs drivers, elevates the
app or retries denied operations with different privileges.

1. Open `KB_INVENTORY` and use `inventory()` to populate the picker. The
   SDK caches inspection results for up to 30 seconds per connected instance.
   Use `can_forward(registry)` to recheck an explicit choice. Only save the
   model and stable selector. Restore them with `selection::saved`.
2. Open `KB_EXPORT` and call `share` with those selections, the agreed USB
   and control ports, an identity exchange function, a cancellation predicate
   and a failure handler. The SDK excludes storage by default, checks selections
   before exchange and verifies them again before pairing. The exchange function
   sends the public identity over your authenticated channel and returns the
   authenticated peer's public identity. Both identities are JSON objects.
3. On the other machine, open `KB_IMPORT` and call `serve` on a worker with
   the authenticated identity, the actual peer IP address and agreed ports.
   Publish the local identity through the reply callback. Return false if the
   response cannot be delivered. Attachments start only after success. The
   cancellation predicate must also check continuing authorization. The optional
   device event callback receives `KB_OK` for a new attachment or an error code
   for a changed device diagnostic.
4. Close on disconnect. Export cancellation and failure callbacks can run
   on the SDK worker and must stay valid until `close` returns. Other callbacks
   are synchronous. Never reenter the session from a callback. Destruction joins
   the worker and releases the session.

### One-session storage approval

The same SDK calls work on all exporters. Ordinary device selection excludes
mass storage, including storage interfaces on composite devices. For an
unselectable entry, call `session.storage_candidate(registry)` to check whether
the current drive qualifies for a separate approval. This read-only check grants
no access. Only one physical disk can be approved per session.

Show the live drive and the intended host to the user. Ask before **each**
stream and explain that local access will stop and that losing the connection
during a write can corrupt data. Keep approval in memory only. Pass the approved
registry ID as the last argument to `share` alongside the matching device
selection. Omit it or pass zero for ordinary sharing. The same rules apply to
`prepare_export` and `start_export`. C callers use `inspect_storage` with a
decimal `registry` string and supply that string as the optional
`storage_registry` field of `prepare`.

The exchange callback must verify that the authenticated host accepts storage.
The SDK checks the selected USB device and disk again after the exchange,
before granting access. A failed start consumes the approval. Refresh the
inventory and request fresh approval to retry. KnightBus never forces a busy
volume offline.

| Exporting system | Local preparation |
| --- | --- |
| Linux | Cleanly unmount all partitions before selection. The exporting account needs access to the USB device and read access to the whole block device. The kernel must expose `diskseq` and allow an exclusive open. |
| Windows | Put the disk offline before selection. Only a single direct disk child with a verified offline state is supported. Removing a drive letter is insufficient. KnightBus never changes the disk's online state. |
| macOS | The SDK requests privacy access after authentication and can request a clean unmount using a unique partition UUID. Unmount manually first if that identifier is unavailable. Synthesized APFS layouts are unsupported. |

Before ending a stream, eject the disk on the importing computer and wait
for confirmation. Closing an SDK session revokes access but cannot flush
another operating system's filesystem. A lost connection is an unexpected
removal. After release or failed setup, bring the drive online or remount it locally if needed.

### Lower-level managed session calls

For separate setup steps use `prepare_export` and `start_export`, or
`begin_import` and `run_import`. C callers can read the same inspected inventory
with `kb_application_inventory` and supply a device event visitor to
`kb_application_poll`. Visitor arguments are borrowed during the call only.

C callers can open the same sessions with `kb_application_open` and issue
`kb_application_json` requests with `KB_APPLICATION_VERSION`. The operation
field selects `devices`, `inspect` or `inspect_storage` (decimal registry string), `prepare`
(devices as in begin_export), `begin` (peer, numeric IP address string,
numeric usb and control ports), or `poll`. Responses are respectively an
array, a boolean, a public identity, a public identity and a status array.
C callers drive poll every two seconds and consume the handle with
`kb_close`. Only the C++ session schedules renewal automatically.

## Application activities

The optional activity facade (`kb_activity_version() == KB_ACTIVITY_VERSION`,
currently 1) composes the existing management contract in `knightbus-sdk`.
It does not introduce a second USB transport or change the daemon wire version.
Use one dedicated serialized handle per activity. An application can connect to
an existing service with `kb_service_open` or own the host in its own process
with `kb_embedded_host_open` (C++ `client.open_embedded(library, state)`).
The latter takes an absolute UTF-8 path to a private application state directory.
Create its parent first and let the SDK create the leaf. Use a separate directory
per application profile. The identity and peer enrollment persist across launches.
The host starts idle, exposes no local control socket, and drains on close.
The caller has administrative control of this host and must authenticate peers
before submitting requests. The OS still enforces device permissions and driver
requirements. Direct capture availability describes a provider, not a permission grant.

Call
`kb_activity_json(handle, version, json, length, timeout_ms, cancelled, context, &reply)`;
`timeout_ms` bounds **each** underlying operation, including client-side pacing,
and must be between 1 and 3000 ms. The IPC budget covers pacing, writing and
reading the entire response; a partial response does not restart the timer.
A timeout after dispatch is ambiguous: setup may already have committed. Inspect
state through a new connection before deciding whether to retry a mutation.
A complete setup can take several operations.
The optional synchronous cancellation probe runs between operations, is never
retained, and must not throw or reenter the handle. A cancelled or failed workflow
attempts release of its owned resources before returning the original error.

Exporter setup accepts an independently authenticated public identity and an
explicit list of remembered physical selectors:

```json
{"operation":"begin_export","peer":{"certificate":"DER_HEX","fingerprint":"SHA256_HEX"},"devices":[{"id":"123","vendor":1133,"product":49685}],"usb":"0.0.0.0:3337","control":"0.0.0.0:3338"}
```

The SDK resolves each selector against the current OS incarnation, checks the
model and descriptor access, prepares idle exports, and grants only those devices.
At most `KB_MAX_ACTIVITY_DEVICES` devices may be selected. For an exporter with
`N` devices, both setup and polling require
`3000 + (N + 1) * timeout_ms < 15000` so a complete
renewal pass and one intervening operation fit within the lease. Unsafe budgets
return `Invalid`; setup rejects them before pairing or capture. Use a 1000 ms
per-call timeout for eight devices (2000 ms allows at most four, and 3000 ms at
most two). Existing shared or busy
devices are not adopted. This API does not accept storage-unmount/privacy consent;
storage requires the separate explicit export workflow. A successful stop revokes
the activity's grants; an idle prepared exporter can be reused by a later activity
only when both listener addresses match. The idempotent host `check_export`
operation validates that pair without recapturing devices. All selected physical
models and descriptors are validated before persistent enrollment is published.

To deliberately discard an idle prepared selection before switching roles, stop
this activity, then issue this separate activity request:

```json
{"operation":"clear_idle"}
```

It returns `{"active":false}` only after the background runtime has retired. It
refuses an active activity on the calling handle, grants belonging to any owner,
any live/draining/quarantined session, or another activity's unexpired importer
selection. `Exhausted` means retirement is in progress; retry this explicit
request before beginning the new role. Rust `Client::clear_idle(timeout_ms)` and
the desktop role-switch/migration flows perform these retries within one total
budget, using normal IPC pacing; they never automatically retry an ambiguous I/O
failure. A lost reply is also safe to retry.
Prepared selections remain reusable after stop or client exit until this deliberate
cleanup. Expired grant leases do not automatically discard prepared devices.
Enrollment remains persistent and is removed only by explicit peer revocation.

Importer setup reserves an idle importer without attaching devices yet:

```json
{"operation":"begin_import","peer":{"certificate":"DER_HEX","fingerprint":"SHA256_HEX"},"usb":"192.0.2.10:3337","control":"192.0.2.10:3338"}
```

Both begin operations return `{"active":true,"identity":{...},"sessions":[]}`.
The local identity can be returned over the application's authenticated channel.
The application, not KnightBus, must authenticate that channel and bind the
addresses to its peer. Certificate syntax and matching fingerprints alone do not
authenticate the source of an identity. `kb_identity_validate` exposes that same
bounded identity validation without contacting a service or enrolling a peer.

Call `{"operation":"poll"}` every two or three seconds while the application
activity remains alive. The SDK renews ownership before slow operation batches,
waits for initial exporter availability, attaches eligible authorized devices up
to the importer capacity, and returns their current sessions. Inventory is refreshed
at most once every three seconds while capacity remains; full activities only
observe sessions and renew ownership. Unchanged authenticated inventory preserves
selection keys and does not emit another inventory event. It never retries an
ambiguous attach or reattaches the same device ID after a generation change within
one activity. Failed renewal stops the activity. Individual failed or quarantined
sessions remain visible without stopping healthy sessions; quarantined ownership
still consumes capacity. Transient discovery/status failures are reported in the
additive `observation_errors` array with a stable numeric `error` and `operation`;
status failures preserve the last known session. Definitive stale-key or resource
admission rejection may be retried after discovery, without consuming a slot.
Tokens are random and private to the SDK handle. Cleanup retains unacknowledged
tokens for an explicit stop retry; a stopping activity cannot renew or attach.
Service-mode FFI cleanup reconnects after a poisoned exchange, verifying the same
endpoint owner and negotiating fresh host metadata. It never replays setup or
attachment. All cleanup releases, including reconnection and negotiation, share
one `timeout_ms` budget. Failed cleanup leaves lease expiry as the fallback; close
still consumes the handle and cannot be retried.

Call `{"operation":"stop"}` on normal completion; success returns
`{"active":false}`. Closing the handle also attempts release. No autonomous
renewal thread runs in the daemon or SDK: if the application stops polling, the
existing daemon-enforced leases expire. Release acknowledges revocation, not
completed native retirement. Persistent peer enrollment remains separate from
activity grants and is not revoked on stop.

The optional C++17 [wrapper](../crates/knightbus-ffi/include/knightbus.hpp) provides
`knightbus::sdk::client` with absolute-path loading, ABI/facade negotiation,
exception-safe buffer ownership, and synchronous cancellation. It has no Qt or JSON
library dependency; applications encode requests and decode returned UTF-8 JSON.
Calls on one handle must be serialized, but the handle may move between threads
between calls. The ordinary `tests/sdk-client/run.py` regression compiles and runs
both the C example and C++ wrapper against an isolated daemon; on Windows use a
Visual Studio developer prompt with MSVC or clang-cl. The library remains resident
for Rust thread-local cleanup. Distribute both
`knightbus.h` and `knightbus.hpp` when supplying SDK headers. Raw and activity SDK
service calls are paced centrally against the IPC request limit; applications
should not add fixed sleeps or automatically retry failed mutations.

Discovery addresses and names are unverified hints. `check_import` authenticates
both supplied endpoints against the exact enrolled fingerprint, without selecting
a runtime or capturing a device. A successful `import` alone does not establish
that identity. The desktop tries bounded discovered alternatives and the saved
address, and saves discovered addresses only after `check_import` succeeds.
Advertised names are not promoted to trusted names by that check. Explicit manual
addresses bypass discovery, including when the hint set is full.

Standalone processes accept `KNIGHTBUS_LOG=debug` before launch to include
operation failure phases and numeric OS/native codes. These local records omit
error descriptions, peer certificates, PINs, private keys and USB payloads; public
error codes are unchanged. Embedded users can enable the `knightbus::operation`
logging target through their own logger. Installed privileged launchers retain
their restricted environment and default logging policy.
