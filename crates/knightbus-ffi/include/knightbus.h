#ifndef KNIGHTBUS_H
#define KNIGHTBUS_H
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
# ifdef KNIGHTBUS_STATIC
#  define KB_API
# else
#  define KB_API __declspec(dllimport)
# endif
#else
# define KB_API
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* One thread at a time per handle. Different handles may run concurrently.
 * All pointers must be valid for their documented sizes. NULL output pointers
 * are rejected. No call retains an input pointer. Never copy/free opaque objects
 * with the host allocator. UTF-8 inputs exclude a trailing NUL.
 * Embedded mode requires the same native permissions as the daemon.
 */
typedef struct KbHandle KbHandle;
typedef struct KbBuffer KbBuffer;
#define KB_ABI_VERSION 1u
#define KB_JSON_VERSION 1u
#define KB_ACTIVITY_VERSION 1u
#define KB_MAX_ACTIVITY_DEVICES 8u
#define KB_MAX_JSON 262144u
#define KB_CONTROL_VERSION 5u
#define KB_MAX_FRAME 65536u
#define KB_MAX_CONFIG_BYTES 16384u
/* Return codes: 0 success, 1 invalid, 2 state, 3 unsupported, 4 unavailable,
 * 5 denied, 6 not found, 7 version, 8 deadline, 9 cancelled, 10 exhausted,
 * 11 internal/panic, 12 cleanup (native resources still quarantined).
 */
typedef enum KbStatus {
    KB_OK = 0, KB_INVALID = 1, KB_STATE = 2, KB_UNSUPPORTED = 3,
    KB_UNAVAILABLE = 4, KB_DENIED = 5, KB_NOT_FOUND = 6, KB_VERSION = 7,
    KB_DEADLINE = 8, KB_CANCELLED = 9, KB_EXHAUSTED = 10, KB_INTERNAL = 11,
    KB_CLEANUP = 12
} KbStatus;
KB_API uint32_t kb_abi_version(void);
/* Product build version: immutable NUL-terminated UTF-8; do not free. */
KB_API const char *kb_version(void);
KB_API uint16_t kb_control_version(void);
KB_API uint16_t kb_embedded_open(uint32_t abi, const uint8_t *config, size_t len, KbHandle **out);
/* Idle in-process host. Supply an absolute UTF-8 path to a private state
 * directory owned by this application. Close drains all selected roles. */
KB_API uint16_t kb_embedded_host_open(uint32_t abi, const uint8_t *path, size_t len, KbHandle **out);
KB_API uint16_t kb_service_open(uint32_t abi, const uint8_t *path, size_t len, KbHandle **out);
/* Frames use the versioned management schema described in docs/control-api.md.
 * IDs must increase. timeout_ms is relative; the request's deadline field is
 * ignored by this function. An accepted attach returns a session immediately;
 * cancel it with Detach, then observe Status/events until native retirement.
 * Subscribe/Poll/Unsubscribe implement bounded asynchronous event delivery.
 * No callbacks execute under engine locks. A response owns its error code;
 * no thread-local or borrowed error string exists.
 */
KB_API uint16_t kb_call(KbHandle *, const uint8_t *frame, size_t len, uint64_t timeout_ms, KbBuffer **out);
/* Optional JSON facade over the same control contract. See docs/control-api.md.
 * On success, out owns UTF-8 JSON (not NUL-terminated); on any failure out is NULL.
 * Unlike kb_call, operation errors are returned directly. No automatic retries.
 * Serialize calls per handle. Service close leaves grants to expire unless the
 * application explicitly releases them first. */
KB_API uint32_t kb_json_version(void);
KB_API uint16_t kb_call_json(KbHandle *, uint32_t json_version, const uint8_t *json,
                             size_t len, uint64_t timeout_ms, KbBuffer **out);
/* Application activities are independent from the raw JSON facade. Each handle
 * owns at most one. timeout_ms bounds EACH management call (1..3000 ms).
 * Export setup/poll require 3000 + (device_count + 1) * timeout_ms
 * below the 15000 ms lease; use 1000 ms for eight devices.
 * The optional synchronous cancellation callback runs between calls, never
 * under engine locks. It must not throw or reenter the handle; return nonzero
 * to cancel. Nothing retains the callback or its context. Close attempts release;
 * daemon leases still expire if the application crashes or cleanup fails.
 * See docs/control-api.md for request and response schemas. */
typedef uint8_t (*KbCancelled)(void *context);
KB_API uint32_t kb_activity_version(void);
KB_API uint16_t kb_identity_validate(const uint8_t *json, size_t len);
KB_API uint16_t kb_activity_json(KbHandle *, uint32_t activity_version,
                                 const uint8_t *json, size_t len, uint64_t timeout_ms,
                                 KbCancelled cancelled, void *context, KbBuffer **out);
/* Managed application sessions. Supply an absolute application data directory
 * or a single application name. The SDK creates its private KnightBus subdirectory.
 * An optional endpoint overrides only the service address. An automatic host
 * choice is final. Use only kb_application_* and kb_close with this handle.
 * Borrowed inputs and synchronous cancellation follow kb_activity_json. */
#define KB_APPLICATION_VERSION 1u
typedef enum KbRole { KB_INVENTORY = 0, KB_EXPORT = 1, KB_IMPORT = 2 } KbRole;
typedef enum KbMode { KB_AUTOMATIC = 0, KB_EMBEDDED = 1, KB_SERVICE = 2 } KbMode;
KB_API uint16_t kb_application_open(uint32_t abi, uint32_t role, uint32_t mode,
                                    const uint8_t *profile, size_t len,
                                    const uint8_t *endpoint, size_t endpoint_len, KbHandle **out);
KB_API uint16_t kb_application_json(KbHandle *, uint32_t version, const uint8_t *json,
                                    size_t len, KbCancelled cancelled, void *context, KbBuffer **out);
/* Typed views. Callbacks are synchronous and must not reenter the handle.
 * Names are borrowed UTF-8 for this callback only. A nonzero visitor result
 * aborts enumeration. Inventory never authorizes capture. */
typedef uint8_t (*KbDeviceVisitor)(void *context, uint64_t id, uint64_t registry,
                                   uint16_t vendor, uint16_t product, const uint8_t *name,
                                   size_t name_len, uint8_t selectable);
KB_API uint16_t kb_application_inventory(KbHandle *, KbDeviceVisitor visit, void *context);
/* Poll on the owning worker. Report only new attachments (KB_OK) and changed
 * device errors. The function result reports failures of the session itself. */
typedef void (*KbDeviceEvent)(void *context, uint16_t status);
KB_API uint16_t kb_application_poll(KbHandle *, KbCancelled cancelled,
                                    KbDeviceEvent event, void *context);
KB_API const uint8_t *kb_buffer_data(const KbBuffer *);
KB_API size_t kb_buffer_len(const KbBuffer *);
KB_API void kb_buffer_free(KbBuffer *);
/* Always consumes the handle, including on a cleanup error. Do not retry. */
KB_API uint16_t kb_close(KbHandle *);
#ifdef __cplusplus
}
#endif
#endif
