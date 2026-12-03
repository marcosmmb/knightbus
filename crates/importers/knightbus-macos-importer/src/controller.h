#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// USB endpoint addresses have four number bits plus the direction bit.
enum { KB_ENDPOINTS = 32, KB_CONTROL_BYTES = UINT16_MAX, KB_SETUP_BYTES = 8,
       KB_MAX_TRANSFER = 1024 * 1024 };
typedef struct {
    uint64_t token;
    uint32_t length;
    uint8_t endpoint;
    uint8_t setup[KB_SETUP_BYTES];
} KBRequest;
typedef void (*KBWake)(const void *);
size_t kb_controller_bytes(void);
void *kb_controller_create(uint32_t speed, const uint8_t *device, size_t deviceLength, const uint8_t *configuration, size_t configurationLength, const uint8_t *bos, size_t bosLength);
void kb_controller_notify(void *handle, KBWake wake, const void *context);
bool kb_controller_snapshot(void *handle, uint64_t *tokens);
bool kb_controller_read(void *handle, uint64_t token, KBRequest *request, uint8_t *payload, size_t capacity, bool consume);
bool kb_controller_complete(void *handle, uint64_t token, int32_t status, const uint8_t *payload, size_t length);
void kb_controller_destroy(void *handle);
