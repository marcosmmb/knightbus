// The serial controller queue owns all Apple state machines and mapped pointers.
// Rust sees only monotonic tokens and copied bytes, never kernel-owned addresses.
#import <Foundation/Foundation.h>
#import <IOUSBHost/IOUSBHost.h>
#import <mach/mach_time.h>
#import <os/log.h>
#include "controller.h"
#include <string.h>

static const NSUInteger Port = 1;
static const NSUInteger Address = 1;
static const NSUInteger InterruptRateHz = 1000;
static const NSUInteger MaxLocalStages = 256;
static const uint64_t NanosecondsPerMillisecond = 1000000;
static const uint32_t CommandTimeoutExponent = 3; // Eight seconds.
static const uint32_t ConnectionLatencyExponent = 2; // Four milliseconds.
static const uint32_t PortPowerUnits = 112; // USB port power in 8mA units.
static const uint8_t DirectionIn = 0x80;
static const uint8_t EndpointNumber = 0x0f;
static const NSUInteger InOffset = 16;
static const NSUInteger SetupLengthOffset = 6;
static const NSUInteger SetupRequestOffset = 1;
static const NSUInteger SetupValueOffset = 2;
static const NSUInteger SetupIndexOffset = 4;
static const uint8_t GetDescriptor = 6;
static const uint8_t DescriptorDevice = 1;
static const uint8_t DescriptorConfiguration = 2;
static const uint8_t DescriptorBos = 15;
static const NSUInteger ByteBits = 8;
static const size_t FrameworkBookkeepingBytes = 64 * 1024;
typedef NS_ENUM(uint32_t, KBUsbipSpeed) { KBUsbipLow = 1, KBUsbipFull = 2, KBUsbipHigh = 3 };

typedef struct {
    uint64_t token;
    const IOUSBHostCIMessage *message;
    bool delivered;
    IOUSBHostCIMessageType stage;
    NSUInteger stageLength;
    KBRequest request;
} Pending;

static os_log_t controllerLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("org.knightbus.usb.import", "controller"); });
    return log;
}

static IOUSBHostCIMessageType messageType(const IOUSBHostCIMessage *message) {
    return (message->control & IOUSBHostCIMessageControlType) >> IOUSBHostCIMessageControlTypePhase;
}
static NSUInteger indexFor(NSUInteger address) {
    return (address & EndpointNumber) + ((address & DirectionIn) ? InOffset : 0);
}
static NSUInteger commandEndpoint(const IOUSBHostCIMessage *command) {
    return (command->data0 & IOUSBHostCICommandMessageData0EndpointAddress)
        >> IOUSBHostCICommandMessageData0EndpointAddressPhase;
}
static IOUSBHostCIMessageStatus nativeStatus(int32_t status) {
    // USB/IP uses Linux errno values, independent of the importing OS.
    enum { Pipe = -32, Timeout = -110, Removed = -19, Canceled = -104, Overflow = -75 };
    switch (status) {
        case 0: return IOUSBHostCIMessageStatusSuccess;
        case Pipe: return IOUSBHostCIMessageStatusStallError;
        case Timeout: return IOUSBHostCIMessageStatusTimeout;
        case Removed: return IOUSBHostCIMessageStatusOffline;
        // EndpointStopped is reserved for a native pause command. A remote
        // cancellation cannot manufacture that command's completion event.
        case Canceled: return IOUSBHostCIMessageStatusTransactionError;
        case Overflow: return IOUSBHostCIMessageStatusOverrunError;
        default: return IOUSBHostCIMessageStatusTransactionError;
    }
}

@interface KBController : NSObject {
@public
    IOUSBHostCIEndpointStateMachine *_endpoints[KB_ENDPOINTS];
    Pending _pending[KB_ENDPOINTS];
    uint8_t _control[KB_CONTROL_BYTES];
    uint8_t _setup[KB_SETUP_BYTES];
}
@property IOUSBHostControllerInterface *host;
@property IOUSBHostCIDeviceStateMachine *device;
@property NSData *deviceDescriptor;
@property NSData *configurationDescriptor;
@property NSData *bosDescriptor;
@property dispatch_queue_t queue;
@property uint64_t nextToken;
@property NSUInteger controlLength;
@property NSUInteger controlOffset;
@property NSUInteger controlExpected;
@property BOOL controlInput;
@property BOOL controlReady;
@property BOOL failed;
@property BOOL closing;
@property IOUSBHostCIDeviceSpeed speed;
@property KBWake wake;
@property const void *context;
@property uint64_t origin;
@property mach_timebase_info_data_t timebase;
- (BOOL)start;
- (void)command:(IOUSBHostCIMessage)command;
- (void)drain:(NSUInteger)index;
- (void)signal;
- (void)fail:(NSString *)reason;
@end

@implementation KBController
- (void)fail:(NSString *)reason {
    if (!self.failed) NSLog(@"KnightBus virtual USB controller: %@", reason);
    self.failed = YES;
    [self signal];
}
- (void)signal { if (self.wake) self.wake(self.context); }
- (BOOL)start {
    self.queue = dispatch_queue_create("org.knightbus.usb.import", DISPATCH_QUEUE_SERIAL);
    self.origin = mach_absolute_time();
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    self.timebase = timebase;
    const uint32_t flags = IOUSBHostCIMessageControlValid | IOUSBHostCIMessageControlNoResponse;
    IOUSBHostCIMessage capabilities[] = {
        {.control = flags | (IOUSBHostCIMessageTypeControllerCapabilities << IOUSBHostCIMessageControlTypePhase)
            | (Port << IOUSBHostCICapabilitiesMessageControlPortCountPhase),
         .data0 = (CommandTimeoutExponent << IOUSBHostCICapabilitiesMessageData0CommandTimeoutThresholdPhase)
            | (ConnectionLatencyExponent << IOUSBHostCICapabilitiesMessageData0ConnectionLatencyPhase)},
        {.control = flags | (IOUSBHostCIMessageTypePortCapabilities << IOUSBHostCIMessageControlTypePhase)
            | (Port << IOUSBHostCIPortCapabilitiesMessageControlPortNumberPhase),
         .data0 = PortPowerUnits << IOUSBHostCIPortCapabilitiesMessageData0MaxPowerPhase},
    };
    NSData *capabilityData = [NSData dataWithBytes:capabilities length:sizeof(capabilities)];
    __weak KBController *owner = self;
    __block BOOL success = NO;
    // Creation and callbacks share a queue, so no callback sees a partial owner.
    dispatch_sync(self.queue, ^{
        NSError *error = nil;
        self.host = [[IOUSBHostControllerInterface alloc]
            initWithCapabilities:capabilityData
            queue:self.queue interruptRateHz:InterruptRateHz error:&error
            commandHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIMessage command) {
                (void)host;
                KBController *strong = owner;
                if (strong && !strong.closing) [strong command:command];
            }
            doorbellHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIDoorbell *bells, uint32_t count) {
                (void)host;
                KBController *strong = owner;
                if (!strong || strong.closing) return;
                for (uint32_t b = 0; b < count; ++b) {
                    for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) {
                        if ([strong->_endpoints[i] processDoorbell:bells[b] error:NULL]) [strong drain:i];
                    }
                }
                [strong signal];
            } interestHandler:NULL];
        success = self.host != nil;
        if (!success) NSLog(@"KnightBus controller creation failed: %@", error);
    });
    return success;
}
- (void)command:(IOUSBHostCIMessage)command {
    IOUSBHostCIMessageType type = messageType(&command);
    os_log_debug(controllerLog(), "command type=%{public}u selector=%{public}x", type, command.data0);
    BOOL success = NO;
    if ([self.host.controllerStateMachine inspectCommand:&command error:NULL]) {
        if (type == IOUSBHostCIMessageTypeControllerFrameNumber) {
            uint64_t elapsed = (mach_absolute_time() - self.origin) * self.timebase.numer / self.timebase.denom;
            uint64_t frame = elapsed / NanosecondsPerMillisecond;
            uint64_t timestamp = self.origin + frame * NanosecondsPerMillisecond * self.timebase.denom / self.timebase.numer;
            success = [self.host.controllerStateMachine respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess frame:frame timestamp:timestamp error:NULL];
        } else success = [self.host.controllerStateMachine respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:NULL];
    } else if (type >= IOUSBHostCIMessageTypePortPowerOn && type <= IOUSBHostCIMessageTypePortStatus) {
        IOUSBHostCIPortStateMachine *port = [self.host getPortStateMachineForCommand:&command error:NULL];
        if (type == IOUSBHostCIMessageTypePortPowerOn) port.powered = YES;
        if (type == IOUSBHostCIMessageTypePortPowerOff) port.powered = NO;
        if (type == IOUSBHostCIMessageTypePortReset || type == IOUSBHostCIMessageTypePortResume)
            [port updateLinkState:IOUSBHostCILinkStateU0 speed:self.speed inhibitLinkStateChange:YES error:NULL];
        if (type == IOUSBHostCIMessageTypePortSuspend)
            [port updateLinkState:IOUSBHostCILinkStateU3 speed:self.speed inhibitLinkStateChange:YES error:NULL];
        success = [port respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:NULL];
        if (type == IOUSBHostCIMessageTypePortPowerOn) {
            [port updateLinkState:IOUSBHostCILinkStateU0 speed:self.speed inhibitLinkStateChange:YES error:NULL];
            port.connected = YES;
        }
    } else if (type == IOUSBHostCIMessageTypeDeviceCreate) {
        self.device = [[IOUSBHostCIDeviceStateMachine alloc] initWithInterface:self.host command:&command error:NULL];
        success = [self.device respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess deviceAddress:Address error:NULL];
    } else if (type >= IOUSBHostCIMessageTypeDeviceDestroy && type <= IOUSBHostCIMessageTypeDeviceUpdate) {
        success = [self.device respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:NULL];
        if (type == IOUSBHostCIMessageTypeDeviceDestroy) {
            self.device = nil;
            for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) { _endpoints[i] = nil; _pending[i] = (Pending){0}; }
        }
    } else if (type == IOUSBHostCIMessageTypeEndpointCreate) {
        IOUSBHostCIEndpointStateMachine *endpoint = [[IOUSBHostCIEndpointStateMachine alloc] initWithInterface:self.host command:&command error:NULL];
        if (endpoint) {
            // The state machine publishes its endpointAddress only when the
            // create command is answered. Use the command selector beforehand.
            NSUInteger address = commandEndpoint(&command);
            NSUInteger index = indexFor(address);
            if (_endpoints[index]) [self fail:@"Duplicate endpoint creation"];
            else {
                _endpoints[index] = endpoint;
                success = [endpoint respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:NULL];
                if (success && endpoint.endpointAddress != address) {
                    [self fail:@"Endpoint creation changed its command selector"];
                }
            }
        }
    } else {
        for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) {
            IOUSBHostCIEndpointStateMachine *endpoint = _endpoints[i];
            if (![endpoint inspectCommand:&command error:NULL]) continue;
            if (type == IOUSBHostCIMessageTypeEndpointPause || type == IOUSBHostCIMessageTypeEndpointDestroy) {
                // Quiesce unfinished remote work without manufacturing a
                // completion. respondToCommand advances the native stop state;
                // a paused transfer may be presented again after a doorbell.
                // Only completed remote work goes through the completion API.
                if (i == 0 && _pending[i].token && !self.controlInput
                    && _pending[i].stage == IOUSBHostCIMessageTypeNormalTransfer) {
                    // This last OUT fragment was copied but not acknowledged.
                    // A resumed ring presents it again; retain earlier fragments
                    // and roll back only this unacknowledged copy.
                    if (_pending[i].stageLength > self.controlLength) [self fail:@"Invalid paused control fragment"];
                    else self.controlLength -= _pending[i].stageLength;
                }
                _pending[i] = (Pending){0};
                if (i == 0 && type == IOUSBHostCIMessageTypeEndpointDestroy) self.controlReady = NO;
            }
            success = [endpoint respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:NULL];
            if (type == IOUSBHostCIMessageTypeEndpointDestroy) _endpoints[i] = nil;
            break;
        }
    }
    if (!success) { NSLog(@"KnightBus controller command failed: type=%u", type); self.failed = YES; }
    [self signal];
}
- (void)drain:(NSUInteger)index {
    IOUSBHostCIEndpointStateMachine *endpoint = _endpoints[index];
    if (!endpoint || _pending[index].token || self.failed) return;
    for (NSUInteger step = 0; step < MaxLocalStages; ++step) {
        if (endpoint.endpointState != IOUSBHostCIEndpointStateActive) return;
        const IOUSBHostCIMessage *message = endpoint.currentTransferMessage;
        if (!message || !(message->control & IOUSBHostCIMessageControlValid)) return;
        IOUSBHostCIMessageType type = messageType(message);
        // The state machine follows populated links itself. A link still exposed
        // here marks the end of the currently available ring; the next doorbell
        // will refresh it. It is not a USB transfer or a malformed request.
        if (type == IOUSBHostCIMessageTypeLink) return;
        NSUInteger length = 0;
        BOOL forward = NO;
        KBRequest request = {.endpoint = (uint8_t)endpoint.endpointAddress};
        if (index == 0) {
            if (type == IOUSBHostCIMessageTypeSetupTransfer) {
                for (NSUInteger b = 0; b < KB_SETUP_BYTES; ++b) _setup[b] = (uint8_t)(message->data1 >> (b * ByteBits));
                self.controlExpected = _setup[SetupLengthOffset] | ((NSUInteger)_setup[SetupLengthOffset + 1] << ByteBits);
                self.controlInput = (_setup[0] & DirectionIn) != 0;
                self.controlLength = self.controlOffset = 0;
                self.controlReady = NO;
                forward = self.controlInput || self.controlExpected == 0;
                // Only publish the descriptor tree admitted by the shared host.
                // A peer cannot change speed, endpoints or capabilities midway
                // through the OS's repeated enumeration requests.
                if (_setup[0] == DirectionIn && _setup[SetupRequestOffset] == GetDescriptor) {
                    NSData *descriptor = nil;
                    switch (_setup[SetupValueOffset + 1]) {
                        case DescriptorDevice: descriptor = self.deviceDescriptor; break;
                        case DescriptorConfiguration: descriptor = self.configurationDescriptor; break;
                        case DescriptorBos: descriptor = self.bosDescriptor; break;
                    }
                    if (descriptor) {
                        if (_setup[SetupValueOffset] != 0 || _setup[SetupIndexOffset] != 0 || _setup[SetupIndexOffset + 1] != 0 || descriptor.length == 0) {
                            if (![endpoint enqueueTransferCompletionForMessage:message status:IOUSBHostCIMessageStatusStallError transferLength:0 error:NULL]) self.failed = YES;
                            return;
                        }
                        self.controlLength = MIN(self.controlExpected, descriptor.length);
                        if (self.controlLength) memcpy(_control, descriptor.bytes, self.controlLength);
                        self.controlReady = YES;
                        forward = NO;
                    }
                }
            } else if (type == IOUSBHostCIMessageTypeNormalTransfer) {
                NSUInteger requested = message->data0 & IOUSBHostCINormalTransferData0Length;
                void *buffer = (void *)(uintptr_t)message->data1;
                if (self.controlInput) {
                    if (!self.controlReady || self.controlOffset > self.controlLength) { [self fail:@"Control input stage without a response"]; return; }
                    length = MIN(requested, self.controlLength - self.controlOffset);
                    if (length) memcpy(buffer, _control + self.controlOffset, length);
                    self.controlOffset += length;
                } else {
                    if (requested > self.controlExpected - self.controlLength) { [self fail:@"Control output exceeds setup length"]; return; }
                    if (requested) memcpy(_control + self.controlLength, buffer, requested);
                    self.controlLength += requested;
                    length = requested;
                    forward = !self.controlReady && self.controlLength == self.controlExpected;
                }
            } else if (type == IOUSBHostCIMessageTypeStatusTransfer) {
                if (!self.controlReady) { [self fail:@"Control status stage without a response"]; return; }
            } else { [self fail:[NSString stringWithFormat:@"Unexpected transfer type=%u endpoint=%lu", type, (unsigned long)endpoint.endpointAddress]]; return; }
            if (forward) { memcpy(request.setup, _setup, KB_SETUP_BYTES); request.length = (uint32_t)self.controlExpected; }
        } else if (type == IOUSBHostCIMessageTypeNormalTransfer) {
            request.length = message->data0 & IOUSBHostCINormalTransferData0Length;
            if (request.length > KB_MAX_TRANSFER) { [self fail:@"Transfer exceeds admitted buffer limit"]; return; }
            forward = YES;
        } else { [self fail:[NSString stringWithFormat:@"Unexpected transfer type=%u endpoint=%lu", type, (unsigned long)endpoint.endpointAddress]]; return; }
        if (forward) {
            if (self.nextToken == UINT64_MAX) { [self fail:@"Request token exhausted"]; return; }
            request.token = ++self.nextToken;
            os_log_debug(controllerLog(), "request token=%{public}llu endpoint=%{public}u stage=%{public}u length=%{public}u request=%{public}u", request.token, request.endpoint, type, request.length, request.setup[SetupRequestOffset]);
            _pending[index] = (Pending){.token=request.token, .message=message, .stage=type,
                .stageLength=type == IOUSBHostCIMessageTypeNormalTransfer ? message->data0 & IOUSBHostCINormalTransferData0Length : 0,
                .request=request};
            [self signal];
            return;
        }
        NSError *error = nil;
        if (![endpoint enqueueTransferCompletionForMessage:message status:IOUSBHostCIMessageStatusSuccess transferLength:length error:&error]) { [self fail:[NSString stringWithFormat:@"Native stage completion failed: %@", error]]; return; }
    }
    // A bounded drain yields to command handling without losing pending work.
    __weak KBController *owner = self;
    dispatch_async(self.queue, ^{ KBController *strong = owner; if (strong && !strong.closing) [strong drain:index]; });
}
@end

// Includes controller, endpoints and framework bookkeeping, in addition to the
// explicitly sized control buffer. No unbounded application queues are allocated.
size_t kb_controller_bytes(void) { return sizeof(Pending) * KB_ENDPOINTS + KB_CONTROL_BYTES * 3 + sizeof(IOUSBDeviceDescriptor) + FrameworkBookkeepingBytes; }
void *kb_controller_create(uint32_t speed, const uint8_t *device, size_t deviceLength, const uint8_t *configuration, size_t configurationLength, const uint8_t *bos, size_t bosLength) {
    @autoreleasepool {
        if (deviceLength != sizeof(IOUSBDeviceDescriptor) || configurationLength > KB_CONTROL_BYTES || bosLength > KB_CONTROL_BYTES) return NULL;
        KBController *controller = [KBController new];
        controller.deviceDescriptor = [NSData dataWithBytes:device length:deviceLength];
        controller.configurationDescriptor = [NSData dataWithBytes:configuration length:configurationLength];
        controller.bosDescriptor = [NSData dataWithBytes:bos length:bosLength];
        switch ((KBUsbipSpeed)speed) {
            case KBUsbipLow: controller.speed = IOUSBHostCIDeviceSpeedLow; break;
            case KBUsbipFull: controller.speed = IOUSBHostCIDeviceSpeedFull; break;
            case KBUsbipHigh: controller.speed = IOUSBHostCIDeviceSpeedHigh; break;
            default: return NULL;
        }
        if (![controller start]) return NULL;
        return (__bridge_retained void *)controller;
    }
}
void kb_controller_notify(void *handle, KBWake wake, const void *context) {
    KBController *controller = (__bridge KBController *)handle;
    dispatch_sync(controller.queue, ^{ controller.wake = wake; controller.context = context; [controller signal]; });
}
bool kb_controller_snapshot(void *handle, uint64_t *tokens) {
    KBController *controller = (__bridge KBController *)handle;
    __block bool success;
    dispatch_sync(controller.queue, ^{
        for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) {
            // A snapshot observes published work only. Doorbells and successful
            // completions advance native rings; polling mapped memory here can
            // observe a recycled entry before its doorbell refreshes the state.
            tokens[i] = controller->_pending[i].token;
        }
        success = !controller.failed;
    });
    return success;
}
bool kb_controller_read(void *handle, uint64_t token, KBRequest *request, uint8_t *payload, size_t capacity, bool consume) {
    KBController *controller = (__bridge KBController *)handle;
    __block bool found = false;
    dispatch_sync(controller.queue, ^{
        if (controller.failed) return;
        for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) {
            Pending *pending = &controller->_pending[i];
            if (!token || pending->token != token || pending->delivered) continue;
            IOUSBHostCIEndpointStateMachine *endpoint = controller->_endpoints[i];
            if (endpoint.endpointState != IOUSBHostCIEndpointStateActive || endpoint.currentTransferMessage != pending->message) {
                [controller fail:@"Native request changed before fetch"];
                return;
            }
            *request = pending->request;
            BOOL input = (request->endpoint == 0 ? request->setup[0] : request->endpoint) & DirectionIn;
            if (consume && !input && request->length) {
                if (capacity < request->length) return;
                const void *source = i == 0 ? controller->_control : (const void *)(uintptr_t)pending->message->data1;
                memcpy(payload, source, request->length);
            }
            if (consume) pending->delivered = true;
            found = true;
            break;
        }
    });
    return found;
}
bool kb_controller_complete(void *handle, uint64_t token, int32_t status, const uint8_t *payload, size_t length) {
    KBController *controller = (__bridge KBController *)handle;
    __block bool success = true;
    dispatch_sync(controller.queue, ^{
        for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) {
            Pending *pending = &controller->_pending[i];
            if (!token || pending->token != token) continue; // Canceled token: never touch a replacement.
            IOUSBHostCIEndpointStateMachine *endpoint = controller->_endpoints[i];
            if (!pending->delivered || length > pending->request.length || endpoint.endpointState != IOUSBHostCIEndpointStateActive || endpoint.currentTransferMessage != pending->message) { success = false; return; }
            os_log_debug(controllerLog(), "completion token=%{public}llu status=%{public}d length=%{public}zu stage=%{public}u flags=%{public}x", token, status, length, messageType(pending->message), pending->message->control);
            NSUInteger nativeLength = length;
            IOUSBHostCIMessageStatus completionStatus = nativeStatus(status);
            if (i == 0) {
                controller.controlReady = YES;
                if (controller.controlInput) {
                    if (length) memcpy(controller->_control, payload, length);
                    controller.controlLength = length;
                }
                if (messageType(pending->message) == IOUSBHostCIMessageTypeSetupTransfer) nativeLength = 0;
                else {
                    NSUInteger lastStage = pending->stageLength;
                    NSUInteger earlierStages = controller.controlExpected - lastStage;
                    nativeLength = length > earlierStages ? length - earlierStages : 0;
                    // Earlier OUT stages were acknowledged while assembling the
                    // request. Never report success if the peer accepted fewer.
                    if (status == 0 && length < earlierStages) completionStatus = IOUSBHostCIMessageStatusProtocolError;
                }
            } else if (pending->request.endpoint & DirectionIn) {
                if (length) memcpy((void *)(uintptr_t)pending->message->data1, payload, length);
            }
            success = [endpoint enqueueTransferCompletionForMessage:pending->message status:completionStatus transferLength:completionStatus == IOUSBHostCIMessageStatusSuccess ? nativeLength : 0 error:NULL];
            *pending = (Pending){0};
            if (success) [controller drain:i];
            else controller.failed = YES;
            [controller signal];
            break;
        }
    });
    return success;
}
void kb_controller_destroy(void *handle) {
    @autoreleasepool {
        KBController *controller = (__bridge_transfer KBController *)handle;
        dispatch_sync(controller.queue, ^{ controller.closing = YES; controller.wake = NULL; controller.context = NULL; });
        [controller.host destroy];
        dispatch_sync(controller.queue, ^{
            for (NSUInteger i = 0; i < KB_ENDPOINTS; ++i) { controller->_endpoints[i] = nil; controller->_pending[i] = (Pending){0}; }
            controller.device = nil;
            controller.host = nil;
        });
    }
}
