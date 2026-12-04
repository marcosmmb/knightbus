// Original synthetic USB peripheral. KnightBus's real IOUSBHost adapter captures
// this device; this fixture implements device behavior, not USB forwarding.
#import <Foundation/Foundation.h>
#import <IOUSBHost/IOUSBHost.h>
#import <mach/mach_time.h>
#include <string.h>

static const NSUInteger Port = 1;
static const NSUInteger Address = 1;
static const NSUInteger InterruptRateHz = 1000;
static const NSUInteger ReportBytes = 8;
static const NSUInteger MaxTransfersPerDoorbell = 256;
static const uint64_t NanosecondsPerMillisecond = 1000000;
static const uint64_t LifetimeSeconds = 900; // Bound fixture lifetime if its harness exits early.
static const uint32_t CommandTimeoutExponent = 3; // Eight seconds for CI scheduling.
static const uint32_t ConnectionLatencyExponent = 2;
static const uint32_t PortPowerUnits = 112;
static const uint8_t InDirection = 0x80;
static const uint8_t RequestTypeMask = 0x60;
static const uint8_t ClassRequest = 0x20;
static const uint8_t DescriptorTypeShift = 8;
static const uint8_t EndpointIn = 0x81;
static const uint8_t EndpointOut = 0x01;
static const uint8_t FeatureReport = 3;
static const uint8_t ReportIdMask = 0xff;

typedef NS_ENUM(uint8_t, StandardRequest) {
    GetStatus = 0, GetDescriptor = 6, GetConfiguration = 8,
    SetConfiguration = 9, GetInterface = 10, SetInterface = 11,
};
typedef NS_ENUM(uint8_t, HidRequest) {
    GetReport = 1, GetIdle = 2, GetProtocol = 3,
    SetReport = 9, SetIdle = 10, SetProtocol = 11,
};
typedef NS_ENUM(uint8_t, DescriptorType) {
    DeviceDescriptor = 1, ConfigurationDescriptor = 2,
    HidDescriptor = 0x21, ReportDescriptor = 0x22,
};

// Vendor-defined HID collection with eight-byte input, output and feature reports.
static const uint8_t Report[] = {
    0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01,
    0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x08,
    0x09, 0x01, 0x81, 0x02, 0x09, 0x02, 0x91, 0x02,
    0x09, 0x03, 0xb1, 0x02, 0xc0,
};
static const uint8_t Device[] = {
    18, 1, 0, 2, 0, 0, 0, 64, 0x09, 0x12, 0x01, 0x4b, 0, 1, 0, 0, 0, 1,
};
static const uint8_t Hid[] = {9, 0x21, 0x11, 0x01, 0, 1, 0x22, sizeof(Report), 0};
static const uint8_t Configuration[] = {
    9, 2, 41, 0, 1, 1, 0, 0x80, 50,
    9, 4, 0, 0, 2, 3, 0, 0, 0,
    9, 0x21, 0x11, 0x01, 0, 1, 0x22, sizeof(Report), 0,
    7, 5, EndpointIn, 3, 64, 0, 10,
    7, 5, EndpointOut, 3, 64, 0, 10,
};
static const uint8_t InitialReport[] = {0x4b, 0x42, 1, 0x23, 0x45, 0x67, 0x89, 0xab};

static IOUSBHostCIMessageType messageType(const IOUSBHostCIMessage *message) {
    return (message->control & IOUSBHostCIMessageControlType) >> IOUSBHostCIMessageControlTypePhase;
}

static void interest(void *context, io_service_t service, uint32_t message, void *argument) {
    (void)context; (void)service;
    NSLog(@"controller notification message=%x argument=%p", message, argument);
}

@interface Fixture : NSObject
@property IOUSBHostControllerInterface *controller;
@property IOUSBHostCIDeviceStateMachine *device;
@property NSMutableDictionary<NSNumber *, IOUSBHostCIEndpointStateMachine *> *endpoints;
@property NSData *controlResponse;
@property NSMutableData *report;
@property NSUInteger controlOffset;
@property uint8_t configuration;
@property BOOL controlOut;
@property uint64_t origin;
@property mach_timebase_info_data_t timebase;
- (BOOL)start;
- (void)command:(IOUSBHostCIMessage)command host:(IOUSBHostControllerInterface *)host;
- (void)drain:(IOUSBHostCIEndpointStateMachine *)endpoint;
@end

@implementation Fixture
- (BOOL)start {
    self.endpoints = [NSMutableDictionary dictionary];
    self.report = [NSMutableData dataWithBytes:InitialReport length:sizeof(InitialReport)];
    self.controlResponse = [NSData data];
    self.origin = mach_absolute_time();
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    self.timebase = timebase;
    const uint32_t flags = IOUSBHostCIMessageControlValid | IOUSBHostCIMessageControlNoResponse;
    IOUSBHostCIMessage capabilities[] = {
        {.control = flags | (IOUSBHostCIMessageTypeControllerCapabilities << IOUSBHostCIMessageControlTypePhase)
            | (Port << IOUSBHostCICapabilitiesMessageControlPortCountPhase),
         .data0 = (CommandTimeoutExponent << IOUSBHostCICapabilitiesMessageData0CommandTimeoutThresholdPhase)
            | (ConnectionLatencyExponent << IOUSBHostCICapabilitiesMessageData0ConnectionLatencyPhase), .data1 = 0},
        {.control = flags | (IOUSBHostCIMessageTypePortCapabilities << IOUSBHostCIMessageControlTypePhase)
            | (Port << IOUSBHostCIPortCapabilitiesMessageControlPortNumberPhase),
         .data0 = PortPowerUnits << IOUSBHostCIPortCapabilitiesMessageData0MaxPowerPhase, .data1 = 0},
    };
    NSError *error = nil;
    self.controller = [[IOUSBHostControllerInterface alloc]
        initWithCapabilities:[NSData dataWithBytes:capabilities length:sizeof(capabilities)]
        queue:nil interruptRateHz:InterruptRateHz error:&error
        commandHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIMessage command) {
            [self command:command host:host];
        }
        doorbellHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIDoorbell *bells, uint32_t count) {
            (void)host;
            for (uint32_t index = 0; index < count; ++index) {
                for (IOUSBHostCIEndpointStateMachine *endpoint in self.endpoints.allValues) {
                    if ([endpoint processDoorbell:bells[index] error:NULL]) [self drain:endpoint];
                }
            }
        } interestHandler:interest];
    if (!self.controller) { NSLog(@"controller creation failed: %@", error); return NO; }
    NSLog(@"fixture controller ready; VID=1209 PID=4b01");
    return YES;
}

- (void)command:(IOUSBHostCIMessage)command host:(IOUSBHostControllerInterface *)host {
    IOUSBHostCIMessageType type = messageType(&command);
    NSLog(@"command type=%u data0=%x data1=%llx", type, command.data0, command.data1);
    NSError *error = nil;
    BOOL success = NO;
    if ([host.controllerStateMachine inspectCommand:&command error:NULL]) {
        if (type == IOUSBHostCIMessageTypeControllerFrameNumber) {
            uint64_t elapsed = (mach_absolute_time() - self.origin) * self.timebase.numer / self.timebase.denom;
            uint64_t frame = elapsed / NanosecondsPerMillisecond;
            uint64_t timestamp = self.origin + frame * NanosecondsPerMillisecond * self.timebase.denom / self.timebase.numer;
            success = [host.controllerStateMachine respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess
                frame:frame timestamp:timestamp error:&error];
        } else {
            success = [host.controllerStateMachine respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:&error];
        }
    } else if (type >= IOUSBHostCIMessageTypePortPowerOn && type <= IOUSBHostCIMessageTypePortStatus) {
        IOUSBHostCIPortStateMachine *port = [host getPortStateMachineForCommand:&command error:&error];
        if (type == IOUSBHostCIMessageTypePortPowerOn) port.powered = YES;
        if (type == IOUSBHostCIMessageTypePortPowerOff) port.powered = NO;
        if (type == IOUSBHostCIMessageTypePortReset || type == IOUSBHostCIMessageTypePortResume) {
            [port updateLinkState:IOUSBHostCILinkStateU0 speed:IOUSBHostCIDeviceSpeedFull inhibitLinkStateChange:YES error:&error];
        }
        if (type == IOUSBHostCIMessageTypePortSuspend) {
            [port updateLinkState:IOUSBHostCILinkStateU3 speed:IOUSBHostCIDeviceSpeedFull inhibitLinkStateChange:YES error:&error];
        }
        success = [port respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:&error];
        if (type == IOUSBHostCIMessageTypePortPowerOn) {
            [port updateLinkState:IOUSBHostCILinkStateU0 speed:IOUSBHostCIDeviceSpeedFull inhibitLinkStateChange:YES error:&error];
            port.connected = YES;
        }
    } else if (type == IOUSBHostCIMessageTypeDeviceCreate) {
        self.device = [[IOUSBHostCIDeviceStateMachine alloc] initWithInterface:host command:&command error:&error];
        success = [self.device respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess deviceAddress:Address error:&error];
    } else if (type >= IOUSBHostCIMessageTypeDeviceDestroy && type <= IOUSBHostCIMessageTypeDeviceUpdate) {
        success = [self.device respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:&error];
        if (type == IOUSBHostCIMessageTypeDeviceDestroy) { self.device = nil; [self.endpoints removeAllObjects]; }
    } else if (type == IOUSBHostCIMessageTypeEndpointCreate) {
        IOUSBHostCIEndpointStateMachine *endpoint = [[IOUSBHostCIEndpointStateMachine alloc]
            initWithInterface:host command:&command error:&error];
        if (endpoint) {
            success = [endpoint respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:&error];
            NSUInteger address = (command.data0 & IOUSBHostCICommandMessageData0EndpointAddress) >> IOUSBHostCICommandMessageData0EndpointAddressPhase;
            self.endpoints[@(address)] = endpoint;
            NSLog(@"created endpoint selector=%lu address=%lu state=%u", (unsigned long)address, (unsigned long)endpoint.endpointAddress, endpoint.endpointState);
        }
    } else {
        for (NSNumber *key in self.endpoints.allKeys) {
            IOUSBHostCIEndpointStateMachine *endpoint = self.endpoints[key];
            if ([endpoint inspectCommand:&command error:NULL]) {
                success = [endpoint respondToCommand:&command status:IOUSBHostCIMessageStatusSuccess error:&error];
                if (type == IOUSBHostCIMessageTypeEndpointDestroy) [self.endpoints removeObjectForKey:key];
                break;
            }
        }
    }
    if (!success) NSLog(@"command %u failed: %@", type, error);
}

- (BOOL)setup:(uint64_t)setup {
    uint8_t requestType = (setup & IOUSBHostCISetupTransferData1bmRequestType) >> IOUSBHostCISetupTransferData1bmRequestTypePhase;
    uint8_t request = (setup & IOUSBHostCISetupTransferData1bRequest) >> IOUSBHostCISetupTransferData1bRequestPhase;
    uint16_t value = (setup & IOUSBHostCISetupTransferData1wValue) >> IOUSBHostCISetupTransferData1wValuePhase;
    NSLog(@"setup type=%02x request=%02x value=%04x", requestType, request, value);
    self.controlResponse = [NSData data];
    self.controlOffset = 0;
    self.controlOut = !(requestType & InDirection);
    if ((requestType & RequestTypeMask) == ClassRequest) {
        switch ((HidRequest)request) {
            case GetReport: self.controlResponse = [self.report copy]; return YES;
            case GetIdle: { const uint8_t idle = 0; self.controlResponse = [NSData dataWithBytes:&idle length:sizeof(idle)]; return YES; }
            case GetProtocol: { const uint8_t protocol = 1; self.controlResponse = [NSData dataWithBytes:&protocol length:sizeof(protocol)]; return YES; }
            // Output reports must reach interrupt OUT; control fallback must
            // not satisfy the integration test's interrupt echo assertion.
            case SetReport: return (value >> DescriptorTypeShift) == FeatureReport && (value & ReportIdMask) == 0;
            case SetIdle: case SetProtocol: return YES;
        }
        return NO;
    }
    switch ((StandardRequest)request) {
        case GetDescriptor:
            switch ((DescriptorType)(value >> DescriptorTypeShift)) {
                case DeviceDescriptor: self.controlResponse = [NSData dataWithBytes:Device length:sizeof(Device)]; return YES;
                case ConfigurationDescriptor: self.controlResponse = [NSData dataWithBytes:Configuration length:sizeof(Configuration)]; return YES;
                case HidDescriptor: self.controlResponse = [NSData dataWithBytes:Hid length:sizeof(Hid)]; return YES;
                case ReportDescriptor: self.controlResponse = [NSData dataWithBytes:Report length:sizeof(Report)]; return YES;
            }
            return NO;
        case SetConfiguration: self.configuration = value; return YES;
        case SetInterface: return value == 0;
        case GetConfiguration: { uint8_t value = self.configuration; self.controlResponse = [NSData dataWithBytes:&value length:sizeof(value)]; return YES; }
        case GetInterface: { uint8_t alternate = 0; self.controlResponse = [NSData dataWithBytes:&alternate length:sizeof(alternate)]; return YES; }
        case GetStatus: { uint16_t status = 0; self.controlResponse = [NSData dataWithBytes:&status length:sizeof(status)]; return YES; }
    }
    return NO;
}

- (void)drain:(IOUSBHostCIEndpointStateMachine *)endpoint {
    for (NSUInteger count = 0; count < MaxTransfersPerDoorbell; ++count) {
        const IOUSBHostCIMessage *message = endpoint.currentTransferMessage;
        if (endpoint.endpointState != IOUSBHostCIEndpointStateActive || !message || !(message->control & IOUSBHostCIMessageControlValid)) return;
        NSUInteger length = 0;
        IOUSBHostCIMessageStatus status = IOUSBHostCIMessageStatusSuccess;
        switch (messageType(message)) {
            case IOUSBHostCIMessageTypeSetupTransfer:
                if (![self setup:message->data1]) status = IOUSBHostCIMessageStatusStallError;
                break;
            case IOUSBHostCIMessageTypeNormalTransfer: {
                NSUInteger requested = message->data0 & IOUSBHostCINormalTransferData0Length;
                void *buffer = (void *)(uintptr_t)message->data1;
                if (endpoint.endpointAddress == 0 && !self.controlOut) {
                    length = MIN(requested, self.controlResponse.length - self.controlOffset);
                    if (length) memcpy(buffer, (const uint8_t *)self.controlResponse.bytes + self.controlOffset, length);
                    self.controlOffset += length;
                } else if (endpoint.endpointAddress == EndpointIn) {
                    length = MIN(requested, self.report.length);
                    if (length) memcpy(buffer, self.report.bytes, length);
                } else {
                    length = requested;
                    if (length == ReportBytes) [self.report replaceBytesInRange:NSMakeRange(0, ReportBytes) withBytes:buffer];
                }
                break;
            }
            case IOUSBHostCIMessageTypeStatusTransfer: break;
            default: NSLog(@"unexpected transfer %u", messageType(message)); return;
        }
        NSError *error = nil;
        if (![endpoint enqueueTransferCompletionForMessage:message status:status transferLength:length error:&error]) {
            NSLog(@"transfer completion failed: %@", error); return;
        }
    }
    NSLog(@"doorbell batch exceeded fixture limit");
}
@end

int main(void) {
    @autoreleasepool {
        Fixture *fixture = [Fixture new];
        if (![fixture start]) return EXIT_FAILURE;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, LifetimeSeconds * NSEC_PER_SEC), fixture.controller.queue, ^{
            [fixture.controller destroy];
            exit(EXIT_SUCCESS);
        });
        dispatch_main();
    }
}
