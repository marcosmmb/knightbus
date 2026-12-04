// Exercise the actual bridge against a deterministic native state-machine double.
// No controller, driver, root access or lab fixture is needed.
#import "../src/controller.m"
#include <assert.h>

@interface TestEndpoint : IOUSBHostCIEndpointStateMachine {
@public
    IOUSBHostCIMessage messages[4];
    NSUInteger cursor;
    NSUInteger completions;
    NSUInteger lastLength;
    IOUSBHostCIMessageStatus lastStatus;
}
@property NSUInteger address;
@property IOUSBHostCIEndpointState state;
@end
@implementation TestEndpoint
// NSObject allocation bypasses the unavailable native initializer for this double.
- (IOUSBHostCIEndpointState)endpointState { return self.state; }
- (BOOL)inspectCommand:(const IOUSBHostCIMessage *)command error:(NSError **)error {
    (void)error;
    return messageType(command) == IOUSBHostCIMessageTypeEndpointPause;
}
- (BOOL)respondToCommand:(const IOUSBHostCIMessage *)command status:(IOUSBHostCIMessageStatus)status error:(NSError **)error {
    (void)command; (void)status; (void)error;
    self.state = IOUSBHostCIEndpointStatePaused;
    return YES;
}
- (NSUInteger)endpointAddress { return self.address; }
- (const IOUSBHostCIMessage *)currentTransferMessage { return &messages[cursor]; }
- (BOOL)enqueueTransferCompletionForMessage:(const IOUSBHostCIMessage *)message status:(IOUSBHostCIMessageStatus)status transferLength:(NSUInteger)length error:(NSError **)error {
    (void)error;
    assert(message == &messages[cursor]);
    lastLength = length; lastStatus = status; completions++;
    cursor++;
    assert(cursor < sizeof(messages) / sizeof(messages[0]));
    return YES;
}
@end
static IOUSBHostCIMessage stage(IOUSBHostCIMessageType type, uint32_t length, uint64_t value) {
    return (IOUSBHostCIMessage){.control = IOUSBHostCIMessageControlValid | (type << IOUSBHostCIMessageControlTypePhase), .data0 = length, .data1 = value};
}
static KBController *owner(NSUInteger address, TestEndpoint **endpoint) {
    KBController *controller = [KBController new];
    controller.queue = dispatch_queue_create("test.knightbus.controller", DISPATCH_QUEUE_SERIAL);
    *endpoint = [TestEndpoint alloc];
    (*endpoint).address = address;
    (*endpoint).state = IOUSBHostCIEndpointStateActive;
    controller->_endpoints[indexFor(address)] = *endpoint;
    return controller;
}
static void inputControl(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    uint8_t inputBytes[8] = {0};
    const uint8_t reply[] = {1,2,3};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x00080000030001a1));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(inputBytes), (uintptr_t)inputBytes);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeStatusTransfer, 0, 0);
    [c drain:0];
    KBRequest request;
    uint64_t token = c->_pending[0].token;
    assert(token && ep->completions == 0);
    assert(kb_controller_read((__bridge void *)c, token, &request, NULL, 0, true));
    assert(request.length == sizeof(inputBytes) && request.setup[0] == 0xa1);
    assert(kb_controller_complete((__bridge void *)c, token, 0, reply, sizeof(reply)));
    assert(!c.failed && ep->completions == 3);
    assert(memcmp(inputBytes, reply, sizeof(reply)) == 0 && inputBytes[3] == 0);
}
static void outputControl(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    uint8_t first[] = {1,2}, second[] = {3,4};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0004000003000921));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(first), (uintptr_t)first);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(second), (uintptr_t)second);
    [c drain:0];
    assert(ep->completions == 2 && !c.failed);
    KBRequest request; uint8_t copy[4];
    uint64_t token = c->_pending[0].token;
    assert(kb_controller_read((__bridge void *)c, token, &request, copy, sizeof(copy), true));
    assert(request.length == sizeof(copy) && memcmp(copy, "\1\2\3\4", sizeof(copy)) == 0);
    assert(kb_controller_complete((__bridge void *)c, token, 0, copy, sizeof(copy)));
    assert(ep->lastLength == sizeof(second) && c.controlReady);
}
static void boundsAndStale(void) {
    TestEndpoint *ep; KBController *c = owner(0x81, &ep);
    uint8_t buffer[8] = {0}; const uint8_t payload[] = {9};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(buffer), (uintptr_t)buffer);
    [c drain:indexFor(0x81)];
    uint64_t old = c->_pending[indexFor(0x81)].token;
    // Exercise the real command cancellation path, then reuse the kernel address.
    [c command:stage(IOUSBHostCIMessageTypeEndpointPause, 0, 0)];
    assert(!c.failed && ep->completions == 0 && ep.endpointState == IOUSBHostCIEndpointStatePaused);
    assert(c->_pending[indexFor(0x81)].token == 0);
    ep->cursor = ep->completions = 0;
    ep.state = IOUSBHostCIEndpointStateActive;
    [c drain:indexFor(0x81)];
    uint64_t fresh = c->_pending[indexFor(0x81)].token;
    assert(old != fresh);
    KBRequest missing;
    assert(!kb_controller_read((__bridge void *)c, old, &missing, NULL, 0, true));
    assert(!c->_pending[indexFor(0x81)].delivered);
    assert(kb_controller_complete((__bridge void *)c, old, 0, payload, sizeof(payload)));
    assert(ep->completions == 0 && buffer[0] == 0);
    KBRequest request;
    assert(kb_controller_read((__bridge void *)c, fresh, &request, NULL, 0, true));
    assert(!kb_controller_complete((__bridge void *)c, fresh, 0, payload, sizeof(buffer) + 1));
    assert(ep->completions == 0 && buffer[0] == 0);
    assert(kb_controller_complete((__bridge void *)c, fresh, -32, payload, 0));
    assert(ep->lastStatus == IOUSBHostCIMessageStatusStallError && ep->lastLength == 0);
}
static void invalidControlLength(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    uint8_t buffer[8] = {0};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0004000003000921));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(buffer), (uintptr_t)buffer);
    [c drain:0];
    assert(c.failed && ep->completions == 1 && !c->_pending[0].token);
}
static void admittedDescriptors(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    const uint8_t descriptor[] = {18, 1, 0, 2};
    c.deviceDescriptor = [NSData dataWithBytes:descriptor length:sizeof(descriptor)];
    uint8_t buffer[8] = {0};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0008000001000680));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(buffer), (uintptr_t)buffer);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeStatusTransfer, 0, 0);
    [c drain:0];
    assert(!c.failed && ep->completions == 3 && c.nextToken == 0);
    assert(memcmp(buffer, descriptor, sizeof(descriptor)) == 0);
}
static void emptyRingLink(void) {
    TestEndpoint *ep; KBController *c = owner(0x81, &ep);
    ep->messages[0] = stage(IOUSBHostCIMessageTypeLink, 0, 0);
    [c drain:indexFor(0x81)];
    assert(!c.failed && ep->completions == 0 && c.nextToken == 0);
    uint8_t inputBytes[8];
    ep->messages[0] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(inputBytes), (uintptr_t)inputBytes);
    [c drain:indexFor(0x81)];
    assert(!c.failed && c->_pending[indexFor(0x81)].token != 0);
}
static void zeroLengthControlIsForwardedOnce(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0000000000010940));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, 0, 0);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeStatusTransfer, 0, 0);
    [c drain:0];
    KBRequest request;
    uint64_t token = c->_pending[0].token;
    assert(kb_controller_read((__bridge void *)c, token, &request, NULL, 0, true));
    assert(kb_controller_complete((__bridge void *)c, token, 0, NULL, 0));
    assert(!c.failed && ep->completions == 3 && c.nextToken == 1);
}
static void shortOutputCannotUndoAcknowledgedStages(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    uint8_t first[] = {1,2}, second[] = {3,4};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0004000003000921));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(first), (uintptr_t)first);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(second), (uintptr_t)second);
    [c drain:0];
    KBRequest request; uint8_t copy[4];
    uint64_t token = c->_pending[0].token;
    assert(kb_controller_read((__bridge void *)c, token, &request, copy, sizeof(copy), true));
    assert(kb_controller_complete((__bridge void *)c, token, 0, copy, 1));
    assert(ep->lastStatus == IOUSBHostCIMessageStatusProtocolError);
}
static void endpointCreationUsesCommandSelector(void) {
    // Apple does not publish the endpoint object's address until responding to
    // EndpointCreate. Decode the selector independently, including its direction.
    for (NSUInteger number = 0; number <= EndpointNumber; ++number) {
        for (NSUInteger direction = 0; direction <= 1; ++direction) {
            NSUInteger address = number | (direction ? DirectionIn : 0);
            IOUSBHostCIMessage command = stage(IOUSBHostCIMessageTypeEndpointCreate,
                (uint32_t)(address << IOUSBHostCICommandMessageData0EndpointAddressPhase) | Address, 0);
            assert(commandEndpoint(&command) == address);
            assert(indexFor(commandEndpoint(&command)) == number + (direction ? InOffset : 0));
        }
    }
}
static void remoteCancellationIsNotANativeStopCommand(void) {
    enum { UsbipConnectionReset = -104 };
    TestEndpoint *ep; KBController *c = owner(0x81, &ep);
    uint8_t buffer[8] = {0};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(buffer), (uintptr_t)buffer);
    [c drain:indexFor(0x81)];
    uint64_t token = c->_pending[indexFor(0x81)].token;
    KBRequest request;
    assert(kb_controller_read((__bridge void *)c, token, &request, NULL, 0, true));
    assert(kb_controller_complete((__bridge void *)c, token, UsbipConnectionReset, NULL, 0));
    assert(ep->lastStatus == IOUSBHostCIMessageStatusTransactionError);
    assert(ep->lastLength == 0);
}
static void snapshotsDoNotConsumeUnannouncedRingEntries(void) {
    TestEndpoint *ep; KBController *c = owner(0x81, &ep);
    uint8_t buffer[8] = {0};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(buffer), (uintptr_t)buffer);
    uint64_t tokens[KB_ENDPOINTS] = {0};
    assert(kb_controller_snapshot((__bridge void *)c, tokens));
    assert(tokens[indexFor(0x81)] == 0 && c.nextToken == 0);
    [c drain:indexFor(0x81)]; // The native doorbell handler publishes this request.
    assert(kb_controller_snapshot((__bridge void *)c, tokens));
    assert(tokens[indexFor(0x81)] == c->_pending[indexFor(0x81)].token && c.nextToken == 1);
}
static void pausedControlOutputDoesNotAppendTheSameFragmentTwice(void) {
    TestEndpoint *ep; KBController *c = owner(0, &ep);
    uint8_t first[] = {1,2}, second[] = {3,4};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeSetupTransfer, 0, UINT64_C(0x0004000003000921));
    ep->messages[1] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(first), (uintptr_t)first);
    ep->messages[2] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(second), (uintptr_t)second);
    [c drain:0];
    uint64_t old = c->_pending[0].token;
    assert(old && ep->completions == 2 && c.controlLength == 4);
    [c command:stage(IOUSBHostCIMessageTypeEndpointPause, 0, 0)];
    assert(!c.failed && c.controlLength == sizeof(first) && ep->completions == 2);
    ep.state = IOUSBHostCIEndpointStateActive;
    [c drain:0];
    uint64_t fresh = c->_pending[0].token;
    assert(!c.failed && fresh && fresh != old);
    KBRequest request; uint8_t payload[4];
    assert(kb_controller_read((__bridge void *)c, fresh, &request, payload, sizeof(payload), true));
    assert(memcmp(payload, "\1\2\3\4", sizeof(payload)) == 0);
    assert(kb_controller_complete((__bridge void *)c, old, 0, payload, sizeof(payload)));
    assert(ep->completions == 2);
    assert(kb_controller_complete((__bridge void *)c, fresh, 0, payload, sizeof(payload)));
    assert(ep->completions == 3 && c.controlReady);
}
static void fetchNeverReadsAnInactiveMappedBuffer(void) {
    TestEndpoint *ep; KBController *c = owner(1, &ep);
    uint8_t source[] = {1,2,3,4}, destination[4] = {0};
    ep->messages[0] = stage(IOUSBHostCIMessageTypeNormalTransfer, sizeof(source), (uintptr_t)source);
    [c drain:indexFor(1)];
    uint64_t token = c->_pending[indexFor(1)].token;
    ep.state = IOUSBHostCIEndpointStatePaused;
    KBRequest request;
    assert(!kb_controller_read((__bridge void *)c, token, &request, destination, sizeof(destination), true));
    assert(c.failed && destination[0] == 0 && !c->_pending[indexFor(1)].delivered);
}
int main(void) {
    @autoreleasepool { inputControl(); outputControl(); boundsAndStale(); invalidControlLength(); admittedDescriptors(); emptyRingLink(); zeroLengthControlIsForwardedOnce(); shortOutputCannotUndoAcknowledgedStages(); endpointCreationUsesCommandSelector(); remoteCancellationIsNotANativeStopCommand(); snapshotsDoNotConsumeUnannouncedRingEntries(); pausedControlOutputDoesNotAppendTheSameFragmentTwice(); fetchNeverReadsAnInactiveMappedBuffer(); }
    return EXIT_SUCCESS;
}
