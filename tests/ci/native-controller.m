// Hosted-runner capability check: no devices are attached or captured here.
#import <Foundation/Foundation.h>
#import <IOUSBHost/IOUSBHost.h>

static const NSUInteger InterruptRateHz = 1000;
static const uint32_t PortNumber = 1;
static const uint32_t CommandTimeoutExponent = 1; // Two seconds.
static const uint32_t ConnectionLatencyExponent = 2; // Four milliseconds.
static const uint32_t PortPowerUnits = 112; // 896 mA, in USB controller 8 mA units.

int main(void) {
    @autoreleasepool {
        const uint32_t flags = IOUSBHostCIMessageControlNoResponse | IOUSBHostCIMessageControlValid;
        IOUSBHostCIMessage messages[] = {
            {
                .control = flags
                    | (IOUSBHostCIMessageTypeControllerCapabilities << IOUSBHostCIMessageControlTypePhase)
                    | (PortNumber << IOUSBHostCICapabilitiesMessageControlPortCountPhase),
                .data0 = (CommandTimeoutExponent << IOUSBHostCICapabilitiesMessageData0CommandTimeoutThresholdPhase)
                    | (ConnectionLatencyExponent << IOUSBHostCICapabilitiesMessageData0ConnectionLatencyPhase),
                .data1 = 0,
            },
            {
                .control = flags
                    | (IOUSBHostCIMessageTypePortCapabilities << IOUSBHostCIMessageControlTypePhase)
                    | (PortNumber << IOUSBHostCIPortCapabilitiesMessageControlPortNumberPhase),
                .data0 = PortPowerUnits << IOUSBHostCIPortCapabilitiesMessageData0MaxPowerPhase,
                .data1 = 0,
            },
        };
        NSError *error = nil;
        IOUSBHostControllerInterface *controller = [[IOUSBHostControllerInterface alloc]
            initWithCapabilities:[NSData dataWithBytes:messages length:sizeof(messages)]
            queue:nil interruptRateHz:InterruptRateHz error:&error
            commandHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIMessage command) {
                (void)host; (void)command;
            }
            doorbellHandler:^(IOUSBHostControllerInterface *host, IOUSBHostCIDoorbell *bells, uint32_t count) {
                (void)host; (void)bells; (void)count;
            }
            interestHandler:NULL];
        NSDictionary *result = @{
            @"controller_created": @(controller != nil),
            @"error": error ? error.description : @"",
        };
        NSData *json = [NSJSONSerialization dataWithJSONObject:result options:0 error:NULL];
        puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
        [controller destroy];
        return controller ? EXIT_SUCCESS : EXIT_FAILURE;
    }
}
