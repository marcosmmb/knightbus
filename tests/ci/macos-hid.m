// Native macOS HID application oracle; only the synthetic vendor-defined device.
#import <Foundation/Foundation.h>
#import <IOKit/hid/IOHIDManager.h>
#import <IOKit/hid/IOHIDKeys.h>

static const int Vendor = 0x1209;
static const int Product = 0x4b01;
static const CFTimeInterval Timeout = 30;
static const CFTimeInterval Poll = 0.05;
enum { ReportBytes = 8 };
static const uint8_t Initial[] = {0x4b,0x42,1,0x23,0x45,0x67,0x89,0xab};
static const uint8_t Feature[] = {0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87};
static const uint8_t Output[] = {0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88};
static BOOL received;
static const uint8_t *expected;
static void input(void *context, IOReturn result, void *sender, IOHIDReportType type, uint32_t reportID, uint8_t *report, CFIndex length) {
    (void)context; (void)sender; (void)type; (void)reportID;
    if (result == kIOReturnSuccess && length == ReportBytes && memcmp(report, expected, ReportBytes) == 0) received = YES;
}
static void check(BOOL ok, NSString *message) { if (!ok) { NSLog(@"%@", message); exit(EXIT_FAILURE); } }
static void waitInput(void) {
    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + Timeout;
    while (!received && CFAbsoluteTimeGetCurrent() < deadline) CFRunLoopRunInMode(kCFRunLoopDefaultMode, Poll, false);
    check(received, @"Interrupt input payload mismatch or timeout");
}
static void featureRead(IOHIDDeviceRef device, const uint8_t *value) {
    uint8_t report[ReportBytes]; CFIndex length = sizeof(report);
    check(IOHIDDeviceGetReport(device, kIOHIDReportTypeFeature, 0, report, &length) == kIOReturnSuccess
        && length == ReportBytes && memcmp(report, value, ReportBytes) == 0, @"Feature GET payload mismatch");
}
static uint64_t identity(IOHIDDeviceRef device) {
    uint64_t value = 0;
    IORegistryEntryGetRegistryEntryID(IOHIDDeviceGetService(device), &value);
    return value;
}
static NSArray *devices(IOHIDManagerRef manager) {
    CFSetRef set = IOHIDManagerCopyDevices(manager);
    if (!set) return @[];
    NSArray *result = [(__bridge NSSet *)set allObjects];
    CFRelease(set); return result;
}
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        check(argc >= 3, @"expected list|exercise|removed RESULT [EXCLUDED]");
        NSString *mode = @(argv[1]); NSString *path = @(argv[2]);
        IOHIDManagerRef manager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        NSDictionary *matching = @{ @kIOHIDVendorIDKey: @(Vendor), @kIOHIDProductIDKey: @(Product) };
        IOHIDManagerSetDeviceMatching(manager, (__bridge CFDictionaryRef)matching);
        IOHIDManagerScheduleWithRunLoop(manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        check(IOHIDManagerOpen(manager, kIOHIDOptionsTypeNone) == kIOReturnSuccess, @"HID manager open failed");
        NSMutableDictionary *result = [NSMutableDictionary dictionary];
        if ([mode isEqual:@"list"]) {
            NSMutableArray *ids = [NSMutableArray array];
            for (id candidate in devices(manager)) [ids addObject:@(identity((__bridge IOHIDDeviceRef)candidate))];
            check([[NSJSONSerialization dataWithJSONObject:ids options:0 error:NULL] writeToFile:path atomically:YES], @"Cannot write exclusion list");
        } else if ([mode isEqual:@"removed"]) {
            NSDictionary *saved = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:path] options:0 error:NULL];
            check(saved[@"device"] != nil, @"Missing selected HID identity");
            CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + Timeout;
            BOOL present;
            do {
                present = NO;
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, Poll, false);
                for (id candidate in devices(manager)) if (identity((__bridge IOHIDDeviceRef)candidate) == [saved[@"device"] unsignedLongLongValue]) present = YES;
            } while (present && CFAbsoluteTimeGetCurrent() < deadline);
            check(!present, @"Imported HID device still present after detach");
        } else {
            check([mode isEqual:@"exercise"] && argc == 4, @"Unknown mode or missing exclusions");
            NSArray *excluded = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:@(argv[3])] options:0 error:NULL];
            check(excluded != nil, @"Invalid exclusion list");
            IOHIDDeviceRef selected = NULL;
            CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + Timeout;
            while (!selected && CFAbsoluteTimeGetCurrent() < deadline) {
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, Poll, false);
                for (id candidate in devices(manager)) {
                    IOHIDDeviceRef device = (__bridge IOHIDDeviceRef)candidate;
                    if ([excluded containsObject:@(identity(device))]) continue;
                    check(!selected, @"Ambiguous imported HID device");
                    selected = (IOHIDDeviceRef)CFRetain(device);
                }
            }
            check(selected != NULL, @"Imported HID device did not enumerate");
            check(IOHIDDeviceOpen(selected, kIOHIDOptionsTypeNone) == kIOReturnSuccess, @"HID open failed");
            result[@"device"] = @(identity(selected));
            uint8_t report[ReportBytes];
            expected = Initial; received = NO;
            IOHIDDeviceRegisterInputReportCallback(selected, report, sizeof(report), input, NULL);
            featureRead(selected, Initial);
            waitInput();
            check(IOHIDDeviceSetReport(selected, kIOHIDReportTypeFeature, 0, Feature, sizeof(Feature)) == kIOReturnSuccess, @"Feature SET failed");
            featureRead(selected, Feature);
            expected = Output; received = NO;
            check(IOHIDDeviceSetReport(selected, kIOHIDReportTypeOutput, 0, Output, sizeof(Output)) == kIOReturnSuccess, @"Interrupt output failed");
            waitInput();
            result[@"assertions"] = @[@"macos_hid_vid_pid_enumerated", @"macos_control_input_payload_exact", @"macos_control_output_echo_exact", @"macos_interrupt_input_payload_exact", @"macos_interrupt_round_trip_payload_exact"];
            check([[NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:NULL] writeToFile:path atomically:YES], @"Cannot write HID result");
            IOHIDDeviceClose(selected, kIOHIDOptionsTypeNone); CFRelease(selected);
        }
        IOHIDManagerUnscheduleFromRunLoop(manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        IOHIDManagerClose(manager, kIOHIDOptionsTypeNone); CFRelease(manager);
    }
    return EXIT_SUCCESS;
}
