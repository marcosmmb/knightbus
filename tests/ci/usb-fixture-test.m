// Unit-test the real synthetic peripheral without creating a controller.
#define main fixture_main
#import "usb-fixture.m"
#undef main
#include <assert.h>
int main(void) {
    @autoreleasepool {
        Fixture *fixture = [Fixture new];
        assert(![fixture setup:UINT64_C(0x0008000002000921)]); // Output SET_REPORT must stall.
        assert([fixture setup:UINT64_C(0x0008000003000921)]); // Feature SET_REPORT remains supported.
    }
    return EXIT_SUCCESS;
}
