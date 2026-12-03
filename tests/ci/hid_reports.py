"""Known HID payloads shared by the Linux peripheral and native client oracle."""
REPORT_BYTES = 8
REPORT_ID = 0
REPORT_WITH_ID_BYTES = REPORT_BYTES + 1
INITIAL = bytes.fromhex('4b 42 01 23 45 67 89 ab')
FEATURE_OUTPUT = bytes.fromhex('10 21 32 43 54 65 76 87')
INTERRUPT_OUTPUT = bytes.fromhex('ff ee dd cc bb aa 99 88')
# Vendor-defined collection: eight-byte input, output, and feature reports.
REPORT_DESCRIPTOR = bytes.fromhex(
    '06 00 ff 09 01 a1 01 15 00 26 ff 00 75 08 95 08 '
    '09 01 81 02 09 02 91 02 09 03 b1 02 c0')
