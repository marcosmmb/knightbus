"""Deterministic USB HID peripheral descriptors and behavior for native CI."""
import struct
from enum import IntEnum
from hid_reports import INITIAL, REPORT_BYTES, REPORT_DESCRIPTOR, REPORT_ID

USB_VERSION = 0x0200
DEVICE_VERSION = 0x0100
HID_VERSION = 0x0111
VENDOR = 0x1209
PRODUCT = 0x4b01
EP0_MAX_PACKET = 64
ENDPOINT_IN = 0x81
ENDPOINT_OUT = 0x01
ENDPOINT_MAX_PACKET = 64
INTERRUPT_INTERVAL = 10
DEVICE_DESCRIPTOR_BYTES = 18
CONFIGURATION_HEADER_BYTES = 9
INTERFACE_DESCRIPTOR_BYTES = 9
HID_DESCRIPTOR_BYTES = 9
ENDPOINT_DESCRIPTOR_BYTES = 7
CONFIGURATION_BYTES = (CONFIGURATION_HEADER_BYTES + INTERFACE_DESCRIPTOR_BYTES +
                       HID_DESCRIPTOR_BYTES + 2 * ENDPOINT_DESCRIPTOR_BYTES)
CONFIGURATION_VALUE = 1
CONFIGURATION_BUS_POWERED = 0x80
POWER_UNITS = 50  # USB 2 descriptor units of 2 mA.
INTERFACE_NUMBER = 0
HID_CLASS = 3
INTERRUPT_TYPE = 3
VALUE_TYPE_SHIFT = 8
VALUE_INDEX_MASK = 0xff
CONTROL_IN_STANDARD_DEVICE = 0x80
CONTROL_IN_STANDARD_INTERFACE = 0x81
CONTROL_OUT_STANDARD_DEVICE = 0x00
CONTROL_OUT_STANDARD_INTERFACE = 0x01
CONTROL_IN_CLASS_INTERFACE = 0xa1
CONTROL_OUT_CLASS_INTERFACE = 0x21
SETUP = struct.Struct('<BBHHH')
ENDPOINT_NATIVE = struct.Struct('<BBBBHBBB')

class Descriptor(IntEnum):
    DEVICE = 1
    CONFIGURATION = 2
    STRING = 3
    INTERFACE = 4
    ENDPOINT = 5
    HID = 0x21
    REPORT = 0x22


class Standard(IntEnum):
    GET_STATUS = 0
    SET_ADDRESS = 5
    GET_DESCRIPTOR = 6
    GET_CONFIGURATION = 8
    SET_CONFIGURATION = 9
    GET_INTERFACE = 10
    SET_INTERFACE = 11


class Hid(IntEnum):
    GET_REPORT = 1
    GET_IDLE = 2
    GET_PROTOCOL = 3
    SET_REPORT = 9
    SET_IDLE = 10
    SET_PROTOCOL = 11


class ReportType(IntEnum):
    INPUT = 1
    OUTPUT = 2
    FEATURE = 3


DEVICE = struct.pack('<BBHBBBBHHHBBBB', DEVICE_DESCRIPTOR_BYTES, Descriptor.DEVICE,
                     USB_VERSION, 0, 0, 0, EP0_MAX_PACKET, VENDOR, PRODUCT,
                     DEVICE_VERSION, 0, 0, 0, 1)
HID_DESCRIPTOR = struct.pack('<BBHBBBH', HID_DESCRIPTOR_BYTES, Descriptor.HID,
                             HID_VERSION, 0, 1, Descriptor.REPORT, len(REPORT_DESCRIPTOR))


def endpoint(address):
    return ENDPOINT_NATIVE.pack(ENDPOINT_DESCRIPTOR_BYTES, Descriptor.ENDPOINT,
                                address, INTERRUPT_TYPE, ENDPOINT_MAX_PACKET,
                                INTERRUPT_INTERVAL, 0, 0)


CONFIGURATION = (struct.pack('<BBHBBBBB', CONFIGURATION_HEADER_BYTES, Descriptor.CONFIGURATION,
                            CONFIGURATION_BYTES, 1, CONFIGURATION_VALUE, 0,
                            CONFIGURATION_BUS_POWERED, POWER_UNITS) +
                 struct.pack('<BBBBBBBBB', INTERFACE_DESCRIPTOR_BYTES, Descriptor.INTERFACE,
                             INTERFACE_NUMBER, 0, 2, HID_CLASS, 0, 0, 0) + HID_DESCRIPTOR +
                 endpoint(ENDPOINT_IN)[:ENDPOINT_DESCRIPTOR_BYTES] +
                 endpoint(ENDPOINT_OUT)[:ENDPOINT_DESCRIPTOR_BYTES])


class HidDevice:
    """Only peripheral behavior. The same dispatcher is exercised by unit tests."""
    def __init__(self):
        self.report = INITIAL
        self.configuration = 0
        self.idle = 0
        self.protocol = 1

    def control(self, setup, gadget):
        kind, command, value, index, length = SETUP.unpack(setup)
        response = None
        if kind in (CONTROL_IN_STANDARD_DEVICE, CONTROL_IN_STANDARD_INTERFACE):
            if command == Standard.GET_DESCRIPTOR:
                descriptors = {Descriptor.DEVICE: DEVICE, Descriptor.CONFIGURATION: CONFIGURATION,
                               Descriptor.HID: HID_DESCRIPTOR, Descriptor.REPORT: REPORT_DESCRIPTOR}
                if value & VALUE_INDEX_MASK == 0:
                    response = descriptors.get(value >> VALUE_TYPE_SHIFT)
            elif command == Standard.GET_STATUS:
                response = bytes(struct.calcsize('<H'))
            elif command == Standard.GET_CONFIGURATION:
                response = bytes([self.configuration])
            elif command == Standard.GET_INTERFACE and index == INTERFACE_NUMBER:
                response = bytes([0])
        elif kind == CONTROL_OUT_STANDARD_DEVICE and length == 0:
            if command == Standard.SET_CONFIGURATION and value in (0, CONFIGURATION_VALUE):
                gadget.configure(value)
                self.configuration = value
                response = b''
            elif command == Standard.SET_ADDRESS:
                response = b''
        elif kind == CONTROL_OUT_STANDARD_INTERFACE and index == INTERFACE_NUMBER and length == 0:
            if command == Standard.SET_INTERFACE and value == 0:
                response = b''
        elif kind == CONTROL_IN_CLASS_INTERFACE and index == INTERFACE_NUMBER:
            if command == Hid.GET_REPORT and value & VALUE_INDEX_MASK == REPORT_ID:
                if value >> VALUE_TYPE_SHIFT in (ReportType.INPUT, ReportType.FEATURE):
                    response = self.report
            elif command == Hid.GET_IDLE:
                response = bytes([self.idle])
            elif command == Hid.GET_PROTOCOL:
                response = bytes([self.protocol])
        elif kind == CONTROL_OUT_CLASS_INTERFACE and index == INTERFACE_NUMBER:
            # Do not let an OS fall back to control SET_REPORT for the output
            # assertion: that payload must traverse the interrupt OUT endpoint.
            if (command == Hid.SET_REPORT and value & VALUE_INDEX_MASK == REPORT_ID and
                    value >> VALUE_TYPE_SHIFT == ReportType.FEATURE and
                    length == REPORT_BYTES):
                self.accept(gadget.read_control(length))
                return
            if command == Hid.SET_IDLE and length == 0:
                self.idle = value >> VALUE_TYPE_SHIFT
                response = b''
            elif command == Hid.SET_PROTOCOL and value in (0, 1) and length == 0:
                self.protocol = value
                response = b''
        if response is None:
            gadget.stall()
        elif kind & CONTROL_IN_STANDARD_DEVICE:
            gadget.write_control(response[:length])
        else:
            gadget.read_control(0)

    def accept(self, report):
        if len(report) != REPORT_BYTES:
            raise RuntimeError('Unexpected gadget report width')
        # Immutable bytes assignment; readers retain a complete old/new report.
        self.report = bytes(report)
