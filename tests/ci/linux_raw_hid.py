"""Synthetic HID peripheral using Linux Raw Gadget; never forwards USB traffic.

Raw Gadget lets this fixture answer feature SET_REPORT/GET_REPORT as well as
interrupt traffic, unlike the fixed f_hid implementation on the lab kernel.
The kernel dummy_hcd controller is the fixture's local virtual USB cable.
"""
import argparse
import ctypes
from enum import IntEnum
import os
from pathlib import Path
import signal
import struct
import threading

from hid_reports import INITIAL, REPORT_BYTES, REPORT_DESCRIPTOR, REPORT_ID
from linux_ioctl import Direction, request

NAME_BYTES = 128  # UDC_NAME_LENGTH_MAX, linux/usb/raw_gadget.h.
USB_SPEED_HIGH = 3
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
EVENT_HEADER = struct.Struct('=II')
IO_HEADER = struct.Struct('=HHI')
SETUP = struct.Struct('<BBHHH')
ENDPOINT_NATIVE = struct.Struct('<BBBBHBBB')  # Includes two audio-only bytes.
WORKER_STOP_SECONDS = 5
LIFETIME_SECONDS = 1200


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


class Event(IntEnum):
    CONNECT = 1
    CONTROL = 2
    SUSPEND = 3
    RESUME = 4
    RESET = 5
    DISCONNECT = 6


class Command(IntEnum):
    INIT = request(Direction.WRITE, 'U', 0, NAME_BYTES * 2 + 1)
    RUN = request(Direction.NONE, 'U', 1)
    FETCH = request(Direction.READ, 'U', 2, EVENT_HEADER.size)
    CONTROL_WRITE = request(Direction.WRITE, 'U', 3, IO_HEADER.size)
    CONTROL_READ = request(Direction.READ_WRITE, 'U', 4, IO_HEADER.size)
    ENABLE = request(Direction.WRITE, 'U', 5, ENDPOINT_NATIVE.size)
    DISABLE = request(Direction.WRITE, 'U', 6, struct.calcsize('=I'))
    WRITE = request(Direction.WRITE, 'U', 7, IO_HEADER.size)
    READ = request(Direction.READ_WRITE, 'U', 8, IO_HEADER.size)
    CONFIGURE = request(Direction.NONE, 'U', 9)
    STALL = request(Direction.NONE, 'U', 12)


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
            if (command == Hid.SET_REPORT and value & VALUE_INDEX_MASK == REPORT_ID and
                    value >> VALUE_TYPE_SHIFT in (ReportType.OUTPUT, ReportType.FEATURE) and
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


class RawGadget:
    def __init__(self, device):
        self.device = device
        self.fd = os.open('/dev/raw-gadget', os.O_RDWR)
        # ctypes leaves EINTR visible, unlike Python's automatically restarted
        # fcntl.ioctl. A directed signal retires each endpoint worker before disable.
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
        self.libc.ioctl.restype = ctypes.c_int
        self.workers = []
        self.stop = threading.Event()

    def ioctl(self, command, argument=0):
        if isinstance(argument, int):
            pointer = ctypes.c_void_p(argument)
        else:
            buffer = (ctypes.c_char * len(argument)).from_buffer(argument)
            pointer = ctypes.cast(buffer, ctypes.c_void_p)
        result = self.libc.ioctl(self.fd, command, pointer)
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    def io(self, command, endpoint_handle, data):
        buffer = bytearray(IO_HEADER.pack(endpoint_handle, 0, len(data)) + data)
        count = self.ioctl(command, buffer)
        if count != len(data):
            raise RuntimeError(f'Short gadget transfer: {count}/{len(data)}')
        return bytes(buffer[IO_HEADER.size:IO_HEADER.size + count])

    def read_control(self, length):
        return self.io(Command.CONTROL_READ, 0, bytes(length))

    def write_control(self, data):
        self.io(Command.CONTROL_WRITE, 0, data)

    def stall(self):
        self.ioctl(Command.STALL)

    def worker(self, handle, direction):
        try:
            while not self.stop.is_set():
                if direction == ENDPOINT_IN:
                    self.io(Command.WRITE, handle, self.device.report)
                else:
                    self.device.accept(self.io(Command.READ, handle, bytes(REPORT_BYTES)))
        except OSError:
            if self.stop.is_set():
                return
            # Do not silently lose an endpoint thread and report a healthy fixture.
            import traceback
            traceback.print_exc()
            os._exit(1)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)

    def configure(self, value):
        if value and self.workers:
            # Re-selecting the only alternate/configuration does not change pipes.
            self.ioctl(Command.CONFIGURE)
            return
        self.retire()
        if value:
            self.stop.clear()
            for address in (ENDPOINT_IN, ENDPOINT_OUT):
                handle = self.ioctl(Command.ENABLE, bytearray(endpoint(address)))
                thread = threading.Thread(target=self.worker, args=(handle, address), daemon=True)
                self.workers.append((handle, thread))
                thread.start()
            self.ioctl(Command.CONFIGURE)

    def retire(self):
        self.stop.set()
        for _, thread in self.workers:
            if thread.is_alive():
                signal.pthread_kill(thread.ident, signal.SIGUSR1)
        for handle, thread in self.workers:
            thread.join(WORKER_STOP_SECONDS)
            if thread.is_alive():
                raise RuntimeError('Gadget endpoint worker did not retire')
            self.ioctl(Command.DISABLE, handle)
        self.workers.clear()

    def run(self, root, driver, controller):
        signal.signal(signal.SIGUSR1, lambda *_: None)
        signal.alarm(LIFETIME_SECONDS)
        init = struct.pack(f'{NAME_BYTES}s{NAME_BYTES}sB', driver.encode(), controller.encode(), USB_SPEED_HIGH)
        self.ioctl(Command.INIT, bytearray(init))
        self.ioctl(Command.RUN)
        (root / 'gadget-ready').touch()
        while True:
            buffer = bytearray(EVENT_HEADER.pack(0, SETUP.size) + bytes(SETUP.size))
            self.ioctl(Command.FETCH, buffer)
            event, length = EVENT_HEADER.unpack_from(buffer)
            if event == Event.CONTROL:
                if length != SETUP.size:
                    raise RuntimeError('Invalid control event width')
                self.device.control(buffer[EVENT_HEADER.size:], self)
            elif event in (Event.RESET, Event.DISCONNECT):
                self.retire()
                self.device.configuration = 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('driver')
    parser.add_argument('controller')
    args = parser.parse_args()
    gadget = RawGadget(HidDevice())
    try:
        gadget.run(args.root, args.driver, args.controller)
    finally:
        os.close(gadget.fd)
