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

from hid_device import (DEVICE, CONFIGURATION, HidDevice, ENDPOINT_IN, ENDPOINT_OUT,
                        ENDPOINT_NATIVE, REPORT_BYTES, endpoint, SETUP)

from linux_ioctl import Direction, request

NAME_BYTES = 128  # UDC_NAME_LENGTH_MAX, linux/usb/raw_gadget.h.
USB_SPEED_HIGH = 3
EVENT_HEADER = struct.Struct('=II')
IO_HEADER = struct.Struct('=HHI')
WORKER_STOP_SECONDS = 5
LIFETIME_SECONDS = 1200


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
