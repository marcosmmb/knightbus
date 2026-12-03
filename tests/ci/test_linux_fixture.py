"""The synthetic device must implement real HID control data stages."""
from unittest import TestCase, main
from unittest.mock import Mock

from hid_reports import INITIAL, FEATURE_OUTPUT, INTERRUPT_OUTPUT, REPORT_BYTES
from hid_device import (HidDevice, Hid, ReportType, Descriptor, Standard, SETUP,
                           REPORT_DESCRIPTOR, CONFIGURATION, CONFIGURATION_BYTES,
                           CONTROL_IN_CLASS_INTERFACE, CONTROL_OUT_CLASS_INTERFACE,
                           CONTROL_IN_STANDARD_INTERFACE, CONTROL_OUT_STANDARD_DEVICE,
                           VALUE_TYPE_SHIFT)


def setup(kind, command, value=0, length=0, index=0):
    return SETUP.pack(kind, command, value, index, length)


class GadgetControlTests(TestCase):
    def test_feature_read_write_and_interrupt_share_real_device_state(self):
        device = HidDevice()
        gadget = Mock()
        value = ReportType.FEATURE << VALUE_TYPE_SHIFT
        read = setup(CONTROL_IN_CLASS_INTERFACE, Hid.GET_REPORT, value, REPORT_BYTES)
        device.control(read, gadget)
        gadget.write_control.assert_called_once_with(INITIAL)
        gadget.read_control.return_value = FEATURE_OUTPUT
        device.control(setup(CONTROL_OUT_CLASS_INTERFACE, Hid.SET_REPORT, value, REPORT_BYTES), gadget)
        gadget.read_control.assert_called_once_with(REPORT_BYTES)
        device.control(read, gadget)
        self.assertEqual(gadget.write_control.call_args.args, (FEATURE_OUTPUT,))
        device.accept(INTERRUPT_OUTPUT)
        device.control(read, gadget)
        self.assertEqual(gadget.write_control.call_args.args, (INTERRUPT_OUTPUT,))
        gadget.stall.assert_not_called()

    def test_feature_invalid_id_interface_type_and_width_stall_without_changing_data(self):
        for value, length, interface in [(ReportType.FEATURE << VALUE_TYPE_SHIFT | 1, REPORT_BYTES, 0),
                                         (ReportType.INPUT << VALUE_TYPE_SHIFT, REPORT_BYTES, 0),
                                         (ReportType.FEATURE << VALUE_TYPE_SHIFT, REPORT_BYTES - 1, 0),
                                         (ReportType.FEATURE << VALUE_TYPE_SHIFT, REPORT_BYTES, 1)]:
            with self.subTest(value=value, length=length, interface=interface):
                device, gadget = HidDevice(), Mock()
                device.control(setup(CONTROL_OUT_CLASS_INTERFACE, Hid.SET_REPORT, value, length, interface), gadget)
                gadget.stall.assert_called_once_with()
                gadget.read_control.assert_not_called()
                self.assertEqual(device.report, INITIAL)

    def test_control_output_fallback_cannot_satisfy_interrupt_echo(self):
        device, gadget = HidDevice(), Mock()
        device.control(setup(CONTROL_OUT_CLASS_INTERFACE, Hid.SET_REPORT,
                             ReportType.OUTPUT << VALUE_TYPE_SHIFT, REPORT_BYTES), gadget)
        gadget.stall.assert_called_once_with()
        gadget.read_control.assert_not_called()
        self.assertEqual(device.report, INITIAL)

    def test_short_native_control_receive_fails_instead_of_claiming_echo(self):
        device, gadget = HidDevice(), Mock()
        gadget.read_control.return_value = FEATURE_OUTPUT[:-1]
        with self.assertRaisesRegex(RuntimeError, 'report width'):
            device.control(setup(CONTROL_OUT_CLASS_INTERFACE, Hid.SET_REPORT,
                                 ReportType.FEATURE << VALUE_TYPE_SHIFT, REPORT_BYTES), gadget)
        self.assertEqual(device.report, INITIAL)

    def test_enumeration_advertises_feature_reports_and_bounds_descriptor_reads(self):
        self.assertEqual(len(CONFIGURATION), CONFIGURATION_BYTES)
        self.assertIn(bytes.fromhex('b1 02'), REPORT_DESCRIPTOR)
        device, gadget = HidDevice(), Mock()
        device.control(setup(CONTROL_IN_STANDARD_INTERFACE, Standard.GET_DESCRIPTOR,
                             Descriptor.REPORT << VALUE_TYPE_SHIFT, REPORT_BYTES), gadget)
        gadget.write_control.assert_called_once_with(REPORT_DESCRIPTOR[:REPORT_BYTES])

    def test_configuration_ack_follows_successful_endpoint_setup(self):
        device, gadget = HidDevice(), Mock()
        gadget.configure.side_effect = OSError('cannot enable endpoints')
        with self.assertRaises(OSError):
            device.control(setup(CONTROL_OUT_STANDARD_DEVICE, Standard.SET_CONFIGURATION, 1), gadget)
        gadget.read_control.assert_not_called()
        self.assertEqual(device.configuration, 0)


if __name__ == '__main__':
    main()
