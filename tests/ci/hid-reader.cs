// Native Windows application-side oracle. Reads only the CI fixture VID/PID.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class KnightBusHidOracle {
    const ushort Vendor = 0x1209, Product = 0x4b01;
    const uint Present = 2, DeviceInterface = 16;
    const uint ReadWrite = 0xc0000000, ShareReadWrite = 3, OpenExisting = 3, Overlapped = 0x40000000;
    const int ReportBytes = 8, ReportWithIdBytes = ReportBytes + 1;
    const int DetailSizeX64 = 8, DevicePathOffset = 4;
    // Disable FileStream read-ahead: each HID operation carries one report.
    const int StreamBufferBytes = 1;
    const int TimeoutMs = 10000, DrainLimit = 64;
    static readonly IntPtr Invalid = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)] struct InterfaceData {
        public uint Size; public Guid Class; public uint Flags; public UIntPtr Reserved;
    }
    [StructLayout(LayoutKind.Sequential)] struct Attributes {
        public uint Size; public ushort Vendor, Product, Version;
    }
    [DllImport("hid.dll")] static extern void HidD_GetHidGuid(out Guid guid);
    [DllImport("hid.dll", SetLastError=true)] static extern bool HidD_GetAttributes(SafeFileHandle handle, ref Attributes attributes);
    [DllImport("hid.dll", SetLastError=true)] static extern bool HidD_GetFeature(SafeFileHandle handle, byte[] data, int length);
    [DllImport("hid.dll", SetLastError=true)] static extern bool HidD_SetFeature(SafeFileHandle handle, byte[] data, int length);
    [DllImport("hid.dll", SetLastError=true)] static extern bool HidD_FlushQueue(SafeFileHandle handle);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr SetupDiGetClassDevsW(ref Guid guid, string enumerator, IntPtr parent, uint flags);
    [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiEnumDeviceInterfaces(IntPtr set, IntPtr device, ref Guid guid, uint index, ref InterfaceData data);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr set, ref InterfaceData data, IntPtr detail, uint length, out uint required, IntPtr device);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);

    static void Check(bool condition, string assertion) {
        if (!condition) throw new InvalidOperationException(assertion + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message);
    }

    static readonly HashSet<string> Existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    static string SelectedPath;

    public static void ExcludePresentDevices() {
        Existing.Clear();
        SelectedPath = null;
        using (var handle = Find(true)) { }
    }

    static SafeFileHandle Find(bool baseline = false) {
        Guid guid; HidD_GetHidGuid(out guid);
        IntPtr set = SetupDiGetClassDevsW(ref guid, null, IntPtr.Zero, Present | DeviceInterface);
        Check(set != Invalid, "enumerate HID devices");
        try {
            for (uint index = 0; ; index++) {
                var info = new InterfaceData { Size = (uint)Marshal.SizeOf(typeof(InterfaceData)) };
                if (!SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, index, ref info)) break;
                uint required;
                SetupDiGetDeviceInterfaceDetailW(set, ref info, IntPtr.Zero, 0, out required, IntPtr.Zero);
                IntPtr detail = Marshal.AllocHGlobal((int)required);
                try {
                    Marshal.WriteInt32(detail, DetailSizeX64);
                    Check(SetupDiGetDeviceInterfaceDetailW(set, ref info, detail, required, out required, IntPtr.Zero), "HID device path");
                    string path = Marshal.PtrToStringUni(IntPtr.Add(detail, DevicePathOffset));
                    if (!baseline && (Existing.Contains(path) || (SelectedPath != null && !String.Equals(path, SelectedPath, StringComparison.OrdinalIgnoreCase)))) continue;
                    var handle = CreateFileW(path, ReadWrite, ShareReadWrite, IntPtr.Zero, OpenExisting, Overlapped, IntPtr.Zero);
                    if (handle.IsInvalid) { handle.Dispose(); continue; }
                    var attributes = new Attributes { Size = (uint)Marshal.SizeOf(typeof(Attributes)) };
                    if (HidD_GetAttributes(handle, ref attributes) && attributes.Vendor == Vendor && attributes.Product == Product) {
                        if (baseline) Existing.Add(path);
                        else { SelectedPath = path; return handle; }
                    }
                    handle.Dispose();
                } finally { Marshal.FreeHGlobal(detail); }
            }
        } finally { SetupDiDestroyDeviceInfoList(set); }
        return null;
    }

    public static bool PresentInWindows() {
        using (var handle = Find()) { return handle != null; }
    }

    static byte[] Report(params byte[] payload) {
        Check(payload.Length == ReportBytes, "fixture report width");
        var data = new byte[ReportWithIdBytes];
        Array.Copy(payload, 0, data, 1, payload.Length);
        return data;
    }

    static byte[] Read(FileStream stream, SafeFileHandle handle) {
        var data = new byte[ReportWithIdBytes];
        var pending = stream.BeginRead(data, 0, data.Length, null, null);
        if (!pending.AsyncWaitHandle.WaitOne(TimeoutMs)) {
            CancelIoEx(handle, IntPtr.Zero);
            throw new TimeoutException("Windows interrupt read timed out");
        }
        Check(stream.EndRead(pending) == data.Length, "interrupt report length");
        return data;
    }

    public static string[] Run() {
        var checks = new List<string>();
        using (var handle = Find()) {
            Check(handle != null, "fixture is visible through the Windows HID API");
            checks.Add("windows_hid_vid_pid_enumerated");
            var initial = Report(0x4b, 0x42, 1, 0x23, 0x45, 0x67, 0x89, 0xab);
            var received = new byte[ReportWithIdBytes];
            Check(HidD_GetFeature(handle, received, received.Length), "feature input completed");
            Check(received.SequenceEqual(initial), "initial feature payload exact");
            checks.Add("windows_control_input_payload_exact");
            using (var stream = new FileStream(handle, FileAccess.ReadWrite, StreamBufferBytes, true)) {
                Check(Read(stream, handle).SequenceEqual(initial), "initial interrupt payload exact");
                checks.Add("windows_interrupt_input_payload_exact");
                var output = Report(0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87);
                Check(HidD_SetFeature(handle, output, output.Length), "feature output completed");
                received = new byte[ReportWithIdBytes];
                Check(HidD_GetFeature(handle, received, received.Length), "feature echo completed");
                Check(received.SequenceEqual(output), "feature output reached exported peripheral");
                checks.Add("windows_control_output_echo_exact");
                var interrupt = Report(0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88);
                var pending = stream.BeginWrite(interrupt, 0, interrupt.Length, null, null);
                if (!pending.AsyncWaitHandle.WaitOne(TimeoutMs)) {
                    CancelIoEx(handle, IntPtr.Zero);
                    throw new TimeoutException("Windows interrupt write timed out");
                }
                stream.EndWrite(pending);
                stream.Flush();
                checks.Add("windows_interrupt_output_completed");
                Check(HidD_FlushQueue(handle), "flush stale input reports");
                bool echoed = false;
                for (int count = 0; count < DrainLimit && !echoed; ++count) echoed = Read(stream, handle).SequenceEqual(interrupt);
                Check(echoed, "interrupt output reached Mac peripheral and returned");
                checks.Add("windows_interrupt_round_trip_payload_exact");
            }
        }
        return checks.ToArray();
    }
}
