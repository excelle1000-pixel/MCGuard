using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MCGuard.Kernel;

/// <summary>
/// User-mode client for MCGuardKernel.sys. Opens \\.\MCGuard, asks the driver
/// to protect the game before it resumes, and drains blocked-handle reports.
/// </summary>
public sealed class DriverProcessProtection : IProcessProtection, IDisposable
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;

    private readonly object _gate = new();
    private SafeFileHandle? _device;
    private int _protectedPid;
    private ProtectionState _state = ProtectionState.Unsupported;
    private string _detail = "driver not available";

    public DriverProcessProtection()
    {
        TryOpen();
    }

    public ProtectionState State
    {
        get { lock (_gate) return _state; }
    }

    public string Description
    {
        get { lock (_gate) return _detail; }
    }

    public bool Protect(int processId, int trustedPid, out string detail)
    {
        lock (_gate)
        {
            if (!EnsureOpen(out var openDetail))
            {
                detail = openDetail;
                return false;
            }

            var request = new ProtectRequest
            {
                ProcessId = processId,
                TrustedPid = trustedPid,
                Flags = (uint)DriverContract.ProtectionFlags.All,
            };

            if (!DeviceIoControl(_device!, DriverContract.IoctlProtectPid, ref request,
                    (uint)Marshal.SizeOf<ProtectRequest>(), IntPtr.Zero, 0, out _, IntPtr.Zero))
            {
                var error = Marshal.GetLastWin32Error();
                detail = $"IOCTL_PROTECT failed (win32 {error})";
                _state = ProtectionState.Degraded;
                _detail = detail;
                return false;
            }

            _protectedPid = processId;
            _state = ProtectionState.Active;
            detail = $"protected pid {processId} (trusted {trustedPid})";
            _detail = detail;
            return true;
        }
    }

    public bool AllowPid(int processId, out string detail)
    {
        lock (_gate)
        {
            if (!EnsureOpen(out var openDetail))
            {
                detail = openDetail;
                return false;
            }

            var pid = processId;
            if (!DeviceIoControl(_device!, DriverContract.IoctlAllowPid, ref pid, sizeof(int),
                    IntPtr.Zero, 0, out _, IntPtr.Zero))
            {
                detail = $"IOCTL_ALLOW_PID failed (win32 {Marshal.GetLastWin32Error()})";
                return false;
            }

            detail = $"allowed overlay process pid {processId}";
            return true;
        }
    }

    public void Release()
    {
        lock (_gate)
        {
            if (_device is null)
                return;

            if (_protectedPid != 0)
            {
                var pid = _protectedPid;
                _protectedPid = 0;
                DeviceIoControl(_device, DriverContract.IoctlUnprotectPid, ref pid, sizeof(int),
                    IntPtr.Zero, 0, out _, IntPtr.Zero);
            }

            _device.Dispose();
            _device = null;
        }
    }

    public IReadOnlyList<KernelViolation> PollViolations()
    {
        lock (_gate)
        {
            if (!EnsureOpen(out _))
                return Array.Empty<KernelViolation>();

            const int capacity = 64;
            var buffer = new byte[Marshal.SizeOf<KernelViolation>() * capacity];
            if (!DeviceIoControl(_device!, DriverContract.IoctlQueryViolations, IntPtr.Zero, 0,
                    buffer, (uint)buffer.Length, out var returned, IntPtr.Zero))
                return Array.Empty<KernelViolation>();

            var count = (int)(returned / (uint)Marshal.SizeOf<KernelViolation>());
            var results = new List<KernelViolation>(count);
            for (var i = 0; i < count; i++)
            {
                results.Add(MemoryMarshal.Read<KernelViolation>(
                    buffer.AsSpan(i * Marshal.SizeOf<KernelViolation>())));
            }
            return results;
        }
    }

    public IReadOnlyList<KernelViolation> PollForeignHandles()
    {
        lock (_gate)
        {
            if (!EnsureOpen(out _))
                return Array.Empty<KernelViolation>();

            const int capacity = 64;
            var buffer = new byte[Marshal.SizeOf<KernelViolation>() * capacity];
            if (!DeviceIoControl(_device!, DriverContract.IoctlQueryHandles, IntPtr.Zero, 0,
                    buffer, (uint)buffer.Length, out var returned, IntPtr.Zero))
                return Array.Empty<KernelViolation>();

            var count = (int)(returned / (uint)Marshal.SizeOf<KernelViolation>());
            var results = new List<KernelViolation>(count);
            for (var i = 0; i < count; i++)
            {
                results.Add(MemoryMarshal.Read<KernelViolation>(
                    buffer.AsSpan(i * Marshal.SizeOf<KernelViolation>())));
            }
            return results;
        }
    }

    public void Dispose() => Release();

    private bool EnsureOpen(out string detail)
    {
        if (_device is not null && !_device.IsInvalid)
        {
            detail = _detail;
            return true;
        }

        if (TryOpen())
        {
            detail = _detail;
            return true;
        }

        detail = _detail;
        return false;
    }

    private bool TryOpen()
    {
        try
        {
            _device = CreateFileW(DriverContract.DeviceName, GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);

            if (_device.IsInvalid)
            {
                _device = null;
                _state = ProtectionState.Unsupported;
                _detail = "kernel driver not installed (\\\\.\\MCGuard unavailable)";
                return false;
            }

            var status = new KernelStatus();
            if (DeviceIoControl(_device, DriverContract.IoctlQueryStatus, IntPtr.Zero, 0,
                    ref status, (uint)Marshal.SizeOf<KernelStatus>(), out _, IntPtr.Zero))
            {
                _state = status.State switch
                {
                    DriverContract.StateActive => ProtectionState.Active,
                    DriverContract.StateDegraded => ProtectionState.Degraded,
                    _ => ProtectionState.Unsupported,
                };

                _detail = _state switch
                {
                    ProtectionState.Active => "kernel handle protection active",
                    ProtectionState.Degraded =>
                        $"driver loaded but callbacks unavailable (0x{status.CallbackStatus:X8})",
                    _ => "driver loaded but inactive",
                };
            }
            else
            {
                _state = ProtectionState.Degraded;
                _detail = "driver status query failed (win32 " + Marshal.GetLastWin32Error() + ")";
            }

            return true;
        }
        catch (Exception ex)
        {
            _device = null;
            _state = ProtectionState.Unsupported;
            _detail = "driver unavailable: " + ex.Message;
            return false;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint controlCode, IntPtr inBuffer, uint inSize,
        IntPtr outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint controlCode, ref ProtectRequest inBuffer, uint inSize,
        IntPtr outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint controlCode, ref int inBuffer, uint inSize,
        IntPtr outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint controlCode, IntPtr inBuffer, uint inSize,
        byte[] outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint controlCode, IntPtr inBuffer, uint inSize,
        ref KernelStatus outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);
}
