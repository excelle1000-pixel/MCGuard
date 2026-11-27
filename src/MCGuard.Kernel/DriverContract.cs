namespace MCGuard.Kernel;

/// <summary>
/// IOCTL contract for MCGuardKernel.sys.
/// CTL_CODE(DeviceType, Function, Method, Access) =
///   (DeviceType &lt;&lt; 16) | (Access &lt;&lt; 14) | (Function &lt;&lt; 2) | Method
/// </summary>
public static class DriverContract
{
    public const string DeviceName = @"\\.\MCGuard";

    // winioctl.h: FILE_DEVICE_UNKNOWN is 0x00000022. It is not 0x8000.
    private const uint FileDeviceUnknown = 0x00000022;
    private const uint MethodBuffered = 0;
    private const uint FileAnyAccess = 0;

    public const uint IoctlProtectPid =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x800u << 2) | MethodBuffered;
    public const uint IoctlUnprotectPid =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x801u << 2) | MethodBuffered;
    public const uint IoctlQueryViolations =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x802u << 2) | MethodBuffered;
    public const uint IoctlQueryStatus =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x803u << 2) | MethodBuffered;
    public const uint IoctlQueryHandles =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x804u << 2) | MethodBuffered;
    public const uint IoctlAllowPid =
        (FileDeviceUnknown << 16) | (FileAnyAccess << 14) | (0x805u << 2) | MethodBuffered;

    public const uint StateUnsupported = 0;
    public const uint StateActive = 1;
    public const uint StateDegraded = 2;

    [Flags]
    public enum ProtectionFlags : uint
    {
        None = 0,
        BlockVmWrite = 1 << 0,
        BlockVmOperation = 1 << 1,
        BlockCreateThread = 1 << 2,
        StripHandles = 1 << 3,
        ReportOpener = 1 << 4,
        BlockVmRead = 1 << 5,
        BlockSuspendResume = 1 << 6,

        All = BlockVmWrite | BlockVmOperation | BlockCreateThread | StripHandles |
              ReportOpener | BlockVmRead | BlockSuspendResume,
    }
}

[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct ProtectRequest
{
    public int ProcessId;
    public int TrustedPid;
    public uint Flags;
}

[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct KernelViolation
{
    public uint OpenerPid;
    public uint TargetPid;
    public uint Access;
    public uint Flags;
}

[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct KernelStatus
{
    public uint Version;
    public uint State;
    public uint CallbackStatus;
    public uint ProtectedCount;
}
