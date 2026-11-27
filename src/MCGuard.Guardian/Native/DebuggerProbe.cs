using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

/// <summary>Detects native debuggers via three independent Win32/NT signals.</summary>
internal static class DebuggerProbe
{
    private const int ProcessDebugPort = 7;
    private const int ProcessDebugObjectHandle = 30;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, out int isDebuggerPresent);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out IntPtr processInformation,
        int processInformationLength,
        out int returnLength);

    public static bool IsBeingDebugged(IntPtr processHandle)
    {
        if (CheckRemoteDebuggerPresent(processHandle, out var present) && present != 0)
            return true;

        // ProcessDebugPort: non-zero means a debug port is attached.
        if (NtQueryInformationProcess(processHandle, ProcessDebugPort, out var port, IntPtr.Size, out _) == 0
            && port != IntPtr.Zero)
            return true;

        // ProcessDebugObjectHandle: non-zero means a debug object exists.
        if (NtQueryInformationProcess(processHandle, ProcessDebugObjectHandle, out var debugObject, IntPtr.Size, out _) == 0
            && debugObject != IntPtr.Zero)
            return true;

        return false;
    }
}
