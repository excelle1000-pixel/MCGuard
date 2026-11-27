using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

/// <summary>
/// Creates the JVM suspended so it can be placed inside the kill-on-close Job
/// Object *before* it executes a single instruction. This closes the short race
/// window a plain <see cref="Process.Start(string)"/> would leave open.
/// </summary>
internal static class SuspendedLauncher
{
    private const uint CREATE_SUSPENDED = 0x00000004;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static SuspendedProcess Start(string application, string commandLine, string workingDirectory)
    {
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        var environment = SafeEnvironment.CreateBlock();
        try
        {
            if (!CreateProcessW(application, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, environment, workingDirectory,
                    ref si, out var pi))
            {
                var code = Marshal.GetLastWin32Error();
                throw new Win32Exception(code,
                    $"CreateProcess failed (win32 {code}: {new Win32Exception(code).Message}; " +
                    $"cmdline {commandLine.Length} chars; app={application}; cwd={workingDirectory})");
            }

            Process process;
            try
            {
                process = Process.GetProcessById((int)pi.dwProcessId);
            }
            catch
            {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                throw;
            }

            CloseHandle(pi.hProcess); // Process owns its own handle now.
            return new SuspendedProcess(process, pi.hThread);
        }
        finally
        {
            if (environment != IntPtr.Zero)
                Marshal.FreeHGlobal(environment);
        }
    }

    internal sealed class SuspendedProcess : IDisposable
    {
        private IntPtr _thread;

        public SuspendedProcess(Process process, IntPtr thread)
        {
            Process = process;
            _thread = thread;
        }

        public Process Process { get; }

        public void Resume()
        {
            if (ResumeThread(_thread) == unchecked((uint)-1))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread failed");
            CloseHandle(_thread);
            _thread = IntPtr.Zero;
        }

        public void Dispose()
        {
            if (_thread != IntPtr.Zero)
            {
                CloseHandle(_thread);
                _thread = IntPtr.Zero;
            }
        }
    }
}
