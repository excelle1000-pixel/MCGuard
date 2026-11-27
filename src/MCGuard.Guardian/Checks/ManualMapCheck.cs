using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Detects reflective / manual-mapped code, which never appears in the PEB loader
/// list. Two independent signals:
///   * a PE image (MZ/PE) mapped into MEM_PRIVATE executable memory;
///   * a thread whose start address lives in private executable memory.
/// Loader-based injection (LoadLibrary) is already covered by ModuleCheck.
/// </summary>
internal static class ManualMapCheck
{
    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const int PROCESS_VM_READ = 0x0010;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint TH32CS_SNAPTHREAD = 0x4;
    private const int THREAD_QUERY_INFORMATION = 0x0040;
    private const int THREAD_QUERY_LIMITED_INFORMATION = 0x0800;
    private const int ThreadQuerySetWin32StartAddress = 9;
    private const uint EXEC_MASK = 0x10 | 0x20 | 0x40 | 0x80; // EXECUTE, EXECUTE_READ, RWX, WRITECOPY

    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config)
    {
        var results = new List<CheckResult>();
        var handle = IntPtr.Zero;
        try
        {
            handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, game.Id);
            if (handle == IntPtr.Zero)
            {
                results.Add(new CheckResult("memory", Severity.Warn,
                    "Could not open game for memory scan", $"win32 {Marshal.GetLastWin32Error()}"));
                return results;
            }

            var mbiSize = (IntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            ulong address = 0;
            while (true)
            {
                if (VirtualQueryEx(handle, (IntPtr)(long)address, out var mbi, mbiSize) == UIntPtr.Zero)
                    break;
                if (mbi.RegionSize == 0)
                    break;

                var executable = (mbi.Protect & EXEC_MASK) != 0;
                if (mbi.State == MEM_COMMIT && executable && mbi.Type == MEM_PRIVATE)
                {
                    var header = new byte[0x1000];
                    if (ReadProcessMemory(handle, mbi.BaseAddress, header, (IntPtr)header.Length, out var read)
                        && read.ToInt64() >= 0x40)
                    {
                        var n = (int)read.ToInt64();
                        if (header[0] == (byte)'M' && header[1] == (byte)'Z')
                        {
                            var e = BitConverter.ToInt32(header, 0x3C);
                            if (e >= 0 && e + 0x40 < n
                                && header[e] == (byte)'P' && header[e + 1] == (byte)'E')
                            {
                                var name = TryExportName(handle, (ulong)(long)mbi.BaseAddress, header, e);
                                var baseAddress = (ulong)(long)mbi.BaseAddress;
                                results.Add(new CheckResult("manual-map", Severity.Violation,
                                    $"Manual-mapped PE detected: {name ?? "unknown image"}",
                                    $"base=0x{baseAddress:X} region=0x{mbi.RegionSize:X} " +
                                    $"protect=0x{mbi.Protect:X} entry=0x{BitConverter.ToInt32(header, e + 24 + 16):X}"));
                            }
                        }
                    }
                }

                var next = (ulong)(long)mbi.BaseAddress + mbi.RegionSize;
                if (next <= (ulong)(long)mbi.BaseAddress)
                    break;
                address = next;
            }

            if (config.DetectUnbackedThreads)
                results.AddRange(ScanThreads(handle, game.Id, mbiSize));
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("memory", Severity.Warn, "Memory scan failed", ex.Message));
        }
        finally
        {
            if (handle != IntPtr.Zero)
                CloseHandle(handle);
        }

        return results;
    }

    private static IEnumerable<CheckResult> ScanThreads(IntPtr process, int pid, IntPtr mbiSize)
    {
        var results = new List<CheckResult>();
        var snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
            return results;

        try
        {
            var entry = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snapshot, ref entry))
                return results;

            do
            {
                if (entry.th32OwnerProcessID != pid)
                    continue;

                var thread = OpenThread(THREAD_QUERY_INFORMATION, false, entry.th32ThreadID);
                if (thread == IntPtr.Zero)
                    thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, entry.th32ThreadID);
                if (thread == IntPtr.Zero)
                    continue;

                try
                {
                    if (NtQueryInformationThread(thread, ThreadQuerySetWin32StartAddress,
                            out var start, (IntPtr)IntPtr.Size, out _) != 0)
                        continue;

                    var address = (ulong)start.ToInt64();
                    if (address == 0)
                        continue;

                    if (VirtualQueryEx(process, (IntPtr)(long)address, out var mbi, mbiSize) == UIntPtr.Zero)
                        continue;

                    var executable = (mbi.Protect & EXEC_MASK) != 0;
                    if (mbi.State == MEM_COMMIT && executable && mbi.Type == MEM_PRIVATE)
                    {
                        results.Add(new CheckResult("unbacked-thread", Severity.Violation,
                            "Thread start address is not backed by a module",
                            $"tid={entry.th32ThreadID} start=0x{address:X} protect=0x{mbi.Protect:X}"));
                    }
                }
                finally
                {
                    CloseHandle(thread);
                }
            }
            while (Thread32Next(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return results;
    }

    private static string? TryExportName(IntPtr process, ulong imageBase, byte[] header, int e)
    {
        try
        {
            var optional = e + 24;
            if (optional + 2 > header.Length)
                return null;

            var magic = BitConverter.ToUInt16(header, optional);
            var dataDir = optional + (magic == 0x20B ? 112 : 96);
            if (dataDir + 8 > header.Length)
                return null;

            var exportRva = BitConverter.ToUInt32(header, dataDir);
            if (exportRva == 0)
                return null;

            var dir = new byte[40];
            if (!ReadProcessMemory(process, (IntPtr)(long)(imageBase + exportRva), dir, (IntPtr)dir.Length, out var read)
                || read.ToInt64() < 40)
                return null;

            var nameRva = BitConverter.ToUInt32(dir, 12);
            if (nameRva == 0)
                return null;

            var name = new byte[260];
            if (!ReadProcessMemory(process, (IntPtr)(long)(imageBase + nameRva), name, (IntPtr)name.Length, out var nr)
                || nr.ToInt64() <= 0)
                return null;

            var len = Array.IndexOf(name, (byte)0);
            return Encoding.ASCII.GetString(name, 0, len < 0 ? name.Length : len);
        }
        catch
        {
            return null;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr process, IntPtr address, out MEMORY_BASIC_INFORMATION info, IntPtr length);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32First(IntPtr snapshot, ref THREADENTRY32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32Next(IntPtr snapshot, ref THREADENTRY32 entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(int access, bool inherit, uint tid);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr thread, int cls, out IntPtr info, IntPtr length, out int returned);

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ulong RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public int tpBasePri;
        public int tpDeltaPri;
        public uint dwFlags;
    }
}
