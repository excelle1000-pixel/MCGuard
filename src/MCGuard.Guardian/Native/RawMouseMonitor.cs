using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

internal readonly record struct MousePacket(
    long Timestamp, IntPtr Device, int Dx, int Dy);

/// <summary>
/// Receives raw mouse input while the game is foreground and keeps timestamped
/// movement packets for interval analysis. It does not inject input or inspect
/// any other process.
/// </summary>
internal sealed class RawMouseMonitor : IDisposable
{
    private const int WmInput = 0x00FF;
    private const int WmClose = 0x0010;
    private const uint RidInput = 0x10000003;
    private const uint RimTypeMouse = 0;
    private const uint RidevInputSink = 0x00000100;
    private const uint RidevRemove = 0x00000001;
    private const ushort MouseMoveRelative = 0x0000;

    private readonly int _gamePid;
    private readonly ConcurrentQueue<MousePacket> _packets = new();
    private readonly ManualResetEventSlim _ready = new(false);
    private readonly WndProc _wndProc;
    private readonly string _className = "MCGuardRawMouse-" + Guid.NewGuid().ToString("N");
    private Thread? _thread;
    private IntPtr _hwnd;
    private IntPtr _buffer;
    private string? _startError;

    public RawMouseMonitor(int gamePid)
    {
        _gamePid = gamePid;
        _wndProc = WindowProc;
    }

    public bool Start(out string? error)
    {
        _thread = new Thread(MessageLoop)
        {
            IsBackground = true,
            Name = "MCGuard.RawMouse",
        };
        _thread.Start();

        if (!_ready.Wait(TimeSpan.FromSeconds(3)))
        {
            error = "raw-input thread did not initialize";
            return false;
        }

        error = _startError;
        return _startError is null && _hwnd != IntPtr.Zero;
    }

    public List<MousePacket> Drain()
    {
        var result = new List<MousePacket>();
        while (result.Count < 100_000 && _packets.TryDequeue(out var packet))
            result.Add(packet);
        return result;
    }

    private void MessageLoop()
    {
        try
        {
            var instance = GetModuleHandle(null);
            var wc = new WNDCLASSEX
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEX>(),
                lpfnWndProc = _wndProc,
                hInstance = instance,
                lpszClassName = _className,
            };

            if (RegisterClassEx(ref wc) == 0)
            {
                _startError = "RegisterClassEx failed (win32 " + Marshal.GetLastWin32Error() + ")";
                return;
            }

            _hwnd = CreateWindowEx(0, _className, "", 0, 0, 0, 0, 0,
                IntPtr.Zero, IntPtr.Zero, instance, IntPtr.Zero);
            if (_hwnd == IntPtr.Zero)
            {
                _startError = "CreateWindowEx failed (win32 " + Marshal.GetLastWin32Error() + ")";
                UnregisterClass(_className, instance);
                return;
            }

            _buffer = Marshal.AllocHGlobal(512);
            var device = new RAWINPUTDEVICE
            {
                usUsagePage = 0x01,
                usUsage = 0x02,
                dwFlags = RidevInputSink,
                hwndTarget = _hwnd,
            };

            if (!RegisterRawInputDevices(new[] { device }, 1,
                    (uint)Marshal.SizeOf<RAWINPUTDEVICE>()))
            {
                _startError = "RegisterRawInputDevices failed (win32 " +
                              Marshal.GetLastWin32Error() + ")";
                return;
            }

            _ready.Set();

            while (GetMessage(out var message, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref message);
                DispatchMessage(ref message);
            }

            var remove = new RAWINPUTDEVICE
            {
                usUsagePage = 0x01,
                usUsage = 0x02,
                dwFlags = RidevRemove,
                hwndTarget = IntPtr.Zero,
            };
            RegisterRawInputDevices(new[] { remove }, 1,
                (uint)Marshal.SizeOf<RAWINPUTDEVICE>());
        }
        catch (Exception ex)
        {
            _startError ??= ex.Message;
        }
        finally
        {
            _ready.Set();
            if (_buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(_buffer);
                _buffer = IntPtr.Zero;
            }
            if (_hwnd != IntPtr.Zero)
            {
                DestroyWindow(_hwnd);
                _hwnd = IntPtr.Zero;
            }
            UnregisterClass(_className, GetModuleHandle(null));
        }
    }

    private IntPtr WindowProc(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam)
    {
        if (message == WmInput)
        {
            Capture(lParam);
            return IntPtr.Zero;
        }

        if (message == WmClose)
        {
            PostQuitMessage(0);
            return IntPtr.Zero;
        }

        return DefWindowProc(hwnd, message, wParam, lParam);
    }

    private void Capture(IntPtr rawInputHandle)
    {
        if (_buffer == IntPtr.Zero)
            return;

        var headerSize = (uint)Marshal.SizeOf<RAWINPUTHEADER>();
        var size = 512u;
        if (GetRawInputData(rawInputHandle, RidInput, _buffer, ref size, headerSize) == uint.MaxValue)
            return;

        var header = Marshal.PtrToStructure<RAWINPUTHEADER>(_buffer);
        if (header.dwType != RimTypeMouse)
            return;

        var mouse = Marshal.PtrToStructure<RAWMOUSE>(
            IntPtr.Add(_buffer, (int)headerSize));
        if (mouse.usFlags != MouseMoveRelative || (mouse.lLastX == 0 && mouse.lLastY == 0))
            return;

        if (!IsGameForeground())
            return;

        _packets.Enqueue(new MousePacket(
            Stopwatch.GetTimestamp(), header.hDevice, mouse.lLastX, mouse.lLastY));
    }

    private bool IsGameForeground()
    {
        var foreground = GetForegroundWindow();
        if (foreground == IntPtr.Zero)
            return false;

        GetWindowThreadProcessId(foreground, out var pid);
        return pid == _gamePid;
    }

    public void Dispose()
    {
        if (_hwnd != IntPtr.Zero)
            PostMessage(_hwnd, WmClose, IntPtr.Zero, IntPtr.Zero);
        try { _thread?.Join(2000); } catch { /* ignore */ }
    }

    private delegate IntPtr WndProc(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEX
    {
        public uint cbSize;
        public uint style;
        public WndProc? lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RAWINPUTDEVICE
    {
        public ushort usUsagePage;
        public ushort usUsage;
        public uint dwFlags;
        public IntPtr hwndTarget;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RAWINPUTHEADER
    {
        public uint dwType;
        public uint dwSize;
        public IntPtr hDevice;
        public IntPtr wParam;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    private struct RAWMOUSE
    {
        [FieldOffset(0)] public ushort usFlags;
        [FieldOffset(4)] public uint ulButtons;
        [FieldOffset(8)] public uint ulRawButtons;
        [FieldOffset(12)] public int lLastX;
        [FieldOffset(16)] public int lLastY;
        [FieldOffset(20)] public uint ulExtraInformation;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int x;
        public int y;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern ushort RegisterClassEx(ref WNDCLASSEX windowClass);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool UnregisterClass(string className, IntPtr instance);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWindowEx(
        uint exStyle, string className, string windowName, uint style,
        int x, int y, int width, int height,
        IntPtr parent, IntPtr menu, IntPtr instance, IntPtr param);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hwnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool RegisterRawInputDevices(
        RAWINPUTDEVICE[] devices, uint count, uint size);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetRawInputData(
        IntPtr rawInput, uint command, IntPtr data, ref uint size, uint headerSize);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProc(
        IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG message);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessage(ref MSG message);

    [DllImport("user32.dll")]
    private static extern int GetMessage(out MSG message, IntPtr hwnd, uint min, uint max);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int exitCode);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string? moduleName);
}
