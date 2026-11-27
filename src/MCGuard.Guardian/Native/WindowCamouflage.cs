using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

/// <summary>Rewrites the top-level window titles owned by the game process.</summary>
internal static class WindowCamouflage
{
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool SetWindowTextW(IntPtr hWnd, string text);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    public static int SetWindowTitle(int pid, string title)
    {
        var changed = 0;
        EnumWindows((hWnd, _) =>
        {
            GetWindowThreadProcessId(hWnd, out var owner);
            if (owner == (uint)pid && IsWindowVisible(hWnd) && SetWindowTextW(hWnd, title))
                changed++;
            return true;
        }, IntPtr.Zero);
        return changed;
    }
}
