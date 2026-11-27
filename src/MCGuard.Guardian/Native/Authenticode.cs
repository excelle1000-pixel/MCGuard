using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

internal enum TrustStatus
{
    Trusted,
    Untrusted,
    Unknown,
}

/// <summary>Minimal Authenticode verification via WinVerifyTrust (offline /
/// cache-only). Trusted only on an explicit success result.</summary>
internal static class Authenticode
{
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint WinVerifyTrust(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid actionId,
        IntPtr data);

    /// <summary>Returns the signer subject only when WinVerifyTrust reports the
    /// file trusted; otherwise null (fail closed).</summary>
    public static string? GetSignerSubject(string path)
    {
        if (Verify(path) != TrustStatus.Trusted)
            return null;

        try
        {
            using var certificate = System.Security.Cryptography.X509Certificates
                .X509Certificate.CreateFromSignedFile(path);
            return certificate.Subject;
        }
        catch
        {
            return null;
        }
    }

    public static TrustStatus Verify(string path)
    {
        if (!File.Exists(path))
            return TrustStatus.Unknown;

        var fileInfoSize = Marshal.SizeOf<WINTRUST_FILE_INFO>();
        var dataSize = Marshal.SizeOf<WINTRUST_DATA>();
        var fileInfoPtr = IntPtr.Zero;
        var dataPtr = IntPtr.Zero;

        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)fileInfoSize,
                pcwszFilePath = path,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };
            fileInfoPtr = Marshal.AllocHGlobal(fileInfoSize);
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)dataSize,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
            };
            dataPtr = Marshal.AllocHGlobal(dataSize);
            Marshal.StructureToPtr(data, dataPtr, false);

            var result = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, dataPtr);

            // Always release the verification state.
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPtr, false);
            _ = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, dataPtr);

            return result == 0 ? TrustStatus.Trusted : TrustStatus.Untrusted;
        }
        catch
        {
            return TrustStatus.Unknown;
        }
        finally
        {
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
        }
    }
}
