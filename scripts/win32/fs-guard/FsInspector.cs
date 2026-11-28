using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace UaosFsGuard
{
    internal static class FsInspector
    {
        public static string Inspect(string path)
        {
            int build = Win32Native.GetRealBuildNumber();
            bool hasReparse = HasReparseInAncestorsOrSelf(path);
            uint attrs = Win32Native.GetFileAttributesW(path);
            if (attrs == Win32Native.INVALID_FILE_ATTRIBUTES)
            {
                return JsonOut(true, "inspect", path, false, hasReparse, 0, 0, 0, 0, null, build, 0, 0, null, null);
            }
            bool isDir = (attrs & 0x10u) != 0;
            uint flags = Win32Native.FILE_FLAG_OPEN_REPARSE_POINT | (isDir ? Win32Native.FILE_FLAG_BACKUP_SEMANTICS : 0u);
            IntPtr h = Win32Native.CreateFileW(path, Win32Native.GENERIC_READ, Win32Native.FILE_SHARE_ALL, IntPtr.Zero, Win32Native.OPEN_EXISTING, flags, IntPtr.Zero);
            if (h == Win32Native.INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                return JsonOut(false, "inspect", path, true, hasReparse, 0, 0, 0, 0, null, build, err, 0, "TOCTOU_SHARING_CONFLICT", "Cannot open handle err=" + err);
            }
            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (!Win32Native.GetFileInformationByHandle(h, out info))
                {
                    int err = Marshal.GetLastWin32Error();
                    return JsonOut(false, "inspect", path, true, hasReparse, 0, 0, 0, 0, null, build, err, 0, "TOCTOU_BASE_STATE_MISMATCH", "GetFileInformationByHandle failed");
                }
                long size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
                bool selfReparse = (info.FileAttributes & Win32Native.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                string sha = (!isDir && !selfReparse && !hasReparse) ? ComputeSha256Shared(path) : null;
                return JsonOut(true, "inspect", path, true, hasReparse || selfReparse, info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, size, sha, build, 0, 0, null, null);
            }
            finally
            {
                Win32Native.CloseHandle(h);
            }
        }

        public static bool HasReparseInAncestorsOrSelf(string fullPath)
        {
            string norm = Path.GetFullPath(fullPath);
            string cur = norm;
            while (!string.IsNullOrEmpty(cur))
            {
                uint attrs = Win32Native.GetFileAttributesW(cur);
                if (attrs != Win32Native.INVALID_FILE_ATTRIBUTES && (attrs & Win32Native.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    return true;
                }
                string parent = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(parent) || parent == cur)
                {
                    break;
                }
                cur = parent;
            }
            return false;
        }

        public static string ComputeSha256Shared(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
        }

        public static string Sha256Hex(byte[] data)
        {
            using (var sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
            }
        }

        public static string Err(string mech, string path, int win32Err, int retries, string code, string msg)
        {
            return JsonOut(false, mech, path, File.Exists(path), false, 0, 0, 0, 0, null, Win32Native.GetRealBuildNumber(), win32Err, retries, code, msg);
        }

        public static string JsonOut(bool ok, string mech, string path, bool exists, bool reparse, uint vol, uint idxH, uint idxL, long size, string sha, int build, int w32, int retries, string code, string msg)
        {
            return "{"
                + "\"ok\":" + (ok ? "true" : "false")
                + ",\"mechanism\":\"" + Esc(mech) + "\""
                + ",\"target_path\":\"" + Esc(path) + "\""
                + ",\"path\":\"" + Esc(path) + "\""
                + ",\"exists\":" + (exists ? "true" : "false")
                + ",\"is_reparse_point\":" + (reparse ? "true" : "false")
                + ",\"volume_serial\":" + vol
                + ",\"file_index_high\":" + idxH
                + ",\"file_index_low\":" + idxL
                + ",\"file_size\":" + size
                + ",\"sha256\":" + (sha == null ? "null" : "\"" + sha + "\"")
                + ",\"os_build\":" + build
                + ",\"win32_err\":" + w32
                + ",\"retries\":" + retries
                + ",\"error_code\":" + (code == null ? "null" : "\"" + Esc(code) + "\"")
                + ",\"message\":" + (msg == null ? "null" : "\"" + Esc(msg) + "\"")
                + "}";
        }

        private static string Esc(string s)
        {
            return (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }
}
