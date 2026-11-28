using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace UaosFsGuard
{
    internal static class FsSwapExecutor
    {
        private static readonly int[] SharingBackoffMs = new[] { 20, 40, 80, 160, 320 };

        public static string CreateNew(string targetPath, string sourceTmpPath)
        {
            if (FsInspector.HasReparseInAncestorsOrSelf(targetPath))
                return FsInspector.Err("create-new", targetPath, 0, 0, "REPARSE_POINT_DENIED", "Reparse point detected");
            byte[] bytes = File.ReadAllBytes(sourceTmpPath);
            IntPtr h = Win32Native.CreateFileW(targetPath, Win32Native.GENERIC_WRITE, 0, IntPtr.Zero, Win32Native.CREATE_NEW, Win32Native.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h == Win32Native.INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                string code = (err == Win32Native.ERROR_FILE_EXISTS || err == Win32Native.ERROR_ALREADY_EXISTS) ? "TOCTOU_UNEXPECTED_FILE_EXISTS" : "TOCTOU_BASE_STATE_MISMATCH";
                return FsInspector.Err("create-new", targetPath, err, 0, code, "CreateFileW CREATE_NEW failed err=" + err);
            }
            try
            {
                using (var fs = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(h, false), FileAccess.Write))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush();
                }
                Win32Native.FlushFileBuffers(h);
            }
            finally { Win32Native.CloseHandle(h); }
            return FsInspector.JsonOut(true, "CreateFileW_CREATE_NEW", targetPath, true, false, 0, 0, 0, bytes.Length, FsInspector.Sha256Hex(bytes), Win32Native.GetRealBuildNumber(), 0, 0, null, null);
        }

        public static string ReplaceOrMove(string sourcePath, string targetPath, bool replaceIfExists, string opName)
        {
            if (FsInspector.HasReparseInAncestorsOrSelf(sourcePath) || FsInspector.HasReparseInAncestorsOrSelf(targetPath))
                return FsInspector.Err(opName, targetPath, 0, 0, "REPARSE_POINT_DENIED", "Reparse point detected");

            string parentDir = Path.GetDirectoryName(targetPath) ?? ".";
            string leaf = Path.GetFileName(targetPath);
            int build = Win32Native.GetRealBuildNumber();
            int retries = 0;
            for (int attempt = 0; attempt <= SharingBackoffMs.Length; attempt++)
            {
                int win32Err;
                string mech;
                if (TryRenameOnce(sourcePath, targetPath, parentDir, leaf, replaceIfExists, opName == "move", build, out mech, out win32Err))
                {
                    string sha = FsInspector.ComputeSha256Shared(targetPath);
                    return FsInspector.JsonOut(true, mech, targetPath, true, false, 0, 0, 0, 0, sha, build, 0, retries, null, null);
                }
                if (win32Err == Win32Native.ERROR_FILE_EXISTS || win32Err == Win32Native.ERROR_ALREADY_EXISTS)
                    return FsInspector.Err(mech, targetPath, win32Err, retries, "TOCTOU_UNEXPECTED_FILE_EXISTS", "Destination exists under FAIL_IF_EXISTS");
                if ((win32Err == Win32Native.ERROR_SHARING_VIOLATION || win32Err == Win32Native.ERROR_ACCESS_DENIED) && attempt < SharingBackoffMs.Length)
                {
                    Thread.Sleep(SharingBackoffMs[attempt]);
                    retries++;
                    continue;
                }
                string code = (win32Err == Win32Native.ERROR_SHARING_VIOLATION || win32Err == Win32Native.ERROR_ACCESS_DENIED) ? "TOCTOU_SHARING_CONFLICT" : "TOCTOU_BASE_STATE_MISMATCH";
                return FsInspector.Err(mech, targetPath, win32Err, retries, code, "Atomic swap failed win32_err=" + win32Err);
            }
            return FsInspector.Err(opName, targetPath, Win32Native.ERROR_SHARING_VIOLATION, retries, "TOCTOU_SHARING_CONFLICT", "Sharing backoff exhausted");
        }

        public static string ArchiveNonOverwriting(string sourcePath, string destPath, bool readOnly)
        {
            if (File.Exists(destPath)) return FsInspector.Err("archive", destPath, Win32Native.ERROR_FILE_EXISTS, 0, "TOCTOU_UNEXPECTED_FILE_EXISTS", "Archive destination already exists");
            byte[] bytes = File.ReadAllBytes(sourcePath);
            string tmp = destPath + ".arch_tmp_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            IntPtr h = Win32Native.CreateFileW(tmp, Win32Native.GENERIC_WRITE, 0, IntPtr.Zero, Win32Native.CREATE_NEW, Win32Native.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h == Win32Native.INVALID_HANDLE_VALUE) return FsInspector.Err("archive", destPath, Marshal.GetLastWin32Error(), 0, "TOCTOU_BASE_STATE_MISMATCH", "Failed creating arch_tmp");
            try
            {
                using (var fs = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(h, false), FileAccess.Write)) { fs.Write(bytes, 0, bytes.Length); fs.Flush(); }
                Win32Native.FlushFileBuffers(h);
            }
            finally { Win32Native.CloseHandle(h); }
            string res = ReplaceOrMove(tmp, destPath, false, "archive");
            if (!res.Contains("\"ok\":true")) { try { File.Delete(tmp); } catch { } return res; }
            if (readOnly) Win32Native.SetFileAttributesW(destPath, Win32Native.GetFileAttributesW(destPath) | Win32Native.FILE_ATTRIBUTE_READONLY);
            return res;
        }

        private static bool TryRenameOnce(string src, string dst, string parentDir, string leaf, bool replace, bool sharedSrc, int build, out string mech, out int err)
        {
            if (build >= 14393)
            {
                uint share = sharedSrc ? Win32Native.FILE_SHARE_ALL : 0u;
                IntPtr hSrc = Win32Native.CreateFileW(src, Win32Native.DELETE | Win32Native.SYNCHRONIZE, share, IntPtr.Zero, Win32Native.OPEN_EXISTING, Win32Native.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                if (hSrc != Win32Native.INVALID_HANDLE_VALUE)
                {
                    try { return InvokeFileRenameEx(hSrc, Path.GetFullPath(dst), replace, out mech, out err); }
                    finally { Win32Native.CloseHandle(hSrc); }
                }
                err = Marshal.GetLastWin32Error();
                mech = "SetFileInformationByHandle_FileRenameInfoEx";
                if (err != Win32Native.ERROR_INVALID_FUNCTION) return false;
            }
            uint mFlags = Win32Native.MOVEFILE_WRITE_THROUGH | (replace ? Win32Native.MOVEFILE_REPLACE_EXISTING : 0u);
            bool moved = Win32Native.MoveFileExW(src, dst, mFlags);
            err = moved ? 0 : Marshal.GetLastWin32Error();
            mech = "MoveFileExW";
            return moved;
        }

        private static bool InvokeFileRenameEx(IntPtr hSrc, string fullDstPath, bool replace, out string mech, out int err)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(fullDstPath);
            int structSize = 24 + nameBytes.Length;
            IntPtr buf = Marshal.AllocHGlobal(structSize);
            try
            {
                for (int i = 0; i < structSize; i++) Marshal.WriteByte(buf, i, 0);
                uint flags = Win32Native.FILE_RENAME_FLAG_POSIX_SEMANTICS | (replace ? Win32Native.FILE_RENAME_FLAG_REPLACE_IF_EXISTS : 0u);
                Marshal.WriteInt32(buf, 0, unchecked((int)flags));
                Marshal.WriteIntPtr(buf, 8, IntPtr.Zero);
                Marshal.WriteInt32(buf, 16, nameBytes.Length);
                Marshal.Copy(nameBytes, 0, IntPtr.Add(buf, 20), nameBytes.Length);
                mech = "SetFileInformationByHandle_FileRenameInfoEx";
                if (Win32Native.SetFileInformationByHandle(hSrc, Win32Native.FileRenameInfoEx, buf, (uint)structSize)) { err = 0; return true; }
                err = Marshal.GetLastWin32Error();
                return false;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }
}
