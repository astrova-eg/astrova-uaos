using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace UaosWin32Pipe
{
    internal static class PipeServerHost
    {
        public static int Run(string pipeName, string workerExe, string workerArgs, HashSet<string> allowedSids, int maxWorkers, int maxRequests)
        {
            if (maxWorkers < 1) maxWorkers = 1;
            if (maxWorkers > 16) maxWorkers = 16;

            IntPtr pSd = BuildDaclSecurityDescriptor(allowedSids);
            int processed = 0;
            object countLock = new object();

            try
            {
                IntPtr firstPipe = CreateInstance(pipeName, true, pSd, maxWorkers);
                if (firstPipe == PipeNative.INVALID_HANDLE_VALUE)
                {
                    int err = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine("PIPE_CREATE_FAILED:" + err);
                    return err == 0 ? 5 : err;
                }

                List<Thread> threads = new List<Thread>();
                threads.Add(StartWorker(firstPipe, pipeName, workerExe, workerArgs, allowedSids, pSd, maxWorkers, maxRequests, countLock, ref processed));
                for (int i = 1; i < maxWorkers; i++)
                {
                    IntPtr extra = CreateInstance(pipeName, false, pSd, maxWorkers);
                    if (extra != PipeNative.INVALID_HANDLE_VALUE)
                    {
                        threads.Add(StartWorker(extra, pipeName, workerExe, workerArgs, allowedSids, pSd, maxWorkers, maxRequests, countLock, ref processed));
                    }
                }

                Console.Out.WriteLine("READY:" + pipeName);
                Console.Out.Flush();
                foreach (Thread t in threads) t.Join();
                return 0;
            }
            finally
            {
                if (pSd != IntPtr.Zero) PipeNative.LocalFree(pSd);
            }
        }

        private static Thread StartWorker(IntPtr hPipe, string pipeName, string workerExe, string workerArgs, HashSet<string> allowedSids, IntPtr pSd, int maxWorkers, int maxRequests, object countLock, ref int processed)
        {
            Thread t = new Thread(delegate()
            {
                try
                {
                    while (true)
                    {
                        bool connected = PipeNative.ConnectNamedPipe(hPipe, IntPtr.Zero) || Marshal.GetLastWin32Error() == PipeNative.ERROR_PIPE_CONNECTED;
                        if (!connected) break;
                        HandleClient(hPipe, workerExe, workerArgs, allowedSids);
                        PipeNative.DisconnectNamedPipe(hPipe);
                        if (maxRequests > 0)
                        {
                            int total = Interlocked.Increment(ref _totalProcessed);
                            if (total >= maxRequests)
                            {
                                Environment.Exit(0);
                            }
                        }
                    }
                }
                finally
                {
                    PipeNative.CloseHandle(hPipe);
                }
            });
            t.IsBackground = false;
            t.Start();
            return t;
        }

        private static int _totalProcessed = 0;

        private static void HandleClient(IntPtr hPipe, string workerExe, string workerArgs, HashSet<string> allowedSids)
        {
            byte[] reqFrame = ReadLengthPrefixedFrame(hPipe);
            if (reqFrame == null)
            {
                Console.Error.WriteLine("SRV_READ_NULL");
                WriteLengthPrefixedFrame(hPipe, PrefixFrame(Encoding.UTF8.GetBytes("{\"error\":\"IPC_FRAME_TRUNCATED\"}")));
                PipeNative.FlushFileBuffers(hPipe);
                return;
            }

            string callerSid = AuthenticateImpersonatedSid(hPipe);
            if (string.IsNullOrEmpty(callerSid) || !allowedSids.Contains(callerSid.ToUpperInvariant()))
            {
                Console.Error.WriteLine("SRV_SID_DENIED:" + callerSid);
                WriteLengthPrefixedFrame(hPipe, PrefixFrame(Encoding.UTF8.GetBytes("{\"error\":\"PIPE_CALLER_SID_DENIED\"}")));
                PipeNative.FlushFileBuffers(hPipe);
                return;
            }

            byte[] respFrame = InvokePhpWorker(workerExe, workerArgs, callerSid, reqFrame);
            WriteLengthPrefixedFrame(hPipe, respFrame);
            PipeNative.FlushFileBuffers(hPipe);
        }

        private static byte[] PrefixFrame(byte[] body)
        {
            byte[] full = new byte[4 + body.Length];
            Buffer.BlockCopy(UInt32Be((uint)body.Length), 0, full, 0, 4);
            Buffer.BlockCopy(body, 0, full, 4, body.Length);
            return full;
        }

        private static string AuthenticateImpersonatedSid(IntPtr hPipe)
        {
            if (!PipeNative.ImpersonateNamedPipeClient(hPipe)) return string.Empty;
            IntPtr hToken = IntPtr.Zero;
            IntPtr buf = IntPtr.Zero;
            IntPtr pStrSid = IntPtr.Zero;
            try
            {
                if (!PipeNative.OpenThreadToken(PipeNative.GetCurrentThread(), PipeNative.TOKEN_QUERY, true, out hToken))
                {
                    return string.Empty;
                }
                int needed = 0;
                PipeNative.GetTokenInformation(hToken, PipeNative.TokenUser, IntPtr.Zero, 0, out needed);
                if (needed <= 0) return string.Empty;
                buf = Marshal.AllocHGlobal(needed);
                if (!PipeNative.GetTokenInformation(hToken, PipeNative.TokenUser, buf, needed, out needed)) return string.Empty;
                PipeNative.TOKEN_USER tu = (PipeNative.TOKEN_USER)Marshal.PtrToStructure(buf, typeof(PipeNative.TOKEN_USER));
                if (!PipeNative.ConvertSidToStringSidW(tu.User.Sid, out pStrSid)) return string.Empty;
                return Marshal.PtrToStringUni(pStrSid) ?? string.Empty;
            }
            finally
            {
                if (pStrSid != IntPtr.Zero) PipeNative.LocalFree(pStrSid);
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                if (hToken != IntPtr.Zero) PipeNative.CloseHandle(hToken);
                PipeNative.RevertToSelf();
            }
        }

        private static byte[] InvokePhpWorker(string workerExe, string workerArgs, string callerSid, byte[] reqFrame)
        {
            ProcessStartInfo psi = new ProcessStartInfo(workerExe, workerArgs);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process proc = Process.Start(psi))
            {
                byte[] sidBytes = Encoding.UTF8.GetBytes(callerSid);
                byte[] sidLen = UInt32Be((uint)sidBytes.Length);
                proc.StandardInput.BaseStream.Write(sidLen, 0, 4);
                proc.StandardInput.BaseStream.Write(sidBytes, 0, sidBytes.Length);
                proc.StandardInput.BaseStream.Write(reqFrame, 0, reqFrame.Length);
                proc.StandardInput.BaseStream.Flush();
                proc.StandardInput.BaseStream.Close();

                byte[] hdr = ReadExactStream(proc.StandardOutput.BaseStream, 4);
                if (hdr == null)
                {
                    proc.WaitForExit(3000);
                    Console.Error.WriteLine("WORKER_NULL_HDR:" + proc.ExitCode + ":" + proc.StandardError.ReadToEnd());
                    return new byte[0];
                }
                uint totalLen = ReadUInt32Be(hdr);
                if (totalLen > PipeNative.MAX_TOTAL_FRAME)
                {
                    Console.Error.WriteLine("WORKER_BAD_HDR:" + BitConverter.ToString(hdr) + ":" + Encoding.UTF8.GetString(hdr));
                    proc.Kill();
                    return new byte[0];
                }
                byte[] payload = ReadExactStream(proc.StandardOutput.BaseStream, (int)totalLen);
                proc.WaitForExit(3000);
                if (payload == null) return new byte[0];
                byte[] combined = new byte[4 + payload.Length];
                Buffer.BlockCopy(hdr, 0, combined, 0, 4);
                Buffer.BlockCopy(payload, 0, combined, 4, payload.Length);
                return combined;
            }
        }

        private static IntPtr CreateInstance(string pipeName, bool first, IntPtr pSd, int maxInstances)
        {
            PipeNative.SECURITY_ATTRIBUTES sa = new PipeNative.SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(sa);
            sa.lpSecurityDescriptor = pSd;
            sa.bInheritHandle = 0;
            uint openMode = PipeNative.PIPE_ACCESS_DUPLEX | (first ? PipeNative.FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
            uint pipeMode = PipeNative.PIPE_TYPE_BYTE | PipeNative.PIPE_READMODE_BYTE | PipeNative.PIPE_WAIT | PipeNative.PIPE_REJECT_REMOTE_CLIENTS;
            return PipeNative.CreateNamedPipeW(pipeName, openMode, pipeMode, (uint)maxInstances, 65536, 65536, 3000, ref sa);
        }

        private static IntPtr BuildDaclSecurityDescriptor(HashSet<string> allowedSids)
        {
            StringBuilder sddl = new StringBuilder("D:");
            foreach (string sid in allowedSids) sddl.Append("(A;;GRGW;;;").Append(sid).Append(")");
            IntPtr pSd;
            if (!PipeNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.ToString(), PipeNative.SDDL_REVISION_1, out pSd, IntPtr.Zero))
            {
                throw new InvalidOperationException("Invalid pipe SDDL DACL.");
            }
            return pSd;
        }

        public static byte[] ReadLengthPrefixedFrame(IntPtr hPipe)
        {
            byte[] lenBuf = ReadExactHandle(hPipe, 4);
            if (lenBuf == null) return null;
            uint totalLen = ReadUInt32Be(lenBuf);
            if (totalLen == 0 || totalLen > PipeNative.MAX_TOTAL_FRAME) return null;
            byte[] body = ReadExactHandle(hPipe, (int)totalLen);
            if (body == null) return null;
            byte[] full = new byte[4 + totalLen];
            Buffer.BlockCopy(lenBuf, 0, full, 0, 4);
            Buffer.BlockCopy(body, 0, full, 4, (int)totalLen);
            return full;
        }

        public static void WriteLengthPrefixedFrame(IntPtr hPipe, byte[] rawOrFullFrame)
        {
            uint written;
            int offset = 0;
            while (offset < rawOrFullFrame.Length)
            {
                int chunk = rawOrFullFrame.Length - offset;
                byte[] slice = offset == 0 ? rawOrFullFrame : new ArraySegment<byte>(rawOrFullFrame, offset, chunk).Array;
                if (offset > 0)
                {
                    slice = new byte[chunk];
                    Buffer.BlockCopy(rawOrFullFrame, offset, slice, 0, chunk);
                }
                if (!PipeNative.WriteFile(hPipe, slice, (uint)chunk, out written, IntPtr.Zero) || written == 0) break;
                offset += (int)written;
            }
        }

        public static byte[] ReadExactHandle(IntPtr h, int count)
        {
            byte[] result = new byte[count];
            int got = 0;
            while (got < count)
            {
                byte[] chunk = new byte[count - got];
                uint n;
                if (!PipeNative.ReadFile(h, chunk, (uint)(count - got), out n, IntPtr.Zero) || n == 0) return null;
                Buffer.BlockCopy(chunk, 0, result, got, (int)n);
                got += (int)n;
            }
            return result;
        }

        public static byte[] ReadExactStream(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, got, count - got);
                if (n <= 0) return null;
                got += n;
            }
            return buf;
        }

        public static uint ReadUInt32Be(byte[] b)
        {
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static byte[] UInt32Be(uint v)
        {
            return new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
        }
    }
}
