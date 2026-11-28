using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace UaosWin32Pipe
{
    internal static class PipeClientCaller
    {
        public static int Run(string pipeName, uint timeoutMs)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                Stream stdin = Console.OpenStandardInput();
                byte[] buf = new byte[16384];
                int n;
                while ((n = stdin.Read(buf, 0, buf.Length)) > 0)
                {
                    if (ms.Length + n > PipeNative.MAX_TOTAL_FRAME + 4)
                    {
                        Console.Error.WriteLine("IPC_FRAME_OVERSIZED");
                        return 2;
                    }
                    ms.Write(buf, 0, n);
                }

                byte[] reqBytes = ms.ToArray();
                if (reqBytes.Length < 8)
                {
                    Console.Error.WriteLine("IPC_FRAME_TRUNCATED");
                    return 3;
                }

                PipeNative.WaitNamedPipeW(pipeName, timeoutMs);
                IntPtr hPipe = PipeNative.CreateFileW(
                    pipeName,
                    PipeNative.GENERIC_READ | PipeNative.GENERIC_WRITE,
                    0,
                    IntPtr.Zero,
                    PipeNative.OPEN_EXISTING,
                    PipeNative.SECURITY_SQOS_PRESENT | PipeNative.SECURITY_IMPERSONATION,
                    IntPtr.Zero
                );
                if (hPipe == PipeNative.INVALID_HANDLE_VALUE)
                {
                    Console.Error.WriteLine("PIPE_CONNECT_FAILED:" + Marshal.GetLastWin32Error());
                    return 4;
                }

                try
                {
                    PipeServerHost.WriteLengthPrefixedFrame(hPipe, reqBytes);
                    PipeNative.FlushFileBuffers(hPipe);
                    byte[] resp = PipeServerHost.ReadLengthPrefixedFrame(hPipe);
                    if (resp == null)
                    {
                        Console.Error.WriteLine("IPC_FRAME_TRUNCATED");
                        return 5;
                    }
                    Stream stdout = Console.OpenStandardOutput();
                    stdout.Write(resp, 0, resp.Length);
                    stdout.Flush();
                    return 0;
                }
                finally
                {
                    PipeNative.CloseHandle(hPipe);
                }
            }
        }
    }

    internal static class Program
    {
        public static int Main(string[] args)
        {
            Console.InputEncoding = new System.Text.UTF8Encoding(false);
            Console.OutputEncoding = new System.Text.UTF8Encoding(false);
            if (args.Length < 1)
            {
                Console.Error.WriteLine("Usage: uaos-win32-pipe.exe <serve|call|self-sid> [options]");
                return 1;
            }
            string mode = args[0];
            Dictionary<string, string> opts = ParseOptions(args);
            if (mode == "self-sid")
            {
                Console.WriteLine(WindowsIdentity.GetCurrent().User.Value);
                return 0;
            }
            string pipeName;
            if (!opts.TryGetValue("pipe", out pipeName) || !pipeName.StartsWith("\\\\.\\pipe\\uaos-", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("Invalid or missing --pipe=\\\\.\\pipe\\uaos-*");
                return 1;
            }
            if (mode == "call")
            {
                uint timeoutMs = opts.ContainsKey("timeout-ms") ? uint.Parse(opts["timeout-ms"]) : 3000u;
                return PipeClientCaller.Run(pipeName, timeoutMs);
            }
            if (mode == "serve")
            {
                string workerExe = opts.ContainsKey("worker-exe") ? opts["worker-exe"] : "php";
                string workerArgs = opts.ContainsKey("worker-args-b64")
                    ? System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(opts["worker-args-b64"]))
                    : (opts.ContainsKey("worker-args") ? opts["worker-args"] : "");
                int maxWorkers = opts.ContainsKey("max-workers") ? int.Parse(opts["max-workers"]) : 4;
                int maxReqs = opts.ContainsKey("max-requests") ? int.Parse(opts["max-requests"]) : 0;
                HashSet<string> sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (opts.ContainsKey("allowed-sids"))
                {
                    foreach (string s in opts["allowed-sids"].Split(','))
                    {
                        string trimmed = s.Trim().ToUpperInvariant();
                        if (trimmed.StartsWith("S-1-")) sids.Add(trimmed);
                    }
                }
                if (sids.Count == 0 && opts.ContainsKey("allow-current-user"))
                {
                    sids.Add(WindowsIdentity.GetCurrent().User.Value.ToUpperInvariant());
                }
                if (sids.Count == 0)
                {
                    Console.Error.WriteLine("No --allowed-sids specified.");
                    return 1;
                }
                return PipeServerHost.Run(pipeName, workerExe, workerArgs, sids, maxWorkers, maxReqs);
            }
            Console.Error.WriteLine("Unknown mode: " + mode);
            return 1;
        }

        private static Dictionary<string, string> ParseOptions(string[] args)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < args.Length; i++)
            {
                string a = args[i];
                if (!a.StartsWith("--")) continue;
                int eq = a.IndexOf('=');
                if (eq > 2) map[a.Substring(2, eq - 2)] = a.Substring(eq + 1);
                else map[a.Substring(2)] = "1";
            }
            return map;
        }
    }
}
