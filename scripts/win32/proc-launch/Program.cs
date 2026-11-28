using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace UaosProcLaunch
{
    internal static class Program
    {
        static int Main()
        {
            ProcLaunchNative.SetDefaultDllDirectories(ProcLaunchNative.LOAD_LIBRARY_SEARCH_SYSTEM32);
            Console.InputEncoding = new UTF8Encoding(false);
            Console.OutputEncoding = new UTF8Encoding(false);
            try
            {
                string jsonIn;
                using (var sr = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)))
                    jsonIn = sr.ReadToEnd();
                var ser = new JavaScriptSerializer();
                var req = ser.Deserialize<Dictionary<string, object>>(jsonIn);
                if (req == null) return Fail("Empty launch JSON");

                string exe = Convert.ToString(req["executable"]);
                var argvRaw = (System.Collections.ArrayList)req["argv"];
                string cwd = Convert.ToString(req["cwd"]);
                int timeoutMs = req.ContainsKey("timeout_ms") ? Convert.ToInt32(req["timeout_ms"]) : 30000;
                bool useRestricted = !req.ContainsKey("restricted") || Convert.ToBoolean(req["restricted"]);
                var envDict = (req.ContainsKey("env") && req["env"] is Dictionary<string, object>)
                    ? (Dictionary<string, object>)req["env"]
                    : new Dictionary<string, object>();

                var args = new List<string>();
                foreach (var o in argvRaw) args.Add(Convert.ToString(o));
                if (string.IsNullOrEmpty(exe) || !File.Exists(exe) || !Directory.Exists(cwd))
                    return Fail("Missing executable or cwd");

                string cmdLine = BuildCmdLine(exe, args);
                return RunIsolated(exe, cmdLine, cwd, envDict, timeoutMs, useRestricted);
            }
            catch (Exception ex)
            {
                return Fail(ex.Message);
            }
        }

        static int RunIsolated(string exe, string cmdLine, string cwd, Dictionary<string, object> env, int timeoutMs, bool restricted)
        {
            var sw = Stopwatch.StartNew();
            var sa = new ProcLaunchNative.SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(ProcLaunchNative.SECURITY_ATTRIBUTES)), bInheritHandle = true };
            IntPtr outR, outW, errR, errW;
            if (!ProcLaunchNative.CreatePipe(out outR, out outW, ref sa, 0) || !ProcLaunchNative.CreatePipe(out errR, out errW, ref sa, 0))
                return Fail("CreatePipe failed");
            ProcLaunchNative.SetHandleInformation(outR, ProcLaunchNative.HANDLE_FLAG_INHERIT, 0);
            ProcLaunchNative.SetHandleInformation(errR, ProcLaunchNative.HANDLE_FLAG_INHERIT, 0);

            IntPtr attrList = IntPtr.Zero;
            IntPtr handleArrayPtr = IntPtr.Zero;
            IntPtr envBlock = AllocEnvBlock(env);
            IntPtr hJob = ProcLaunchNative.CreateJobObjectW(IntPtr.Zero, null);
            IntPtr hRestricted = IntPtr.Zero;
            try
            {
                var jli = new ProcLaunchNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                jli.BasicLimitInformation.LimitFlags = ProcLaunchNative.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | ProcLaunchNative.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                jli.BasicLimitInformation.ActiveProcessLimit = 16;
                ProcLaunchNative.SetInformationJobObject(hJob, ProcLaunchNative.JobObjectExtendedLimitInformation, ref jli, Marshal.SizeOf(typeof(ProcLaunchNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)));

                IntPtr size = IntPtr.Zero;
                ProcLaunchNative.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                attrList = Marshal.AllocHGlobal(size);
                ProcLaunchNative.InitializeProcThreadAttributeList(attrList, 1, 0, ref size);
                IntPtr[] handles = new[] { outW, errW };
                handleArrayPtr = Marshal.AllocHGlobal(IntPtr.Size * handles.Length);
                Marshal.Copy(handles, 0, handleArrayPtr, handles.Length);
                ProcLaunchNative.UpdateProcThreadAttribute(attrList, 0, ProcLaunchNative.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handleArrayPtr, (IntPtr)(IntPtr.Size * handles.Length), IntPtr.Zero, IntPtr.Zero);

                var si = new ProcLaunchNative.STARTUPINFOEX();
                si.StartupInfo.cb = Marshal.SizeOf(typeof(ProcLaunchNative.STARTUPINFOEX));
                si.StartupInfo.dwFlags = (int)ProcLaunchNative.STARTF_USESTDHANDLES;
                si.StartupInfo.hStdOutput = outW;
                si.StartupInfo.hStdError = errW;
                si.lpAttributeList = attrList;

                uint flags = ProcLaunchNative.CREATE_SUSPENDED | ProcLaunchNative.CREATE_NO_WINDOW | ProcLaunchNative.CREATE_UNICODE_ENVIRONMENT | ProcLaunchNative.EXTENDED_STARTUPINFO_PRESENT;
                ProcLaunchNative.PROCESS_INFORMATION pi = new ProcLaunchNative.PROCESS_INFORMATION();
                bool created = false;
                bool tokenApplied = false;
                IntPtr hTok;
                if (restricted && ProcLaunchNative.OpenProcessToken(ProcLaunchNative.GetCurrentProcess(), ProcLaunchNative.TOKEN_ALL_ACCESS, out hTok))
                {
                    if (ProcLaunchNative.CreateRestrictedToken(hTok, ProcLaunchNative.DISABLE_MAX_PRIVILEGE, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out hRestricted))
                    {
                        created = ProcLaunchNative.CreateProcessAsUserW(hRestricted, exe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, flags, envBlock, cwd, ref si, out pi);
                        if (created) tokenApplied = true;
                    }
                    ProcLaunchNative.CloseHandle(hTok);
                }

                if (!created)
                    created = ProcLaunchNative.CreateProcessW(exe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, flags, envBlock, cwd, ref si, out pi);
                if (!created) return Fail("CreateProcess failed err=" + Marshal.GetLastWin32Error());

                ProcLaunchNative.AssignProcessToJobObject(hJob, pi.hProcess);
                ProcLaunchNative.CloseHandle(outW); outW = IntPtr.Zero;
                ProcLaunchNative.CloseHandle(errW); errW = IntPtr.Zero;

                byte[] stdoutBytes = new byte[0], stderrBytes = new byte[0];
                var tOut = new Thread(() => { stdoutBytes = DrainPipe(outR); });
                var tErr = new Thread(() => { stderrBytes = DrainPipe(errR); });
                tOut.Start(); tErr.Start();
                ProcLaunchNative.ResumeThread(pi.hThread);

                uint w = ProcLaunchNative.WaitForSingleObject(pi.hProcess, (uint)Math.Max(100, timeoutMs));
                bool timedOut = (w == ProcLaunchNative.WAIT_TIMEOUT);
                if (timedOut)
                {
                    ProcLaunchNative.TerminateJobObject(hJob, 124);
                    try
                    {
                        var kp = Process.Start(new ProcessStartInfo("taskkill.exe", "/F /T /PID " + pi.dwProcessId) { CreateNoWindow = true, UseShellExecute = false });
                        if (kp != null) kp.WaitForExit(3000);
                    }
                    catch { }
                }
                tOut.Join(2000); tErr.Join(2000);
                uint exitCode;
                ProcLaunchNative.GetExitCodeProcess(pi.hProcess, out exitCode);
                int pid = pi.dwProcessId;
                ProcLaunchNative.CloseHandle(pi.hThread);
                ProcLaunchNative.CloseHandle(pi.hProcess);
                sw.Stop();
                var res = new Dictionary<string, object> {
                    {"ok", true}, {"exit_code", timedOut ? 124 : (int)exitCode},
                    {"stdout_b64", Convert.ToBase64String(stdoutBytes)}, {"stderr_b64", Convert.ToBase64String(stderrBytes)},
                    {"duration_ms", (int)sw.ElapsedMilliseconds}, {"timed_out", timedOut}, {"pid", pid}, {"restricted_token_applied", tokenApplied}
                };
                Console.Out.Write(new JavaScriptSerializer().Serialize(res));
                return 0;
            }
            finally
            {
                if (outW != IntPtr.Zero) ProcLaunchNative.CloseHandle(outW);
                if (errW != IntPtr.Zero) ProcLaunchNative.CloseHandle(errW);
                ProcLaunchNative.CloseHandle(outR); ProcLaunchNative.CloseHandle(errR);
                if (attrList != IntPtr.Zero) { ProcLaunchNative.DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
                if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
                if (hRestricted != IntPtr.Zero) ProcLaunchNative.CloseHandle(hRestricted);
                if (hJob != IntPtr.Zero) ProcLaunchNative.CloseHandle(hJob);
            }
        }

        static byte[] DrainPipe(IntPtr hRead)
        {
            using (var fs = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(hRead, false), FileAccess.Read))
            using (var ms = new MemoryStream()) { fs.CopyTo(ms); return ms.ToArray(); }
        }

        static IntPtr AllocEnvBlock(Dictionary<string, object> env)
        {
            var sb = new StringBuilder();
            foreach (var kv in env) sb.Append(kv.Key).Append('=').Append(Convert.ToString(kv.Value)).Append('\0');
            sb.Append('\0');
            byte[] raw = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr p = Marshal.AllocHGlobal(raw.Length);
            Marshal.Copy(raw, 0, p, raw.Length);
            return p;
        }

        static string BuildCmdLine(string exe, List<string> args)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < args.Count; i++)
            {
                string a = i == 0 ? exe : args[i];
                if (i > 0) sb.Append(' ');
                sb.Append('"');
                int bs = 0;
                foreach (char c in a)
                {
                    if (c == '\\') { bs++; }
                    else if (c == '"') { sb.Append('\\', bs * 2 + 1).Append('"'); bs = 0; }
                    else { sb.Append('\\', bs).Append(c); bs = 0; }
                }
                sb.Append('\\', bs * 2).Append('"');
            }
            return sb.ToString();
        }

        static int Fail(string msg)
        {
            Console.Out.Write(new JavaScriptSerializer().Serialize(new Dictionary<string, object> { {"ok", false}, {"error", msg} }));
            return 1;
        }
    }
}
