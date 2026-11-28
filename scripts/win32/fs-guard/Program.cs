using System;

namespace UaosFsGuard
{
    internal static class Program
    {
        public static int Main(string[] args)
        {
            try
            {
                if (args.Length < 2)
                {
                    Console.WriteLine("{\"ok\":false,\"error_code\":\"INVALID_ARGS\",\"message\":\"Usage: uaos-fs-guard.exe <op> <args...>\"}");
                    return 2;
                }
                string op = args[0];
                string json;
                if (op == "inspect")
                {
                    json = FsInspector.Inspect(args[1]);
                }
                else if (op == "create-new" && args.Length >= 3)
                {
                    json = FsSwapExecutor.CreateNew(args[1], args[2]);
                }
                else if (op == "replace" && args.Length >= 3)
                {
                    json = FsSwapExecutor.ReplaceOrMove(args[2], args[1], true, "replace");
                }
                else if (op == "move" && args.Length >= 4)
                {
                    bool replace = args[3] == "REPLACE_EXISTING";
                    json = FsSwapExecutor.ReplaceOrMove(args[1], args[2], replace, "move");
                }
                else if (op == "archive" && args.Length >= 4)
                {
                    bool ro = args[3] == "1";
                    json = FsSwapExecutor.ArchiveNonOverwriting(args[1], args[2], ro);
                }
                else
                {
                    Console.WriteLine("{\"ok\":false,\"error_code\":\"UNSUPPORTED_OP\",\"message\":\"Unsupported operation\"}");
                    return 2;
                }
                Console.WriteLine(json);
                return json.Contains("\"ok\":true") ? 0 : 1;
            }
            catch (Exception ex)
            {
                string msg = (ex.Message ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", " ").Replace("\n", " ");
                Console.WriteLine("{\"ok\":false,\"error_code\":\"UNHANDLED_EXCEPTION\",\"message\":\"" + msg + "\"}");
                return 1;
            }
        }
    }
}
