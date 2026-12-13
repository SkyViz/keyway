// SPDX-License-Identifier: Apache-2.0
// Tiny argument parser and error printer shared by the command-line programs.
using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Keyway.Core
{
    public sealed class Args
    {
        public readonly List<string> Pos = new List<string>();
        readonly Dictionary<string, string> flags = new Dictionary<string, string>();
        public readonly List<string> Rest = new List<string>();

        public Args(string[] a)
        {
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i] == "--") { for (int j = i + 1; j < a.Length; j++) Rest.Add(a[j]); break; }
                if (a[i].StartsWith("--"))
                {
                    string k = a[i].Substring(2), v = "true";
                    int eq = k.IndexOf('=');
                    if (eq > 0) { v = k.Substring(eq + 1); k = k.Substring(0, eq); }
                    else if (!Switches.Contains(k) && i + 1 < a.Length && !a[i + 1].StartsWith("--")) v = a[++i];
                    flags[k] = v;
                }
                else Pos.Add(a[i]);
            }
        }

        /// Options that never take a value, so `--machine enroll` keeps "enroll" as the command.
        public static readonly System.Collections.Generic.HashSet<string> Switches = new System.Collections.Generic.HashSet<string> { "machine", "service", "verbose", "https", "offline", "no-local-auth", "ws-public", "standby", "allow-writes", "allow-connect", "api-insecure-http", "use-root-key", "ephemeral", "reusable", "allow-user-tags", "api-public", "sso", "guest", "dns", "exit", "accept", "public", "json", "yes", "no-browser", "ha" };

        public string this[int i] { get { return i < Pos.Count ? Pos[i] : null; } }
        public string Get(string k, string def) { string v; return flags.TryGetValue(k, out v) ? v : def; }
        public string Get(string k) { return Get(k, null); }
        public bool Has(string k) { return flags.ContainsKey(k); }
        public int Int(string k, int def) { int v; return int.TryParse(Get(k), out v) ? v : def; }
        public string Need(string k, string example)
        {
            string v = Get(k);
            if (string.IsNullOrEmpty(v) || v == "true") throw new UserFacingException("Missing --" + k + ".", "Example: " + example);
            return v;
        }
    }

    public static class Cli
    {
        static readonly JsonSerializerOptions Pretty = new JsonSerializerOptions { WriteIndented = true };

        public static void Print(JsonNode n) { Console.WriteLine(n == null ? "null" : n.ToJsonString(Pretty)); }

        /// Runs a command body and turns errors into a short message + hint and an exit code.
        public static int Run(Func<int> body)
        {
            try { return body(); }
            catch (UserFacingException e)
            {
                Console.Error.WriteLine("error: " + e.Message);
                if (!string.IsNullOrEmpty(e.Hint)) Console.Error.WriteLine("  hint: " + e.Hint);
                return 1;
            }
            catch (ProtocolException e) { Console.Error.WriteLine("error: protocol: " + e.Message); return 2; }
            catch (System.Net.Sockets.SocketException e) { Console.Error.WriteLine("error: network: " + e.Message + "\n  hint: is the server running and the address right?"); return 3; }
            catch (AggregateException e)
            {
                Console.Error.WriteLine("error: " + e.GetBaseException().Message + "\n  hint: is the server running and the address right?");
                return 3;
            }
            catch (System.IO.FileNotFoundException e) { Console.Error.WriteLine("error: file not found: " + (e.FileName ?? e.Message)); return 1; }
            catch (System.IO.DirectoryNotFoundException e) { Console.Error.WriteLine("error: folder not found: " + e.Message); return 1; }
            catch (UnauthorizedAccessException e) { Console.Error.WriteLine("error: access denied: " + e.Message); return 1; }
            catch (System.IO.IOException e) { Console.Error.WriteLine("error: connection: " + e.Message); return 3; }
            catch (ArgumentException e)
            {
                // found on Linux: `policy set ""` aborted the process (core dump) instead of saying what was wrong
                Console.Error.WriteLine("error: " + e.Message + "\n  hint: check the command's arguments (`--help`)");
                return 1;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("internal error: " + e.GetType().Name + ": " + e.Message + "\n  hint: this is a bug; please report it with --verbose output");
                if (Log.Verbose) Console.Error.WriteLine(e);
                return 70;
            }
        }

        public static void WaitForever() { WaitForever(null); }

        /// Waits for Ctrl+C (or SIGINT), or until also (if given) is set.
        public static void WaitForever(System.Threading.WaitHandle also)
        {
            System.Threading.ManualResetEvent quit = new System.Threading.ManualResetEvent(false);
            Console.CancelKeyPress += delegate (object s, ConsoleCancelEventArgs e) { e.Cancel = true; quit.Set(); };
            if (also == null) quit.WaitOne();
            else System.Threading.WaitHandle.WaitAny(new System.Threading.WaitHandle[] { quit, also });
        }
    }
}
