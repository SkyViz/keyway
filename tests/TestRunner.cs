// SPDX-License-Identifier: Apache-2.0
// Minimal in-repo test runner (no NuGet): runs every public static void method marked [Test].
// Usage: dotnet bin/keyway-tests.dll [name-filter]
using System;
using System.Diagnostics;
using System.Linq;
using System.Reflection;

namespace Keyway.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class TestAttribute : Attribute { }

    public static class Assert
    {
        public static void True(bool c, string what) { if (!c) throw new Exception("expected true: " + what); }
        public static void False(bool c, string what) { if (c) throw new Exception("expected false: " + what); }
        public static void Equal(object a, object b, string what)
        {
            if (!object.Equals(a, b)) throw new Exception(what + ": expected <" + a + "> got <" + b + ">");
        }
        public static T Throws<T>(Action a, string what) where T : Exception
        {
            try { a(); }
            catch (T e) { return e; }
            catch (Exception e) { throw new Exception(what + ": expected " + typeof(T).Name + ", got " + e.GetType().Name + ": " + e.Message); }
            throw new Exception(what + ": expected " + typeof(T).Name + ", nothing thrown");
        }
    }

    public static class Program
    {
        public static int Main(string[] args)
        {
            string filter = args.Length > 0 ? args[0] : null;
            var tests = typeof(Program).Assembly.GetTypes()
                .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static))
                .Where(m => m.GetCustomAttributes(typeof(TestAttribute), false).Length > 0)
                .Where(m => filter == null || (m.DeclaringType.Name + "." + m.Name).IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                .OrderBy(m => m.DeclaringType.Name).ThenBy(m => m.Name).ToList();
            Console.WriteLine("crypto provider: " + (Keyway.Core.Pq.Provider == null ? "none" : Keyway.Core.Pq.Provider.Name) + ", OS: " + System.Runtime.InteropServices.RuntimeInformation.OSDescription);
            int pass = 0, fail = 0;
            foreach (MethodInfo m in tests)
            {
                string name = m.DeclaringType.Name + "." + m.Name;
                Stopwatch sw = Stopwatch.StartNew();
                Exception err = null;
                MethodInfo mi = m;
                System.Threading.Thread t = new System.Threading.Thread(delegate ()
                {
                    try { mi.Invoke(null, null); }
                    catch (TargetInvocationException e) { err = e.InnerException; }
                    catch (Exception e) { err = e; }
                });
                t.IsBackground = true;
                t.Start();
                if (!t.Join(120000)) err = new TimeoutException("test did not finish within 120 s");
                if (err == null)
                {
                    pass++;
                    Console.WriteLine("PASS " + name + " (" + sw.ElapsedMilliseconds + " ms)");
                }
                else
                {
                    fail++;
                    Console.WriteLine("FAIL " + name + ": " + err.Message);
                    Console.WriteLine("     " + (err.StackTrace ?? "").Split('\n').FirstOrDefault());
                }
            }
            Console.WriteLine("---- " + pass + " passed, " + fail + " failed, " + tests.Count + " total");
            return fail == 0 ? 0 : 1;
        }
    }
}
