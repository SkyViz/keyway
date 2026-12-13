// SPDX-License-Identifier: Apache-2.0
// Minimal Windows service host over the Service Control Manager API (advapi32), so keyway-server, -connector and
// -agent run at boot with nobody signed in, without extra packages. Used by `run --service` on Windows.
using System;
using System.Runtime.InteropServices;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public static class WinService
    {
        const int SERVICE_WIN32_OWN_PROCESS = 0x10;
        const int START_PENDING = 2, RUNNING = 4, STOP_PENDING = 3, STOPPED = 1;
        const int CONTROL_STOP = 1, CONTROL_INTERROGATE = 4, CONTROL_SHUTDOWN = 5, CONTROL_PRESHUTDOWN = 0xF;
        const int ACCEPT_STOP = 1, ACCEPT_SHUTDOWN = 4, ACCEPT_PRESHUTDOWN = 0x100;

        [StructLayout(LayoutKind.Sequential)]
        struct SERVICE_STATUS
        {
            public int dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SERVICE_TABLE_ENTRY { public string lpServiceName; public ServiceMainFn lpServiceProc; }

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
        delegate void ServiceMainFn(int argc, IntPtr argv);

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        delegate int HandlerFn(int control, int eventType, IntPtr eventData, IntPtr context);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool StartServiceCtrlDispatcherW(SERVICE_TABLE_ENTRY[] table);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr RegisterServiceCtrlHandlerExW(string name, HandlerFn handler, IntPtr context);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetServiceStatus(IntPtr handle, ref SERVICE_STATUS status);

        // Kept in static fields so the garbage collector never frees the callbacks while Windows holds them.
        static ServiceMainFn mainFn;
        static HandlerFn handlerFn;
        static IntPtr handle;
        static SERVICE_STATUS status;
        static Action onStart, onStop;
        static string serviceName;
        static readonly ManualResetEvent stopped = new ManualResetEvent(false);
        public static bool Active { get; private set; }

        /// Stops the service from inside (e.g. the device was revoked). It reports STOPPED with exit code 0, so the SCM's
        /// restart-on-failure actions do not bring a revoked node back.
        public static void RequestStop()
        {
            ThreadPool.QueueUserWorkItem(delegate { try { onStop(); } catch (Exception) { } stopped.Set(); });
        }

        /// Runs as a Windows service until the SCM stops it. start must return once the work is running in the background.
        public static int Run(string name, Action start, Action stop)
        {
            serviceName = name; onStart = start; onStop = stop;
            mainFn = ServiceMain; handlerFn = Handler;
            SERVICE_TABLE_ENTRY[] table = new SERVICE_TABLE_ENTRY[2];
            table[0].lpServiceName = name; table[0].lpServiceProc = mainFn;
            if (!StartServiceCtrlDispatcherW(table))
                throw new UserFacingException("`--service` only works when Windows starts the program as a service (error " + Marshal.GetLastWin32Error() + ").",
                    "Install it with `service install`, or leave out --service to run in this window.");
            return 0;
        }

        static void Set(int state, int waitHint)
        {
            status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            status.dwCurrentState = state;
            status.dwControlsAccepted = state == RUNNING ? ACCEPT_STOP | ACCEPT_SHUTDOWN | ACCEPT_PRESHUTDOWN : 0;
            status.dwWaitHint = waitHint;
            status.dwCheckPoint = state == RUNNING || state == STOPPED ? 0 : status.dwCheckPoint + 1;
            SetServiceStatus(handle, ref status);
        }

        static void ServiceMain(int argc, IntPtr argv)
        {
            handle = RegisterServiceCtrlHandlerExW(serviceName, handlerFn, IntPtr.Zero);
            Active = true;
            Set(START_PENDING, 30000);
            try { onStart(); }
            catch (Exception e)
            {
                Log.Info("service start failed: " + e.Message);
                status.dwWin32ExitCode = 1064;   // ERROR_EXCEPTION_IN_SERVICE
                Set(STOPPED, 0);
                return;
            }
            Set(RUNNING, 0);
            stopped.WaitOne();
            Set(STOPPED, 0);
        }

        static int Handler(int control, int eventType, IntPtr data, IntPtr ctx)
        {
            if (control == CONTROL_STOP || control == CONTROL_SHUTDOWN || control == CONTROL_PRESHUTDOWN)
            {
                Set(STOP_PENDING, 20000);
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { onStop(); } catch (Exception) { }
                    stopped.Set();
                });
                return 0;
            }
            if (control == CONTROL_INTERROGATE) return 0;
            return 120;   // ERROR_CALL_NOT_IMPLEMENTED
        }
    }
}
