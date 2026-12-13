// SPDX-License-Identifier: Apache-2.0
// keyway-agent: server-management agent (inventory, health checks, drift, allow-listed runbooks).
using System;
using Keyway.Core;
using Keyway.Node;

static class Program
{
    const string Usage = @"keyway-agent (EXPERIMENTAL, UNAUDITED)

  enroll --server HOST:PORT --token TOKEN [--name NAME]
  run [--verbose]
  check                          print what the agent would report, without connecting
Options: --home DIR (default ~/.keyway-agent or KEYWAY_HOME), --machine (system folder, for services).
Checks, watched files and runbooks: HOME/agent.json" + NodeCli.ServiceHelp;

    static int Main(string[] argv)
    {
        return Cli.Run(delegate
        {
            Args a = new Args(argv);
            if (a.Has("verbose")) Log.Verbose = true;
            string home = NodeCli.Home(a, "keyway-agent", NodeHome.DefaultDir("keyway-agent"));
            switch (a[0])
            {
                case "enroll":
                    NodeCli.PrepareMachineHome(a, home);
                    using (NodeHome h = NodeHome.Enroll(home, a.Need("server", "--server 127.0.0.1:7443"), a.Need("token", "--token kwe1...."), "agent", a.Get("name", Environment.MachineName.ToLowerInvariant())))
                        Console.WriteLine("Agent enrolled (" + h.Key.Public.Fingerprint + "). Configure " + System.IO.Path.Combine(home, "agent.json") + ", then: keyway-agent run");
                    return 0;
                case "run":
                    {
                        NodeHome h = NodeHome.Open(home);
                        Agent ag = new Agent(h);
                        ag.OnRevoked = delegate { NodeCli.SignalRevoked(home, "agent " + h.Cfg["name"]); };
                        return NodeCli.RunLoop("keyway-agent", a, home, ag.Start, ag.Dispose);
                    }
                case "service":
                    // Not hardened: the agent inspects disks and runs the runbooks you allow-listed, as the system account.
                    return NodeCli.ServiceCmd("keyway-agent", "Keyway server agent", a, home, "run", false);
                case "check":
                    {
                        Agent ag = new Agent(NodeHome.Open(home));
                        Cli.Print(ag.Report());
                        return 0;
                    }
                default:
                    Console.WriteLine(Usage);
                    return a[0] == null || a[0] == "help" ? 0 : 1;
            }
        });
    }
}
