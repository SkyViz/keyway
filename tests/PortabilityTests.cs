// SPDX-License-Identifier: Apache-2.0
// Cross-OS pieces that can be checked on any machine: service definitions for every init system, OS detection,
// private file creation, and option parsing.
using System;
using System.IO;
using System.Xml.Linq;
using Keyway.Core;
using Keyway.Node;

namespace Keyway.Tests
{
    public static class PortabilityTests
    {
        static ServiceSpec Spec()
        {
            ServiceSpec s = new ServiceSpec();
            s.Name = "keyway-connector"; s.Description = "Keyway connector";
            s.Command = "/opt/keyway/keyway-connector"; s.Args = "run --allow 10.0.0.5:3389 --home /var/lib/keyway/connector --machine";
            s.Home = "/var/lib/keyway/connector";
            return s;
        }

        [Test]
        public static void ServiceDefinitionsForEveryInitSystem()
        {
            foreach (string init in new string[] { "systemd", "openrc", "launchd", "freebsd", "openbsd", "netbsd", "windows" })
            {
                string t = Service.Render(init, Spec());
                Assert.True(t.Contains("keyway-connector") && t.Contains("10.0.0.5:3389"), init + " definition carries the command and its options");
                Assert.True(Service.EnableCommands(init, Spec()) != null && Service.StatusCommand(init, Spec()) != null, init + " has enable and status commands");
            }
            string sd = Service.Render("systemd", Spec());
            Assert.True(sd.Contains("ExecStart=/opt/keyway/keyway-connector run --allow 10.0.0.5:3389 --home /var/lib/keyway/connector --machine"), "systemd ExecStart");
            Assert.True(sd.Contains("Restart=always") && sd.Contains("WantedBy=multi-user.target") && sd.Contains("ReadWritePaths=/var/lib/keyway/connector"), "systemd restarts, starts at boot, writes only its folder");
            XDocument plist = XDocument.Parse(Service.Render("launchd", Spec()));
            Assert.True(plist.ToString().Contains("<key>RunAtLoad</key>"), "launchd plist is well-formed XML and runs at boot");
            Assert.True(Service.Render("freebsd", Spec()).Contains("keyway_connector_enable"), "rc.d uses an underscore name");
            Assert.True(Service.Render("windows", Spec()).Contains("--service") && Service.Render("windows", Spec()).Contains("delayed-auto"), "Windows service starts at boot under the SCM");
        }

        [Test]
        public static void PathsWithSpacesAreQuotedForEachInit()
        {
            ServiceSpec s = Spec();
            s.Command = "\"/Applications/Key Way/keyway-connector\""; s.Args = "run --home \"/Library/Application Support/Keyway/connector\"";
            string sd = Service.Render("systemd", s);
            Assert.True(sd.Contains("'/Applications/Key Way/keyway-connector'") && sd.Contains("'/Library/Application Support/Keyway/connector'"), "systemd quotes paths with spaces");
            Assert.True(Service.Render("launchd", s).Contains("<string>/Library/Application Support/Keyway/connector</string>"), "launchd keeps each argument whole");
        }

        [Test]
        public static void OsFamilyAndMachineDir()
        {
            string f = Os.Family;
            Assert.True(new string[] { "windows", "macos", "linux", "freebsd", "openbsd", "netbsd", "illumos", "unix" }.Length > 0 && f.Length > 0, "family " + f);
            string d = Os.MachineDir("keyway-connector");
            Assert.True(d.EndsWith("connector"), "machine dir " + d);
            if (OperatingSystem.IsWindows()) Assert.True(d.Contains("Keyway"), "ProgramData\\Keyway on Windows");
        }

        [Test]
        public static void PrivateFilesArePrivateFromCreation()
        {
            string dir = TestDir.New("priv");
            string p = Path.Combine(dir, "sub", "secret.json");
            Files.WriteAtomicText(p, "{}");
            Assert.Equal("{}", File.ReadAllText(p), "written");
            if (!OperatingSystem.IsWindows())
            {
                Assert.True(File.GetUnixFileMode(p) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "file is 0600");
                Assert.True(File.GetUnixFileMode(Path.GetDirectoryName(p)) == (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute), "folder is 0700");
            }
        }

        [Test]
        public static void SwitchesNeverSwallowTheCommand()
        {
            Args a = new Args(new string[] { "--machine", "enroll", "--server", "h:1" });
            Assert.Equal("enroll", a[0], "command kept after a switch");
            Assert.True(a.Has("machine"), "switch set");
            Assert.Equal("h:1", a.Get("server"), "valued option still takes its value");
        }
    }
}

namespace Keyway.Tests
{
    public static class AgentlessTests
    {
        const string Linux = "@@os\nLinux\n@@release\n6.8.0-90-generic\n@@arch\nx86_64\n@@host\nubuntu-server\n@@uptime\n 10:01:02 up 3 days,  2:11,  1 user,  load average: 0.00, 0.01, 0.00\n@@df\nFilesystem     1024-blocks    Used Available Capacity Mounted on\ntmpfs               802304    1100    801204       1% /run\n/dev/mapper/ubuntu--vg-ubuntu--lv 30297152 9123456 19607316 32% /\n/dev/sda2          1992552  190000   1681312      11% /boot\n@@end\n";
        const string Aix = "@@os\nAIX\n@@release\n3\n@@arch\n00C8F2A54C00\n@@host\naix72\n@@uptime\n  09:12AM   up 41 days,  20:02,  2 users,  load average: 1.20, 1.10, 1.05\n@@df\nFilesystem    1024-blocks      Used Available Capacity Mounted on\n/dev/hd4          2097152    1990000    107152      95% /\n/dev/hd2          6291456    3000000   3291456      48% /usr\n@@end\n";
        const string Solaris = "@@os\nSunOS\n@@release\n5.11\n@@arch\ni86pc\n@@host\nsol11\n@@uptime\n 10:00am  up 12 day(s),  3:04,  1 user,  load average: 0.01, 0.02, 0.02\n@@df\nFilesystem            1024-blocks        Used   Available Capacity  Mounted on\nrpool/ROOT/solaris\n                         40000000    10000000    30000000    25%    /\n@@end\n";

        [Test]
        public static void ParsesLinuxAixAndSolaris()
        {
            System.Text.Json.Nodes.JsonObject l = RemoteProbe.Parse(Linux, 10);
            Assert.Equal("linux", (string)l["osFamily"], "linux family");
            Assert.True((bool)l["ok"], "linux healthy");
            Assert.Equal(2, ((System.Text.Json.Nodes.JsonArray)l["disks"]).Count, "pseudo filesystems (/run) skipped, / and /boot kept");

            System.Text.Json.Nodes.JsonObject a = RemoteProbe.Parse(Aix, 10);
            Assert.Equal("aix", (string)a["osFamily"], "aix family");
            Assert.False((bool)a["ok"], "AIX / at 5% free is below the 10% threshold");
            Assert.True(((string)a["error"]).Contains("/ 5% free"), "says which filesystem: " + a["error"]);

            System.Text.Json.Nodes.JsonObject s = RemoteProbe.Parse(Solaris, 10);
            Assert.Equal("sunos", (string)s["osFamily"], "solaris family");
            Assert.Equal(1, ((System.Text.Json.Nodes.JsonArray)s["disks"]).Count, "wrapped long device name joined");
            Assert.False((bool)RemoteProbe.Parse("@@os\nLinux\n", 0)["ok"], "cut-off output is a failure");
        }

        [Test]
        public static void SshIsStrictAndCannotBeTurnedIntoOptions()
        {
            RemoteHost h = new RemoteHost(); h.Name = "aix"; h.Ssh = "ops@aix72"; h.Port = 2222; h.IdentityFile = "k";
            string all = string.Join(" ", RemoteProbe.SshArgs(h));
            Assert.True(all.Contains("StrictHostKeyChecking=yes") && all.Contains("BatchMode=yes") && all.Contains("-- ops@aix72"), "strict host keys, no prompts, target after --");
            h.Ssh = "-oProxyCommand=evil";
            bool threw = false;
            try { RemoteProbe.SshArgs(h); } catch (UserFacingException) { threw = true; }
            Assert.True(threw, "a target that looks like an option is refused");
        }
    }
}
