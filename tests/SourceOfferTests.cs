// SPDX-License-Identifier: Apache-2.0
// Vote 8: the AGPL-3.0 section 13 source offer. /source serves the bundled archive byte for byte (gzip, never re-encoded),
// /source.json describes it, a sourceUrl redirects without taking anything from the request, sourceServe=false removes it,
// an archive for another version is never offered, and a dev build says plainly that it has none.
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class SourceOfferTests
    {
        static KeywayServer Start(string dir, string url, bool serve)
        {
            string data = TestDir.New("srcsrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0";
            cfg.MonitorSeconds = 3600; cfg.FenceAfterSeconds = 0; cfg.SourceUrl = url; cfg.SourceServe = serve;
            KeywayServer.Init(data, cfg);
            KeywayServer s = new KeywayServer(data);
            s.SourceDir = dir;
            s.Start();
            return s;
        }

        static HttpResponseMessage Get(int port, string path)
        {
            HttpClientHandler h = new HttpClientHandler(); h.AllowAutoRedirect = false; h.AutomaticDecompression = DecompressionMethods.None;
            using (HttpClient c = new HttpClient(h))
            {
                c.Timeout = TimeSpan.FromSeconds(10);
                HttpResponseMessage r = c.GetAsync("http://127.0.0.1:" + port + path).Result;
                r.Content.LoadIntoBufferAsync().Wait();
                return r;
            }
        }

        static JsonObject Json(HttpResponseMessage r) { return (JsonObject)JsonNode.Parse(r.Content.ReadAsStringAsync().Result); }

        [Test]
        public static void BundledArchiveIsServedExactlyOnBothListeners()
        {
            string dir = TestDir.New("srcdir");
            byte[] gz = new byte[150000];
            new Random(8).NextBytes(gz); gz[0] = 0x1f; gz[1] = 0x8b;   // bytes that are not valid UTF-8, past several 64 KB writes
            File.WriteAllBytes(Path.Combine(dir, "keyway-" + KeywayServer.Version + "-source.tar.gz"), gz);
            File.WriteAllText(Path.Combine(dir, "keyway-" + KeywayServer.Version + "-source.json"), "{\"commit\":\"0123456789abcdef0123\",\"dirty\":true}");
            string sha = Bin.Hex(SHA256.HashData(gz));
            KeywayServer s = Start(dir, null, true);
            try
            {
                foreach (int port in new int[] { s.ConsolePort, s.ApiPort })
                {
                    HttpResponseMessage r = Get(port, "/source");
                    Assert.Equal(200, (int)r.StatusCode, "GET /source on port " + port);
                    Assert.True(r.Content.ReadAsByteArrayAsync().Result.SequenceEqual(gz), "the archive arrives byte for byte");
                    Assert.Equal("application/gzip", r.Content.Headers.ContentType.MediaType, "gzip type");
                    Assert.Equal("\"" + sha + "\"", r.Headers.ETag.Tag, "ETag is the sha256");
                    Assert.True(r.Content.Headers.ContentDisposition.ToString().Contains("keyway-" + KeywayServer.Version + "-source.tar.gz"), "download name");
                    JsonObject j = Json(Get(port, "/source.json"));
                    Assert.Equal(sha, (string)j["sha256"], "/source.json has the same sha256");
                    Assert.Equal("AGPL-3.0-only", (string)j["license"], "license");
                    Assert.Equal("0123456789abcdef0123", (string)j["commit"], "commit from the manifest");
                    Assert.True((bool)j["dirty"] && (bool)j["available"] && !(bool)j["redirect"], "dirty, available, no redirect");
                }
                JsonObject st = (JsonObject)s.AdminRpc("default", "test", false, "status", new JsonObject());
                Assert.Equal(sha, (string)st["source"]["sha256"], "the console's status shows the offer");
                JsonObject oa = Json(Get(s.ApiPort, "/openapi.json"));
                Assert.Equal("AGPL-3.0-only", (string)oa["info"]["license"]["name"], "openapi licence");
                Assert.True(((string)oa["info"]["license"]["url"]).StartsWith("https://"), "openapi licence URL is absolute");
                Assert.Equal("/source", (string)oa["info"]["x-source"], "openapi says where the source is");
                HttpResponseMessage page = Get(s.ApiPort, "/b/nosuchorg/app/");
                Assert.True(page.Content.ReadAsStringAsync().Result.Contains("<a href=\"/source\">"), "Keyway's own /b/ pages carry the offer");
                using (HttpClient c = new HttpClient())
                {
                    HttpRequestMessage m = new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:" + s.ApiPort + "/source");
                    m.Headers.TryAddWithoutValidation("If-None-Match", "\"" + sha + "\"");
                    HttpResponseMessage nm = c.SendAsync(m).Result;
                    Assert.Equal(304, (int)nm.StatusCode, "If-None-Match with the sha256: 304, nothing sent again");
                }
                int limited = 0;
                for (int i = 0; i < 25; i++) if ((int)Get(s.ConsolePort, "/source").StatusCode == 429) limited++;
                Assert.True(limited > 0, "downloads are limited per address");
            }
            finally { s.Dispose(); }
        }

        /// Vote 8b (P4): package.sh names the archive with the client's version and the server looks for its own; they must agree.
        [Test]
        public static void ServerAndClientVersionsAgree()
        {
            Assert.Equal(Keyway.Node.NodeHome.Version, KeywayServer.Version, "NodeHome.Version (package.sh) == KeywayServer.Version (/source)");
        }

        [Test]
        public static void DevBuildOtherVersionUrlAndOffSwitch()
        {
            KeywayServer dev = Start(TestDir.New("srcnone"), null, true);
            try
            {
                HttpResponseMessage r = Get(dev.ConsolePort, "/source");
                Assert.Equal(404, (int)r.StatusCode, "no archive: 404");
                Assert.True(r.Content.ReadAsStringAsync().Result.Contains("no bundled source archive"), "says why in a sentence");
                JsonObject j = Json(Get(dev.ConsolePort, "/source.json"));
                Assert.True(!(bool)j["available"] && j["sha256"] == null, "no checksum is invented");
                string pg = Get(dev.ApiPort, "/b/nosuchorg/app/").Content.ReadAsStringAsync().Result;
                Assert.True(pg.Contains("no bundled source archive") && !pg.Contains("href=\"/source\""), "no archive: the page says why instead of linking to a 404");
            }
            finally { dev.Dispose(); }

            string other = TestDir.New("srcold");
            File.WriteAllBytes(Path.Combine(other, "keyway-0.0.1-source.tar.gz"), new byte[] { 0x1f, 0x8b, 1 });
            KeywayServer old = Start(other, null, true);
            try
            {
                HttpResponseMessage r = Get(old.ConsolePort, "/source");
                Assert.Equal(404, (int)r.StatusCode, "an archive for another version is not offered");
                Assert.True(r.Content.ReadAsStringAsync().Result.Contains("another version"), "and the reason names it");
            }
            finally { old.Dispose(); }

            KeywayServer moved = Start(TestDir.New("srcurl"), "https://src.example.org/keyway.tar.gz", true);
            try
            {
                HttpResponseMessage r = Get(moved.ApiPort, "/source?next=https://evil.example/");
                Assert.Equal(302, (int)r.StatusCode, "sourceUrl: redirect");
                Assert.Equal("https://src.example.org/keyway.tar.gz", r.Headers.Location.ToString(), "to the configured URL only, nothing from the request");
                JsonObject j = Json(Get(moved.ApiPort, "/source.json"));
                Assert.True((bool)j["redirect"] && j["sha256"] == null, "says it redirects and describes no bundled file");
            }
            finally { moved.Dispose(); }

            KeywayServer off = Start(TestDir.New("srcoff"), null, false);
            try
            {
                Assert.Equal(404, (int)Get(off.ConsolePort, "/source").StatusCode, "sourceServe=false: no /source");
                Assert.Equal(404, (int)Get(off.ConsolePort, "/source.json").StatusCode, "and no /source.json");
                Assert.True(((JsonObject)off.AdminRpc("default", "test", false, "status", new JsonObject()))["source"] == null, "status has no offer");
                Assert.False(Get(off.ApiPort, "/b/nosuchorg/app/").Content.ReadAsStringAsync().Result.Contains("/source"), "pages drop the link");
            }
            finally { off.Dispose(); }

            Assert.Throws<UserFacingException>(delegate { KeywayServer.CheckSourceUrl("http://plain.example/x"); }, "http is refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.CheckSourceUrl("https://u:p@host.example/x"); }, "user info is refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.CheckSourceUrl("/source"); }, "relative is refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.CheckSourceUrl("https://host.example/x\r\nSet-Cookie: a=b"); }, "header injection is refused");
            KeywayServer.CheckSourceUrl("https://host.example/keyway-src.tar.gz");
        }
    }
}
