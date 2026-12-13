// SPDX-License-Identifier: Apache-2.0
// Vote 7 (console redesign): every file under web/ is on ConsoleHttp's explicit list with the right type, carries the
// AGPL SPDX header, and has no inline script, inline style, HTML-string DOM sink or event-handler attribute.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class ConsoleWebTests
    {
        static string WebDir()
        {
            string d = AppContext.BaseDirectory;
            for (int i = 0; i < 5 && d != null; i++)
            {
                string w = Path.Combine(d, "web");
                if (File.Exists(Path.Combine(w, "index.html"))) return w;
                d = Path.GetDirectoryName(d.TrimEnd('\\', '/'));
            }
            throw new Exception("web/ not found above " + AppContext.BaseDirectory);
        }

        [Test]
        public static void EveryWebFileIsListedTypedAndClean()
        {
            string web = WebDir();
            HashSet<string> listed = new HashSet<string>(ConsoleHttp.StaticFiles.Values);
            List<string> files = Directory.GetFiles(web, "*", SearchOption.AllDirectories)
                .Select(f => f.Substring(web.Length + 1).Replace('\\', '/')).OrderBy(f => f).ToList();
            Assert.True(files.Count >= 10, "web/ has the console files (" + files.Count + ")");
            Assert.True(files.Count <= 12, "at most about ten module files (HttpLite closes each connection)");
            foreach (string f in files)
            {
                Assert.True(listed.Contains(f), f + " is on ConsoleHttp.StaticFiles");
                Assert.True(ConsoleHttp.StaticFiles.ContainsKey("/" + f), f + " is served at its own path");
                string ext = Path.GetExtension(f);
                Assert.True(ext == ".html" || ext == ".css" || ext == ".js", f + " is html, css or js (no minified or generated files)");
                Assert.False(f.Contains(".min."), f + " is not minified");
                string ct = ConsoleHttp.ContentType(f);
                Assert.True(ext == ".js" ? ct.StartsWith("text/javascript") : ext == ".css" ? ct.StartsWith("text/css") : ct.StartsWith("text/html"), f + " has the right MIME type");
                string text = File.ReadAllText(Path.Combine(web, f));
                Assert.True(text.Split('\n').Take(3).Any(l => l.Contains("SPDX-License-Identifier: AGPL-3.0-only")), f + " starts with the AGPL SPDX header");
                Assert.False(Regex.IsMatch(text, @"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|\beval\s*\(|new Function\s*\("), f + " uses no HTML-string sink or eval");
                if (ext == ".html")
                {
                    foreach (Match m in Regex.Matches(text, @"<script\b[^>]*>"))
                        Assert.True(Regex.IsMatch(m.Value, "src=\"/js/[a-z/]+\\.js\""), f + ": every script is an external module (" + m.Value + ")");
                    Assert.False(Regex.IsMatch(text, @"<script\b[^>]*>\s*[^<\s]"), f + " has no inline script");
                    Assert.False(Regex.IsMatch(text, @"\sstyle\s*="), f + " has no style attribute");
                    Assert.False(Regex.IsMatch(text, @"<style\b"), f + " has no style element");
                    Assert.False(Regex.IsMatch(text, @"\son[a-z]+\s*=", RegexOptions.IgnoreCase), f + " has no on* handler attribute");
                    foreach (Match m in Regex.Matches(text, "(?:href|src)=\"([^\"]+)\""))
                        Assert.True(ConsoleHttp.StaticFiles.ContainsKey(m.Groups[1].Value) || m.Groups[1].Value == "/source", f + " only references listed files or /source (" + m.Groups[1].Value + ")");
                }
                if (ext == ".js")
                {
                    Assert.False(Regex.IsMatch(text, @"\.style\.|setAttribute\(\s*""style"""), f + " sets no inline style");
                    Assert.False(Regex.IsMatch(text, @"https?://(?!www\.w3\.org/2000/svg)"), f + " references no other origin");
                    foreach (Match m in Regex.Matches(text, "^import [^\n]* from \"([^\"]+)\";", RegexOptions.Multiline))
                    {
                        string target = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Path.Combine(web, f)), m.Groups[1].Value));
                        string rel = target.Substring(Path.GetFullPath(web).Length).Replace('\\', '/');
                        Assert.True(ConsoleHttp.StaticFiles.ContainsKey(rel), f + " imports a listed module (" + rel + ")");
                    }
                }
            }
            Assert.True(ConsoleHttp.StaticFiles.Values.All(v => files.Contains(v)), "every listed file exists");
        }
    }
}
