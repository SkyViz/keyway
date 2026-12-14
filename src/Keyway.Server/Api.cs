// SPDX-License-Identifier: AGPL-3.0-only
// The API listener: OIDC callback (A7), SCIM (A8) and the REST API (A17). Off unless ServerConfig.ApiListen is set;
// loopback only unless ApiPublic; HTTPS when ApiCert (PFX) is given; every connection passes an AcceptGate (C2).
// D5 exception: this listener speaks HTTP/TLS (classical), because IdPs and SCIM clients require it. It never carries
// Keyway session traffic; that stays on KWP/1 (post-quantum hybrid, experimental, unaudited).
using System;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        HttpLite api;
        public readonly AcceptGate ApiGate = new AcceptGate("api", GateSettings.FromEnvironment());
        public int ApiPort { get { return api == null ? 0 : api.Port; } }

        void StartApi()
        {
            if (string.IsNullOrEmpty(Cfg.ApiListen)) return;
            X509Certificate2 cert = null;
            if (!string.IsNullOrEmpty(Cfg.ApiCert))
            {
                string pw = Cfg.ApiCertPasswordEnv == null ? null : Environment.GetEnvironmentVariable(Cfg.ApiCertPasswordEnv);
                cert = X509CertificateLoader.LoadPkcs12FromFile(Cfg.ApiCert, pw);
                if (!cert.HasPrivateKey) throw new UserFacingException("The API certificate " + Cfg.ApiCert + " has no private key.", "Export it as a .pfx with its key.");
            }
            if (cert == null && Cfg.ApiPublic && !Cfg.ApiInsecureHttp)
                throw new UserFacingException("Refusing a public API over plain HTTP: API keys, SCIM tokens and sign-in codes would cross the network in clear.",
                    "Add --api-cert FILE.pfx, or terminate TLS in a proxy on this machine and keep the API on 127.0.0.1. Only if you must: --api-insecure-http.");
            try { api = new HttpLite(Cfg.ApiListen, ApiHandle, Cfg.ApiPublic, ApiGate, cert); }
            catch (UserFacingException) { throw new UserFacingException("Refusing to serve the API on " + Cfg.ApiListen + ".", "It listens on 127.0.0.1 unless you add --api-public (and you should add --api-cert for HTTPS)."); }
            Log.Info("API listener " + (cert != null ? "https" : "http") + "://" + Cfg.ApiListen.Split(':')[0] + ":" + api.Port + "/ (OIDC callback, SCIM, REST)" +
                     (cert == null && Cfg.ApiPublic ? "  WARNING: --api-insecure-http: plain HTTP on a public address" : ""));
        }

        WsBridge ws;
        public int WsPort { get { return ws == null ? 0 : ws.Port; } }

        static IPEndPoint Local(string listen, int port)
        {
            string h; int p; Wire.SplitHostPort(listen, out h, out p);
            IPAddress ip = h == "localhost" ? IPAddress.Loopback : IPAddress.Parse(h);
            if (ip.Equals(IPAddress.Any)) ip = IPAddress.Loopback;
            if (ip.Equals(IPAddress.IPv6Any)) ip = IPAddress.IPv6Loopback;
            return new IPEndPoint(ip, port);
        }

        void StartWs()
        {
            if (string.IsNullOrEmpty(Cfg.WsListen)) return;
            X509Certificate2 cert = null;
            if (!string.IsNullOrEmpty(Cfg.WsCert)) cert = X509CertificateLoader.LoadPkcs12FromFile(Cfg.WsCert, Cfg.WsCertPasswordEnv == null ? null : Environment.GetEnvironmentVariable(Cfg.WsCertPasswordEnv));
            IPEndPoint control = Local(Cfg.Listen, ControlPort), relay = Relay == null ? null : Local(Cfg.RelayListen, RelayPort);
            ws = new WsBridge(Cfg.WsListen, Cfg.WsPublic, cert, delegate (string path) { return path == "/control" ? control : path == "/relay" ? relay : null; });
            Log.Info("WebSocket front door " + (cert != null ? "wss" : "ws") + "://" + Cfg.WsListen.Split(':')[0] + ":" + ws.Port + "/control and /relay");
        }

        HttpResp ApiHandle(HttpReq req)
        {
            try
            {
                if (req.Method == "GET" && req.Path == "/health") return HttpResp.Json(200, "{\"ok\":true}");
                HttpResp src = SourceHttp(req);   // vote 8: the AGPL-3.0 source offer, also to API and browser-access users
                if (src != null) return src;
                if (req.Method == "GET" && req.Path == "/oidc/callback") return OidcCallback(req);
                if (req.Path.StartsWith("/scim/v2/"))
                {
                    string rest = req.Path.Substring("/scim/v2/".Length);
                    int slash = rest.IndexOf('/');
                    if (slash <= 0) return ScimError(404, "use /scim/v2/<tenant>/Users or /Groups");
                    return Scim(req, rest.Substring(0, slash), rest.Substring(slash + 1));
                }
                if (req.Path.StartsWith("/api/v1/") || req.Path == "/openapi.json") return Rest(req);
                if (req.Path.StartsWith("/b/")) return BrowserAccess(req);
                if (console != null) return console.Serve(req, "api");   // vote 9: the user panel (never admin roles) on the API listener
                return HttpResp.Json(404, "{\"error\":\"not found\"}");
            }
            catch (UserFacingException e)
            {
                JsonObject o = new JsonObject(); o["error"] = e.Message; o["hint"] = e.Hint;
                return HttpResp.Json(400, o.ToJsonString());
            }
        }


        /// A9: the device's own report; the time is the server's receive time, so a device can't back-date it.
        void StorePosture(Node n, JsonObject facts)
        {
            PostureFacts f = PostureFacts.FromJson(facts);
            if (f == null) return;
            f.At = Clock.Unix();
            n.Posture = f.ToJson();
            St.Save();
        }
    }
}
