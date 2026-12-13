// SPDX-License-Identifier: Apache-2.0
// A16 `keyway ui`: a small local web page for people who don't live in a terminal: who you are, what you can reach,
// one click to forward a resource, request access, step up with MFA, cache offline grants.
// Guards: 127.0.0.1 only; a random secret in the first URL becomes an HttpOnly SameSite=Strict cookie; the Host header
// must be this listener (no DNS rebinding); every POST needs a matching Origin (no CSRF); no external assets and a
// strict Content-Security-Policy. Everything it does is an ordinary, policy-checked, audited Keyway call.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class LocalUi : IDisposable
    {
        readonly Client client;
        readonly HttpLite http;
        readonly string secret = Bin.B64Url(Bin.Random(24));
        readonly Dictionary<string, TcpListener> forwards = new Dictionary<string, TcpListener>();
        readonly Action<string> log;
        public int Port { get { return http.Port; } }
        public string Url { get { return "http://127.0.0.1:" + Port + "/?t=" + secret; } }

        public LocalUi(Client client, int port, Action<string> log)
        {
            this.client = client; this.log = log ?? delegate (string m) { };
            http = new HttpLite("127.0.0.1:" + port, Handle, false);
        }

        bool HostOk(HttpReq r)
        {
            string h; r.Headers.TryGetValue("Host", out h);
            return h == "127.0.0.1:" + Port || h == "localhost:" + Port;
        }

        bool CookieOk(HttpReq r)
        {
            string c;
            if (!r.Headers.TryGetValue("Cookie", out c)) return false;
            foreach (string part in c.Split(';'))
            {
                string p = part.Trim();
                if (p.StartsWith("kwui=") && CryptographicOperations.FixedTimeEquals(Bin.Utf8(p.Substring(5)), Bin.Utf8(secret))) return true;
            }
            return false;
        }

        static HttpResp Secure(HttpResp r)
        {
            r.ExtraHeaders.Add("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
            r.ExtraHeaders.Add("X-Content-Type-Options: nosniff");
            r.ExtraHeaders.Add("Referrer-Policy: no-referrer");
            r.ExtraHeaders.Add("Cache-Control: no-store");
            return r;
        }

        HttpResp Handle(HttpReq r)
        {
            if (!HostOk(r)) return Secure(HttpResp.Text(421, "text/plain", "wrong host"));
            if (r.Method == "GET" && r.Path == "/" && r.Q("t") != null)
            {
                if (!CryptographicOperations.FixedTimeEquals(Bin.Utf8(r.Q("t")), Bin.Utf8(secret))) return Secure(HttpResp.Text(403, "text/plain", "Open the link that `keyway ui` printed."));
                HttpResp go = HttpResp.Text(303, "text/plain", "");
                go.ExtraHeaders.Add("Set-Cookie: kwui=" + secret + "; HttpOnly; SameSite=Strict; Path=/");
                go.ExtraHeaders.Add("Location: /");
                return Secure(go);
            }
            if (!CookieOk(r)) return Secure(HttpResp.Text(403, "text/plain", "Open the link that `keyway ui` printed."));
            if (r.Method == "POST")
            {
                string o; r.Headers.TryGetValue("Origin", out o);
                if (o != "http://127.0.0.1:" + Port && o != "http://localhost:" + Port) return Secure(HttpResp.Text(403, "text/plain", "cross-site request refused"));
            }
            try
            {
                if (r.Method == "GET" && r.Path == "/") return Secure(HttpResp.Text(200, "text/html; charset=utf-8", Page));
                if (r.Method == "GET" && r.Path == "/app.js") return Secure(HttpResp.Text(200, "text/javascript; charset=utf-8", Script));
                if (r.Method == "GET" && r.Path == "/api/status") return Secure(HttpResp.Json(200, client.Call("whoami", null).ToJsonString()));
                if (r.Method == "GET" && r.Path == "/api/resources")
                {
                    JsonArray a = (JsonArray)client.Call("ls", null);
                    lock (forwards) foreach (JsonNode n in a) { TcpListener f; if (forwards.TryGetValue((string)n["resource"], out f)) n["forwardPort"] = ((IPEndPoint)f.LocalEndpoint).Port; }
                    return Secure(HttpResp.Json(200, a.ToJsonString()));
                }
                if (r.Method == "POST")
                {
                    JsonObject p = r.Body.Length == 0 ? new JsonObject() : (JsonObject)JsonNode.Parse(Bin.Str(r.Body));
                    string res = (string)p["resource"];
                    switch (r.Path)
                    {
                        case "/api/open":
                            if (!((JsonArray)client.Call("ls", null)).Any(x => (string)x["resource"] == res && (bool)x["allowed"] && x["cidr"] == null)) throw new UserFacingException("You can't open '" + res + "' right now.", "Reload the list to see why.");
                            lock (forwards)
                            {
                                TcpListener f;
                                if (!forwards.TryGetValue(res, out f)) { f = client.Forward(res, 0, log); forwards[res] = f; }
                                JsonObject ok = new JsonObject(); ok["port"] = ((IPEndPoint)f.LocalEndpoint).Port; return Secure(HttpResp.Json(200, ok.ToJsonString()));
                            }
                        case "/api/close":
                            lock (forwards) { TcpListener f; if (forwards.TryGetValue(res, out f)) { f.Stop(); forwards.Remove(res); } }
                            return Secure(HttpResp.Json(200, "{\"ok\":true}"));
                        case "/api/request":
                            { JsonObject q = new JsonObject(); q["resource"] = res; q["reason"] = (string)p["reason"]; return Secure(HttpResp.Json(200, client.Call("request", q).ToJsonString())); }
                        case "/api/mfa":
                            { JsonObject q = new JsonObject(); q["code"] = (string)p["code"]; return Secure(HttpResp.Json(200, client.Call("mfa.verify", q).ToJsonString())); }
                        case "/api/offline":
                            return Secure(HttpResp.Json(200, client.RefreshOffline().ToJsonString()));
                    }
                }
                return Secure(HttpResp.Json(404, "{\"error\":\"not found\"}"));
            }
            catch (UserFacingException e)
            {
                JsonObject err = new JsonObject(); err["error"] = e.Message; err["hint"] = e.Hint;
                return Secure(HttpResp.Json(400, err.ToJsonString()));
            }
        }

        public void Dispose()
        {
            lock (forwards) { foreach (TcpListener f in forwards.Values) try { f.Stop(); } catch (Exception) { } forwards.Clear(); }
            http.Dispose();
        }

        const string Page = @"<!doctype html><html><head><meta charset=utf-8><title>Keyway</title><meta name=viewport content='width=device-width'>
<style>body{font:15px system-ui,sans-serif;max-width:860px;margin:2em auto;padding:0 1em;color:#222}h1{font-size:1.4em}
table{border-collapse:collapse;width:100%}td,th{padding:.45em;border-bottom:1px solid #ddd;text-align:left;vertical-align:top}
.no{color:#a33}.ok{color:#272}button{padding:.3em .8em}small{color:#666}#msg{min-height:1.4em;color:#a33}</style></head>
<body><h1>Keyway</h1><p id=me>...</p><p id=msg></p>
<p><input id=mfa placeholder='MFA code' size=8> <button id=mfab>Verify MFA</button> <button id=off>Cache offline access</button></p>
<table><thead><tr><th>Resource</th><th>Status</th><th></th></tr></thead><tbody id=rs></tbody></table>
<p><small>EXPERIMENTAL, UNAUDITED. Every connection is checked by policy and audited. This page is only for you on this computer.</small></p>
<script src=/app.js></script></body></html>";

        const string Script = @"'use strict';
const $=id=>document.getElementById(id);
function say(t){$('msg').textContent=t||''}
async function api(m,path,body){const r=await fetch(path,{method:m,headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const j=await r.json();if(!r.ok)throw new Error(j.error+(j.hint?' - '+j.hint:''));return j}
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
async function load(){try{const me=await api('GET','/api/status');$('me').textContent='Signed in as '+me.user+' on '+me.device+(me.groups?' - groups: '+me.groups.join(', '):'');
const rs=await api('GET','/api/resources');const tb=$('rs');tb.replaceChildren();
for(const r of rs){const tr=el('tr');tr.append(el('td',r.resource+(r.description?' - '+r.description:'')));
tr.append(el('td',r.allowed?(r.forwardPort?'open on 127.0.0.1:'+r.forwardPort:'allowed'):r.reason,r.allowed?'ok':'no'));
const td=el('td');if(r.allowed&&!r.cidr){const b=el('button',r.forwardPort?'Close':'Open');b.onclick=async()=>{try{await api('POST',r.forwardPort?'/api/close':'/api/open',{resource:r.resource});load()}catch(e){say(e.message)}};td.append(b)}
else if(r.needsApproval){const b=el('button','Request access');b.onclick=async()=>{const why=prompt('Why do you need '+r.resource+'?');if(!why)return;try{const x=await api('POST','/api/request',{resource:r.resource,reason:why});say('Request '+x.id+': '+x.status)}catch(e){say(e.message)}};td.append(b)}
tr.append(td);tb.append(tr)}}catch(e){say(e.message)}}
$('mfab').onclick=async()=>{try{await api('POST','/api/mfa',{code:$('mfa').value});$('mfa').value='';say('MFA verified');load()}catch(e){say(e.message)}};
$('off').onclick=async()=>{try{const g=await api('POST','/api/offline');say(g.grants.length+' offline grant(s) cached')}catch(e){say(e.message)}};
load();setInterval(load,15000);";
    }
}
