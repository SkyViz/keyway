// SPDX-License-Identifier: Apache-2.0
// Stream multiplexing and JSON RPC over one SecureChannel.
//   frame = type(1) | id(u32) | payload
//   OPEN target / OPEN_OK / OPEN_ERR reason / DATA / CLOSE  for byte streams (port forwarding)
//   REQ {"m","p"} / RESP {"ok","r"|"err","hint"} / EVT {"e","p"}  for control messages
// Flow control is simple: each stream has a bounded queue; a slow stream can briefly stall the others (documented).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading;

namespace Keyway.Core
{
    public delegate JsonNode RpcHandler(string method, JsonObject p);
    public delegate string OpenHandler(MuxStream stream, string target);
    public delegate void EventHandler2(string name, JsonObject p);

    public sealed class Mux : IDisposable
    {
        const byte OPEN = 1, OPEN_OK = 2, OPEN_ERR = 3, DATA = 4, CLOSE = 5, REQ = 6, RESP = 7, EVT = 8;
        public const int Chunk = 32 * 1024;

        readonly SecureChannel ch;
        readonly ConcurrentDictionary<uint, MuxStream> streams = new ConcurrentDictionary<uint, MuxStream>();
        readonly ConcurrentDictionary<uint, PendingCall> calls = new ConcurrentDictionary<uint, PendingCall>();
        int nextId;
        volatile bool dead;

        public SecureChannel Channel { get { return ch; } }
        public RpcHandler OnRequest;
        public OpenHandler OnOpen;
        public EventHandler2 OnEvent;
        public Action<Exception> OnClosed;
        /// Arbitrary per-connection state for the owner (e.g. the authenticated node).
        public object Tag;

        public Mux(SecureChannel ch, bool initiator)
        {
            this.ch = ch;
            nextId = initiator ? 1 : 2;
        }

        uint NewId() { return (uint)Interlocked.Add(ref nextId, 2) - 2; }

        internal void SendFrame(byte type, uint id, byte[] payload)
        {
            ch.Send(Bin.Concat(new byte[] { type }, Bin.U32(id), payload ?? new byte[0]));
        }

        public void Start()
        {
            Thread t = new Thread(ReadLoop);
            t.IsBackground = true;
            t.Name = "kw-mux";
            t.Start();
        }

        public bool IsDead { get { return dead; } }

        void ReadLoop()
        {
            Exception err = null;
            try
            {
                while (true)
                {
                    byte[] f = ch.Receive();
                    if (f.Length < 5) throw new ProtocolException("short mux frame");
                    byte type = f[0];
                    uint id = Bin.ReadU32(f, 1);
                    byte[] p = Bin.Slice(f, 5, f.Length - 5);
                    Dispatch(type, id, p);
                }
            }
            catch (Exception e) { err = e; }
            Shutdown(err);
        }

        void Dispatch(byte type, uint id, byte[] p)
        {
            MuxStream st;
            switch (type)
            {
                case OPEN:
                    {
                        MuxStream ns = new MuxStream(this, id);
                        if (!streams.TryAdd(id, ns)) throw new ProtocolException("duplicate stream id");
                        string target = Bin.Str(p);
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            string refusal = OnOpen == null ? "this endpoint accepts no streams" : SafeOpen(ns, target);
                            if (refusal != null) { MuxStream x; streams.TryRemove(id, out x); TrySend(OPEN_ERR, id, Bin.Utf8(refusal)); }
                        });
                        break;
                    }
                case OPEN_OK:
                    if (streams.TryGetValue(id, out st)) st.SetOpened(null);
                    break;
                case OPEN_ERR:
                    if (streams.TryRemove(id, out st)) st.SetOpened(Bin.Str(p));
                    break;
                case DATA:
                    if (streams.TryGetValue(id, out st)) st.Deliver(p);
                    break;
                case CLOSE:
                    if (streams.TryRemove(id, out st)) st.RemoteClosed();
                    break;
                case REQ:
                    ThreadPool.QueueUserWorkItem(delegate { HandleRequest(id, p); });
                    break;
                case RESP:
                    {
                        PendingCall pc;
                        if (calls.TryRemove(id, out pc)) { pc.Response = p; pc.Done.Set(); }
                        break;
                    }
                case EVT:
                    {
                        JsonObject o = JsonNode.Parse(Bin.Str(p)) as JsonObject;
                        if (o != null && OnEvent != null)
                        {
                            string name = (string)o["e"];
                            JsonObject ep = o["p"] as JsonObject ?? new JsonObject();
                            ThreadPool.QueueUserWorkItem(delegate { try { OnEvent(name, ep); } catch (Exception) { } });
                        }
                        break;
                    }
                default:
                    throw new ProtocolException("unknown mux frame type " + type);
            }
        }

        string SafeOpen(MuxStream ns, string target)
        {
            try { return OnOpen(ns, target); }
            catch (UserFacingException e) { return e.Message; }
            catch (Exception e) { return "internal error: " + e.GetType().Name; }
        }

        void HandleRequest(uint id, byte[] p)
        {
            JsonObject resp = new JsonObject();
            try
            {
                JsonObject req = JsonNode.Parse(Bin.Str(p)) as JsonObject;
                if (req == null) throw new ProtocolException("bad request");
                if (OnRequest == null) throw new UserFacingException("This endpoint accepts no requests.", "");
                JsonNode r = OnRequest((string)req["m"], req["p"] as JsonObject ?? new JsonObject());
                resp["ok"] = true;
                resp["r"] = r == null ? null : (r.Parent != null ? r.DeepClone() : r);
            }
            catch (UserFacingException e) { resp["ok"] = false; resp["err"] = e.Message; resp["hint"] = e.Hint; }
            catch (Exception e) { resp["ok"] = false; resp["err"] = "Request failed (" + e.GetType().Name + ")."; resp["hint"] = "See the server log."; Log.Warn("rpc error: " + e); }
            TrySend(RESP, id, Bin.Utf8(resp.ToJsonString()));
        }

        void TrySend(byte type, uint id, byte[] p)
        {
            try { SendFrame(type, id, p); } catch (Exception) { }
        }

        public JsonNode Call(string method, JsonObject p, int timeoutMs)
        {
            if (dead) throw new UserFacingException("Connection lost.", "Try again; check that the server is reachable.");
            uint id = NewId();
            PendingCall pc = new PendingCall();
            calls[id] = pc;
            // Serialized by hand so the caller's object is not re-parented (it stays reusable).
            string req = "{\"m\":" + JsonValue.Create(method).ToJsonString() + ",\"p\":" + (p ?? new JsonObject()).ToJsonString() + "}";
            SendFrame(REQ, id, Bin.Utf8(req));
            if (!pc.Done.Wait(timeoutMs) || pc.Response == null)
            {
                calls.TryRemove(id, out pc);
                throw new UserFacingException("No answer to '" + method + "' (timed out or connection lost).", "Check the server log and network.");
            }
            JsonObject resp = (JsonObject)JsonNode.Parse(Bin.Str(pc.Response));
            if (!(bool)resp["ok"]) throw new UserFacingException((string)resp["err"], (string)resp["hint"]);
            return resp["r"];
        }

        public JsonNode Call(string method, JsonObject p) { return Call(method, p, 30000); }

        public void Notify(string name, JsonObject p)
        {
            JsonObject o = new JsonObject();
            o["e"] = name;
            o["p"] = p ?? new JsonObject();
            SendFrame(EVT, 0, Bin.Utf8(o.ToJsonString()));
        }

        public MuxStream Open(string target, int timeoutMs)
        {
            uint id = NewId();
            MuxStream s = new MuxStream(this, id);
            streams[id] = s;
            SendFrame(OPEN, id, Bin.Utf8(target));
            string err = s.WaitOpened(timeoutMs);
            if (err != null) { MuxStream x; streams.TryRemove(id, out x); throw new UserFacingException("Could not open '" + target + "': " + err, "Check the resource name with `keyway ls`."); }
            return s;
        }

        internal void Accepted(MuxStream s) { TrySend(OPEN_OK, s.Id, null); }

        internal void LocalClose(MuxStream s)
        {
            MuxStream x;
            if (streams.TryRemove(s.Id, out x)) TrySend(CLOSE, s.Id, null);
        }

        void Shutdown(Exception e)
        {
            if (dead) return;
            dead = true;
            ch.Close();
            foreach (KeyValuePair<uint, MuxStream> kv in streams) kv.Value.RemoteClosed();
            foreach (KeyValuePair<uint, PendingCall> kv in calls) kv.Value.Done.Set();
            if (OnClosed != null) try { OnClosed(e); } catch (Exception) { }
        }

        public void Dispose() { Shutdown(null); ch.Dispose(); }

        sealed class PendingCall
        {
            public readonly ManualResetEventSlim Done = new ManualResetEventSlim(false);
            public byte[] Response;
        }
    }

    public sealed class MuxStream : Stream
    {
        readonly Mux mux;
        public uint Id { get; private set; }
        readonly BlockingCollection<byte[]> q = new BlockingCollection<byte[]>(256);
        readonly ManualResetEventSlim opened = new ManualResetEventSlim(false);
        string openErr;
        byte[] cur; int curOff;
        volatile bool closed;

        internal MuxStream(Mux m, uint id) { mux = m; Id = id; }

        internal void SetOpened(string err) { openErr = err; opened.Set(); }
        internal string WaitOpened(int ms) { if (!opened.Wait(ms)) return "timed out"; return openErr; }

        /// Accepting side: confirm the stream once the target is connected.
        public void Accept() { mux.Accepted(this); }

        internal void Deliver(byte[] d) { if (!q.IsAddingCompleted) try { q.Add(d); } catch (InvalidOperationException) { } }
        internal void RemoteClosed() { closed = true; q.CompleteAdding(); if (!opened.IsSet && openErr == null) openErr = "connection closed"; opened.Set(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (cur == null || curOff >= cur.Length)
            {
                byte[] next;
                try { next = q.Take(); }
                catch (InvalidOperationException) { return 0; }
                cur = next; curOff = 0;
            }
            int n = Math.Min(count, cur.Length - curOff);
            Buffer.BlockCopy(cur, curOff, buffer, offset, n);
            curOff += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (closed) throw new IOException("stream closed");
            while (count > 0)
            {
                int n = Math.Min(count, Mux.Chunk);
                mux.SendFrame(4, Id, Bin.Slice(buffer, offset, n));
                offset += n; count -= n;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (!closed) { closed = true; mux.LocalClose(this); q.CompleteAdding(); }
            base.Dispose(disposing);
        }

        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    public static class Pipe
    {
        /// Copies both directions until either side ends, then closes both. Returns when done.
        public static void Run(Stream a, Stream b, Action<long, long> onDone)
        {
            long ab = 0, ba = 0;
            CountdownEvent left = new CountdownEvent(2);
            Thread t1 = new Thread(delegate () { ab = Copy(a, b); Close(a, b); left.Signal(); });
            Thread t2 = new Thread(delegate () { ba = Copy(b, a); Close(a, b); left.Signal(); });
            t1.IsBackground = true; t2.IsBackground = true;
            t1.Start(); t2.Start();
            left.Wait();
            if (onDone != null) onDone(ab, ba);
        }

        static long Copy(Stream from, Stream to)
        {
            long total = 0;
            byte[] buf = new byte[Mux.Chunk];
            try
            {
                int n;
                while ((n = from.Read(buf, 0, buf.Length)) > 0) { to.Write(buf, 0, n); to.Flush(); total += n; }
            }
            catch (Exception) { }
            return total;
        }

        static void Close(Stream a, Stream b)
        {
            try { a.Dispose(); } catch (Exception) { }
            try { b.Dispose(); } catch (Exception) { }
        }
    }

    public static class Log
    {
        public static bool Verbose;
        static readonly object l = new object();
        public static Action<string> Sink;
        static void W(string level, string m)
        {
            string line = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + "Z " + level + " " + m;
            lock (l) { Console.Error.WriteLine(line); if (Sink != null) Sink(line); }
        }
        public static void Info(string m) { W("INFO", m); }
        public static void Warn(string m) { W("WARN", m); }
        public static void Debug(string m) { if (Verbose) W("DEBUG", m); }
    }
}
