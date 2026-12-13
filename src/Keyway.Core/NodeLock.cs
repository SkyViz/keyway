// SPDX-License-Identifier: Apache-2.0
// A11 / F49 node-signing lock (like "tailnet lock"). An organization keeps one or more lock keys OFFLINE
// (ML-DSA-65 + ECDSA P-384, experimental, unaudited). A lock key signs each device key it trusts. Connectors that pinned
// the lock public key LOCALLY (never taken from the control plane) refuse sessions from devices without a valid
// signature, so a compromised control plane can't add its own device and reach a site.
// Turning the lock off or rotating it needs a statement signed by the pinned lock key.
using System;
using System.IO;

namespace Keyway.Core
{
    public static class NodeLock
    {
        const string CtxDevice = "lock/device", CtxDisable = "lock/disable", CtxRotate = "lock/rotate";
        public const string FileName = "lock.json";

        static byte[] DeviceMsg(string tenant, string fingerprint) { return Bin.Utf8("kw-lock-device-v1|" + tenant + "|" + fingerprint); }

        public static string SignDevice(SigningKey lockKey, string tenant, string fingerprint)
        {
            return "kwls1." + Bin.B64Url(lockKey.Sign(CtxDevice, DeviceMsg(tenant, fingerprint)));
        }

        public static bool VerifyDevice(PublicKey lockPub, string tenant, string fingerprint, string sig)
        {
            if (lockPub == null || string.IsNullOrEmpty(sig) || !sig.StartsWith("kwls1.") || tenant == null || fingerprint == null) return false;
            try { return lockPub.Verify(CtxDevice, DeviceMsg(tenant, fingerprint), Bin.FromB64Url(sig.Substring(6))); }
            catch (Exception) { return false; }
        }

        public static string DisableStatement(SigningKey lockKey, string tenant)
        {
            return "kwlx1.off." + Bin.B64Url(lockKey.Sign(CtxDisable, Bin.Utf8("kw-lock-off-v1|" + tenant)));
        }

        public static string RotateStatement(SigningKey oldKey, string tenant, PublicKey newPub)
        {
            return "kwlx1.rot." + Bin.B64Url(oldKey.Sign(CtxRotate, Bin.Utf8("kw-lock-rotate-v1|" + tenant + "|" + newPub.Encode())));
        }

        // ---------------- the connector's pinned state: { "tenant": ..., "lockKey": kwpk1... }

        public static PublicKey Pinned(string dir, out string tenant)
        {
            tenant = null;
            string f = Path.Combine(dir, FileName);
            if (!File.Exists(f)) return null;
            System.Text.Json.Nodes.JsonObject o = (System.Text.Json.Nodes.JsonObject)System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(f));
            tenant = (string)o["tenant"];
            return PublicKey.Parse((string)o["lockKey"]);
        }

        static void Write(string dir, string tenant, PublicKey k)
        {
            System.Text.Json.Nodes.JsonObject o = new System.Text.Json.Nodes.JsonObject();
            o["tenant"] = tenant; o["lockKey"] = k.Encode(); o["pinnedAt"] = Clock.Unix();
            Files.WriteAtomicText(Path.Combine(dir, FileName), o.ToJsonString());
        }

        /// First pin only. Changing a pinned key needs Rotate (signed by the old key).
        public static void Pin(string dir, string tenant, PublicKey k)
        {
            string t;
            if (Pinned(dir, out t) != null) throw new UserFacingException("A lock key is already pinned here.", "Use `lock rotate` with a statement signed by the current lock key.");
            Write(dir, tenant, k);
        }

        public static void Disable(string dir, string statement)
        {
            string tenant;
            PublicKey k = Pinned(dir, out tenant);
            if (k == null) throw new UserFacingException("No lock key is pinned here.", "");
            if (statement == null || !statement.StartsWith("kwlx1.off.") ||
                !k.Verify(CtxDisable, Bin.Utf8("kw-lock-off-v1|" + tenant), Bin.FromB64Url(statement.Substring(10))))
                throw new UserFacingException("That statement is not signed by the pinned lock key.", "Create it offline: keyway-server lock disable --key LOCKKEY");
            File.Delete(Path.Combine(dir, FileName));
        }

        public static void Rotate(string dir, PublicKey newPub, string statement)
        {
            string tenant;
            PublicKey k = Pinned(dir, out tenant);
            if (k == null) throw new UserFacingException("No lock key is pinned here.", "Pin one with `lock pin`.");
            if (statement == null || !statement.StartsWith("kwlx1.rot.") ||
                !k.Verify(CtxRotate, Bin.Utf8("kw-lock-rotate-v1|" + tenant + "|" + newPub.Encode()), Bin.FromB64Url(statement.Substring(10))))
                throw new UserFacingException("That statement is not signed by the pinned lock key for this new key.", "Create it offline: keyway-server lock rotate --key OLDKEY --new NEWKEY");
            Write(dir, tenant, newPub);
        }
    }
}
