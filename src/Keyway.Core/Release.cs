// SPDX-License-Identifier: Apache-2.0
// F54: release signing. A release key (ML-DSA-65 + ECDSA P-384 hybrid, experimental, unaudited) signs files such as
// dist/SHA256SUMS; anyone verifies with the published public key (`keyway-server release verify`). The signature file is
// small JSON next to the file: FILE.kwsig.
using System;
using System.IO;
using System.Text.Json.Nodes;

namespace Keyway.Core
{
    public static class Release
    {
        const string Context = "release";

        public static string Sign(SigningKey key, string fileName, byte[] data)
        {
            byte[] h = Bin.Sha384(data);
            JsonObject o = new JsonObject();
            o["format"] = "kwrel1"; o["file"] = Path.GetFileName(fileName); o["sha384"] = Bin.Hex(h);
            o["signer"] = key.Public.Fingerprint; o["publicKey"] = key.Public.Encode();
            o["signature"] = Bin.B64Url(key.Sign(Context, Bin.Utf8("kwrel1|" + Path.GetFileName(fileName) + "|" + Bin.Hex(h))));
            return o.ToJsonString();
        }

        /// Null when valid; otherwise the reason. `trusted` is the published release key, never the one inside the file.
        public static string Verify(PublicKey trusted, string fileName, byte[] data, string sigJson)
        {
            JsonObject o;
            try { o = (JsonObject)JsonNode.Parse(sigJson); } catch (Exception) { return "the signature file is not valid JSON"; }
            if (o == null || (string)o["format"] != "kwrel1") return "not a Keyway release signature";
            if ((string)o["file"] != Path.GetFileName(fileName)) return "the signature is for " + (string)o["file"] + ", not " + Path.GetFileName(fileName);
            string h = Bin.Hex(Bin.Sha384(data));
            if ((string)o["sha384"] != h) return "the file was changed after it was signed";
            if ((string)o["signer"] != trusted.Fingerprint) return "signed by " + (string)o["signer"] + ", not by the release key you trust (" + trusted.Fingerprint + ")";
            byte[] sig;
            try { sig = Bin.FromB64Url((string)o["signature"]); } catch (Exception) { return "bad signature encoding"; }
            if (!trusted.Verify(Context, Bin.Utf8("kwrel1|" + Path.GetFileName(fileName) + "|" + h), sig)) return "the signature does not verify";
            return null;
        }
    }
}
