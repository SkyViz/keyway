// SPDX-License-Identifier: AGPL-3.0-only
// Control-plane state: one JSON document, written atomically after every change. Every record carries a tenantId (D7).
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class Tenant
    {
        public string Id, Name;
        public string ConsoleTokenHash;
        public List<string> Admins = new List<string>();
        public Dictionary<string, List<string>> SyncedGroups = new Dictionary<string, List<string>>();
        public long SyncedAt;
        public string RecordingPublic;   // b64url SealKey public blob; the private half is in tenants/<id>/recording.key
        public Dictionary<string, List<string>> IdpGroups;   // A7 user -> groups from the last SSO sign-in
        public Dictionary<string, string> OidcNames;         // SSO user name -> the full e-mail (or username claim) that owns it
        public Dictionary<string, string> OidcSubs;          // R5 SSO user name -> "issuer sub" of the IdP account that first signed in with it
        public string ScimTokenHash;                         // A8
        public List<ApiKey> ApiKeys;                         // A17
        public Dictionary<string, string> Secrets;           // F29: name -> sealed value (server at-rest key, context secret/TENANT/NAME)
        public List<ScimUser> ScimUsers;
        public List<ScimGroup> ScimGroups;
        public Dictionary<string, AnomalyState> Anomaly;     // F53 per user
        public long CreatedAt;
    }

    public sealed class Node
    {
        public string Id, TenantId, Kind, Name, User, Site, PublicKey, Fingerprint, Version, DirectAddr;
        public bool Signed, Revoked;
        public bool ReportsRunning;        // R2: the agent sends "running" in hello and heartbeat, so silence means lost after minutes, not hours
        public long CreatedAt, LastSeen, MfaAt, MfaCounter;
        public JsonObject Inventory;
        public JsonArray Checks;
        public Dictionary<string, string> FileHashes;
        public Dictionary<string, string> FileBaseline;
        public bool AlertedOffline;
        public List<string> Tags;          // A12, set by admins (token or nodes.tag)
        public bool Ephemeral, Guest;      // A12 ephemeral: removed when offline; F18 guest
        public long KeyExpiresAt;          // A12 key expiry (0 = never); renewed by re-auth
        public string LockSig;             // A11 lock-key signature over tenant|fingerprint
        public JsonObject Posture;         // A9 self-reported facts, "at" = server receive time
        public string Via;                 // how it enrolled: token | oidc
    }

    public sealed class EnrollToken
    {
        public string Id, TenantId, Hash, Kind, User, Site, CreatedBy;
        public long ExpiresAt;
        public int UsesLeft;
        public List<string> Tags;
        public bool Ephemeral, Guest;
        public int AccessDays;
    }

    public sealed class Approval
    {
        public string Id, TenantId, User, NodeId, Resource, Reason, Status, DecidedBy, Rule;
        public int Minutes;
        public long RequestedAt, DecidedAt, Until;
    }

    public sealed class ScimUser { public string Id, UserName, User, ExternalId, DisplayName; public bool Active; public long Created, Modified; }
    public sealed class ScimGroup { public string Id, DisplayName, Group, ExternalId; public List<string> Members = new List<string>(); public long Created, Modified; }
    public sealed class AnomalyState { public List<string> Prefixes = new List<string>(); public int[] Hours = new int[24]; public int Samples; public List<long> Denials = new List<long>(); public long LastBurstAlert; }

    public sealed class MfaSecret { public string TenantId, User, Sealed; public long EnrolledAt, LastCounter; }
    /// Vote 10: a two-factor setup waiting for its first code; the secret is sealed like an enrolled one. Expires after 10 min.
    public sealed class MfaPending { public string TenantId, User, Sealed, Replaces; public long Created; public int BadCodes; }
    /// Vote 9: a person's web session (console or API listener). Only the SHA-256 of the cookie is stored, in the shared store, so a
    /// standby takeover keeps people signed in. NodeId is the device that approved the sign-in (null for SSO and break-glass).
    public sealed class WebSession { public string Hash, TenantId, User, NodeId, Listener, Via; public long Created, LastSeen; }
    /// Vote 9: a single-use, 60-second sign-in link made by `keyway account` on an enrolled device. Only the hash is stored.
    public sealed class WebLink { public string Hash, TenantId, User, NodeId; public long Created; public bool Used; public int BadCodes; }
    /// Vote 9: an OpenSSH public key a user registered for themselves.
    public sealed class SshUserKey { public string TenantId, User, Name, Type, Blob, Fingerprint; public int Bits; public long AddedAt; }

    public sealed class ApiKey { public string Id, Name, Hash, Scope, CreatedBy; public long CreatedAt, ExpiresAt, LastUsed; public bool Revoked; }

    public sealed class RunbookRun
    {
        public string Id, TenantId, NodeId, Name, RequestedBy, Status, Output;
        public string Batch, ApprovedBy;   // F46 approval and F44 rollouts (optional, B4)
        public long SentAt;                // when it went to the agent; runs still "sent" long after become "lost"
        public long LastProgress;          // R2: the server's clock when the agent last listed this run as running (reset at server start)
        public bool Late;                  // R2: the agent reported it after it was marked lost
        public int ExitCode;
        public long RequestedAt, FinishedAt;
    }

    public sealed class RelayInfo { public string Name, Address, TenantId; }

    public sealed class StoreData
    {
        public int Version = 1;   // 2 = B1 identity fields (all optional); a backup is written before the first v2 save
        public List<RelayInfo> Relays = new List<RelayInfo>();
        public List<Tenant> Tenants = new List<Tenant>();
        public List<Node> Nodes = new List<Node>();
        public List<EnrollToken> Tokens = new List<EnrollToken>();
        public List<Approval> Approvals = new List<Approval>();
        public List<MfaSecret> Mfa = new List<MfaSecret>();
        public List<MfaPending> MfaPending = new List<MfaPending>();
        public List<WebSession> WebSessions = new List<WebSession>();
        public List<WebLink> WebLinks = new List<WebLink>();
        public List<SshUserKey> SshKeys = new List<SshUserKey>();
        public List<RunbookRun> Runs = new List<RunbookRun>();
        public Dictionary<string, long> LastUsed = new Dictionary<string, long>();
        public Dictionary<string, long> EligibleSince;           // A22 "tenant|user|rule" -> first seen eligible (null before upgrade)
        public Dictionary<string, LostGrant> EligibleLost;      // A22 tombstones (docs/panel/conflict-1.md)
    }

    public sealed class Store
    {
        public static readonly JsonSerializerOptions Json = MakeJson();
        static JsonSerializerOptions MakeJson()
        {
            JsonSerializerOptions o = new JsonSerializerOptions();
            o.IncludeFields = true;
            o.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            o.WriteIndented = true;
            o.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
            return o;
        }

        readonly string path;
        public readonly object Sync = new object();
        public StoreData D { get; private set; }

        public Store(string path)
        {
            this.path = path;
            D = File.Exists(path) ? JsonSerializer.Deserialize<StoreData>(File.ReadAllText(path), Json) : new StoreData();
            if (D.Runs == null) D.Runs = new List<RunbookRun>();
            if (D.Relays == null) D.Relays = new List<RelayInfo>();
        }

        public void Save() { lock (Sync) Files.WriteAtomicText(path, JsonSerializer.Serialize(D, Json)); }

        public Tenant Tenant(string id) { lock (Sync) return D.Tenants.FirstOrDefault(t => t.Id == id); }
        public Node NodeById(string id) { lock (Sync) return D.Nodes.FirstOrDefault(n => n.Id == id); }
        public Node NodeByFp(string fp) { lock (Sync) return D.Nodes.FirstOrDefault(n => n.Fingerprint == fp); }

        public static string NewId(string prefix) { return prefix + "_" + Bin.B64Url(Bin.Random(9)); }

        public static JsonNode ToNode(object o) { return JsonSerializer.SerializeToNode(o, Json); }
    }
}
