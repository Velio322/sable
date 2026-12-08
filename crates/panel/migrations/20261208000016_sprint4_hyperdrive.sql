-- Sprint 4: Sable Hyperdrive (SNI Relays, Config Revisions, Distributed Probes & Failover, AWG 2.0, Slipstream, Routing Profiles)

CREATE TABLE IF NOT EXISTS "SniRelay" (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  "entryNodeId" TEXT NOT NULL REFERENCES "Node"(id) ON DELETE CASCADE,
  "entryPort" INTEGER NOT NULL DEFAULT 443,
  "exitNodeId" TEXT REFERENCES "Node"(id) ON DELETE SET NULL,
  "exitHost" TEXT NOT NULL,
  "exitPort" INTEGER NOT NULL DEFAULT 443,
  sni TEXT NOT NULL,
  "hostId" TEXT REFERENCES "Host"(id) ON DELETE SET NULL,
  "autoHost" BOOLEAN NOT NULL DEFAULT true,
  mode TEXT NOT NULL DEFAULT 'agent',
  enabled BOOLEAN NOT NULL DEFAULT true,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  "lastLatencyMs" INTEGER,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sni_relay_entry_node ON "SniRelay" ("entryNodeId");
CREATE INDEX IF NOT EXISTS idx_sni_relay_exit_node ON "SniRelay" ("exitNodeId");

CREATE TABLE IF NOT EXISTS "NodeConfigRevision" (
  id TEXT PRIMARY KEY,
  "nodeId" TEXT NOT NULL REFERENCES "Node"(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL DEFAULT 1,
  "actorId" TEXT,
  "actorName" TEXT,
  reason TEXT,
  "configHash" TEXT NOT NULL,
  "inboundsSnapshot" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "routingSnapshot" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "xrayProfileSnapshot" JSONB,
  "canaryStatus" TEXT NOT NULL DEFAULT 'APPLIED',
  "canaryDetail" TEXT,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_node_config_revision_node_created
  ON "NodeConfigRevision" ("nodeId", "createdAt" DESC);

CREATE TABLE IF NOT EXISTS "ProbeReport" (
  id TEXT PRIMARY KEY,
  "probeSource" TEXT NOT NULL,
  asn TEXT,
  isp TEXT,
  country TEXT,
  regime TEXT NOT NULL DEFAULT 'UNKNOWN',
  "targetNodeId" TEXT REFERENCES "Node"(id) ON DELETE SET NULL,
  "targetHost" TEXT NOT NULL,
  status TEXT NOT NULL,
  "rttMs" DOUBLE PRECISION,
  "viableCarriers" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "rawReport" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_probe_report_node_created
  ON "ProbeReport" ("targetNodeId", "createdAt" DESC);
CREATE INDEX IF NOT EXISTS idx_probe_report_asn_created
  ON "ProbeReport" (asn, "createdAt" DESC);

CREATE TABLE IF NOT EXISTS "ProbeFailoverRule" (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  "matchAsn" TEXT,
  "matchIsp" TEXT,
  "blockedNodeId" TEXT NOT NULL REFERENCES "Node"(id) ON DELETE CASCADE,
  "fallbackRelayId" TEXT REFERENCES "SniRelay"(id) ON DELETE SET NULL,
  "fallbackHostTag" TEXT,
  "autoTriggered" BOOLEAN NOT NULL DEFAULT false,
  active BOOLEAN NOT NULL DEFAULT false,
  enabled BOOLEAN NOT NULL DEFAULT true,
  "lastTriggeredAt" TIMESTAMP,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_probe_failover_rule_node
  ON "ProbeFailoverRule" ("blockedNodeId");

ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS "awgVersion" TEXT NOT NULL DEFAULT '1.5';
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS s3 INTEGER;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS s4 INTEGER;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS i1 TEXT;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS i2 TEXT;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS i3 TEXT;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS i4 TEXT;
ALTER TABLE "AwgInterface" ADD COLUMN IF NOT EXISTS i5 TEXT;

CREATE TABLE IF NOT EXISTS "SlipstreamTunnel" (
  id TEXT PRIMARY KEY,
  "nodeId" TEXT NOT NULL REFERENCES "Node"(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  "listenPort" INTEGER NOT NULL DEFAULT 53,
  "targetAddr" TEXT NOT NULL DEFAULT '127.0.0.1:1080',
  resolvers TEXT[] NOT NULL DEFAULT ARRAY['1.1.1.1','8.8.8.8','9.9.9.9'],
  "certPem" TEXT,
  "keyPem" TEXT,
  enabled BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_slipstream_tunnel_node ON "SlipstreamTunnel" ("nodeId");

CREATE TABLE IF NOT EXISTS "ClientRoutingProfile" (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  preset TEXT NOT NULL DEFAULT 'custom',
  "directDomains" TEXT[] NOT NULL DEFAULT '{}',
  "proxyDomains" TEXT[] NOT NULL DEFAULT '{}',
  "blockDomains" TEXT[] NOT NULL DEFAULT '{}',
  "directIps" TEXT[] NOT NULL DEFAULT '{}',
  "wifiSsidDirect" TEXT[] NOT NULL DEFAULT '{}',
  "proxyIcmp" BOOLEAN NOT NULL DEFAULT true,
  "externalSquadId" TEXT REFERENCES "ExternalSquad"(id) ON DELETE SET NULL,
  enabled BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_client_routing_profile_squad
  ON "ClientRoutingProfile" ("externalSquadId");
