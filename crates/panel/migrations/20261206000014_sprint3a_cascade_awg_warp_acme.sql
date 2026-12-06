CREATE TABLE IF NOT EXISTS "CascadeLink" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "name" TEXT NOT NULL,
  "bridgeNodeId" TEXT NOT NULL REFERENCES "Node"("id") ON DELETE CASCADE,
  "exitNodeId" TEXT NOT NULL REFERENCES "Node"("id") ON DELETE CASCADE,
  "exitInboundId" TEXT NOT NULL REFERENCES "Inbound"("id") ON DELETE CASCADE,
  "outboundTag" TEXT NOT NULL,
  "bridgeInboundTags" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "domains" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "clientUuid" TEXT NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "CascadeLink_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "CascadeLink_bridge_tag_key" ON "CascadeLink"("bridgeNodeId", "outboundTag");
CREATE INDEX IF NOT EXISTS "CascadeLink_exitInboundId_idx" ON "CascadeLink"("exitInboundId");

CREATE TABLE IF NOT EXISTS "AwgInterface" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "nodeId" TEXT NOT NULL REFERENCES "Node"("id") ON DELETE CASCADE,
  "name" TEXT NOT NULL DEFAULT 'awg0',
  "listenPort" INTEGER NOT NULL DEFAULT 51820,
  "subnet" TEXT NOT NULL DEFAULT '10.66.66.0/24',
  "serverIp" TEXT NOT NULL DEFAULT '10.66.66.1/24',
  "publicKey" TEXT NOT NULL,
  "privateKey" TEXT NOT NULL,
  "dns" TEXT NOT NULL DEFAULT '1.1.1.1, 8.8.8.8',
  "mtu" INTEGER NOT NULL DEFAULT 1420,
  "jc" INTEGER NOT NULL DEFAULT 4,
  "jmin" INTEGER NOT NULL DEFAULT 40,
  "jmax" INTEGER NOT NULL DEFAULT 70,
  "s1" INTEGER NOT NULL DEFAULT 30,
  "s2" INTEGER NOT NULL DEFAULT 45,
  "h1" BIGINT NOT NULL,
  "h2" BIGINT NOT NULL,
  "h3" BIGINT NOT NULL,
  "h4" BIGINT NOT NULL,
  "endpoint" TEXT,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AwgInterface_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "AwgInterface_node_name_key" ON "AwgInterface"("nodeId", "name");

CREATE TABLE IF NOT EXISTS "AwgPeer" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "interfaceId" TEXT NOT NULL REFERENCES "AwgInterface"("id") ON DELETE CASCADE,
  "clientId" TEXT REFERENCES "Client"("id") ON DELETE SET NULL,
  "name" TEXT NOT NULL,
  "publicKey" TEXT NOT NULL,
  "privateKey" TEXT NOT NULL,
  "presharedKey" TEXT NOT NULL,
  "assignedIp" TEXT NOT NULL,
  "allowedIps" TEXT NOT NULL DEFAULT '0.0.0.0/0, ::/0',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AwgPeer_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "AwgPeer_iface_ip_key" ON "AwgPeer"("interfaceId", "assignedIp");

CREATE TABLE IF NOT EXISTS "NodeAcmeCert" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "nodeId" TEXT NOT NULL REFERENCES "Node"("id") ON DELETE CASCADE,
  "domain" TEXT NOT NULL,
  "email" TEXT NOT NULL,
  "provider" TEXT NOT NULL DEFAULT 'letsencrypt',
  "challengeType" TEXT NOT NULL DEFAULT 'http-01',
  "certPath" TEXT NOT NULL,
  "keyPath" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'PENDING',
  "lastIssuedAt" TIMESTAMP(3),
  "expiresAt" TIMESTAMP(3),
  "lastError" TEXT,
  "autoRenew" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "NodeAcmeCert_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "NodeAcmeCert_node_domain_key" ON "NodeAcmeCert"("nodeId", "domain");
