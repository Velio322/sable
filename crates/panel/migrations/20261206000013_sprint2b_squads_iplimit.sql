CREATE TABLE IF NOT EXISTS "InternalSquad" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "InternalSquad_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "InternalSquad_name_key" ON "InternalSquad"("name");

CREATE TABLE IF NOT EXISTS "InternalSquadInbound" (
  "squadId" TEXT NOT NULL REFERENCES "InternalSquad"("id") ON DELETE CASCADE,
  "inboundId" TEXT NOT NULL REFERENCES "Inbound"("id") ON DELETE CASCADE,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "InternalSquadInbound_pkey" PRIMARY KEY ("squadId", "inboundId")
);
CREATE INDEX IF NOT EXISTS "InternalSquadInbound_inboundId_idx" ON "InternalSquadInbound"("inboundId");

CREATE TABLE IF NOT EXISTS "ClientInternalSquad" (
  "clientId" TEXT NOT NULL REFERENCES "Client"("id") ON DELETE CASCADE,
  "squadId" TEXT NOT NULL REFERENCES "InternalSquad"("id") ON DELETE CASCADE,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ClientInternalSquad_pkey" PRIMARY KEY ("clientId", "squadId")
);
CREATE INDEX IF NOT EXISTS "ClientInternalSquad_squadId_idx" ON "ClientInternalSquad"("squadId");

CREATE TABLE IF NOT EXISTS "ExternalSquad" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "profileTitle" TEXT,
  "updateInterval" INTEGER,
  "supportUrl" TEXT,
  "announce" TEXT,
  "routingUrl" TEXT,
  "templateId" TEXT,
  "customHeaders" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "hostTags" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ExternalSquad_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX IF NOT EXISTS "ExternalSquad_name_key" ON "ExternalSquad"("name");

ALTER TABLE "Client" ADD COLUMN IF NOT EXISTS "externalSquadId" TEXT REFERENCES "ExternalSquad"("id") ON DELETE SET NULL;
ALTER TABLE "Client" ADD COLUMN IF NOT EXISTS "ipLimit" INTEGER;
CREATE INDEX IF NOT EXISTS "Client_externalSquadId_idx" ON "Client"("externalSquadId");
