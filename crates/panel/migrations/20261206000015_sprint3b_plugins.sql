CREATE TABLE IF NOT EXISTS "NodePlugin" (
  "id" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "nodeId" TEXT REFERENCES "Node"("id") ON DELETE CASCADE,
  "priority" INTEGER NOT NULL DEFAULT 100,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "configPatch" JSONB NOT NULL DEFAULT '{}'::jsonb,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "NodePlugin_pkey" PRIMARY KEY ("id")
);
CREATE INDEX IF NOT EXISTS "NodePlugin_nodeId_idx" ON "NodePlugin"("nodeId");
CREATE INDEX IF NOT EXISTS "NodePlugin_priority_idx" ON "NodePlugin"("priority");
