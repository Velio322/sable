ALTER TABLE "Node" ADD COLUMN IF NOT EXISTS "vpspayServerId" TEXT;
CREATE INDEX IF NOT EXISTS idx_node_vpspay_server_id
  ON "Node" ("vpspayServerId")
  WHERE "vpspayServerId" IS NOT NULL;
