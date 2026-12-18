import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const { Pool } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  throw new Error("DATABASE_URL is required.");
}

const needsSsl =
  process.env.PGSSLMODE === "require" ||
  /render\.com|neon\.tech|supabase\.co|railway/i.test(connectionString);

export const pool = new Pool({
  connectionString,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 30000,
  max: 10,
  ssl: needsSsl ? { rejectUnauthorized: false } : false
});

export async function initDb() {
  const schemaPath = path.join(__dirname, "schema.sql");
  const sql = fs.readFileSync(schemaPath, "utf8");
  await pool.query(sql);
  await pool.query(`
    ALTER TABLE admins
      ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'Admin',
      ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT 'active',
      ADD COLUMN IF NOT EXISTS balance_cents BIGINT NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
    ALTER TABLE license_keys
      ADD COLUMN IF NOT EXISTS key_type VARCHAR(32) NOT NULL DEFAULT 'VIP',
      ADD COLUMN IF NOT EXISTS price_cents BIGINT NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES admins(id),
      ADD COLUMN IF NOT EXISTS replaced_by UUID,
      ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
  `);
}

export async function audit(clientOrPool, { adminId, action, targetId = null, details = null, ip = null }) {
  await clientOrPool.query(
    `INSERT INTO audit_logs(admin_id, action, target_id, details, ip_address)
     VALUES($1, $2, $3, $4::jsonb, $5)`,
    [adminId || null, action, targetId ? String(targetId) : null, details ? JSON.stringify(details) : null, ip || null]
  );
}
