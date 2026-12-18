CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS admins (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username VARCHAR(64) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'Admin',
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  balance_cents BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS key_plans (
  code VARCHAR(32) PRIMARY KEY,
  label VARCHAR(120) NOT NULL,
  days INT NOT NULL,
  price_cents BIGINT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO key_plans(code, label, days, price_cents, active) VALUES
  ('1d',  'يوم واحد (1d)',    1,  100, TRUE),
  ('3d',  '3 أيام (3d)',      3,  250, TRUE),
  ('15d', '15 يوماً (15d)',  15, 500, TRUE),
  ('30d', 'شهر / 30 يوم',    30, 700, TRUE)
ON CONFLICT (code) DO UPDATE SET
  label = EXCLUDED.label,
  days = EXCLUDED.days,
  price_cents = EXCLUDED.price_cents,
  active = EXCLUDED.active;

CREATE TABLE IF NOT EXISTS license_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  key_hash VARCHAR(64) UNIQUE NOT NULL,
  key_prefix VARCHAR(16) NOT NULL,
  label VARCHAR(120) NOT NULL DEFAULT '',
  key_type VARCHAR(32) NOT NULL DEFAULT 'VIP',
  price_cents BIGINT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  expires_at TIMESTAMPTZ,
  created_by UUID REFERENCES admins(id),
  replaced_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS balance_transactions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id UUID NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  delta_cents BIGINT NOT NULL,
  balance_after_cents BIGINT NOT NULL,
  tx_type VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  key_id UUID REFERENCES license_keys(id) ON DELETE SET NULL,
  created_by UUID REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id UUID REFERENCES admins(id) ON DELETE SET NULL,
  action VARCHAR(64) NOT NULL,
  target_id TEXT,
  details JSONB,
  ip_address TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
