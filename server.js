import "dotenv/config";
import express from "express";
import helmet from "helmet";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import { randomInt, createHash, randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { pool, initDb, audit } from "./db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const isProd = process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT || 3000);
const origin = (process.env.APP_ORIGIN || `http://localhost:${PORT}`).replace(/\/+$/, "");
const PgSession = connectPgSimple(session);

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters.");
}

const OWNER_USERNAME = process.env.ADMIN_USERNAME || "Rabh2233";
const OWNER_PASSWORD = process.env.ADMIN_PASSWORD || "2233";

if (isProd && !origin.startsWith("https://")) {
  throw new Error("Production APP_ORIGIN must use HTTPS.");
}

app.disable("x-powered-by");
app.disable("etag");
app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.tailwindcss.com"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: isProd ? [] : null
    }
  }
}));
app.use(express.json({ limit: "20kb" }));

const sessionStore = new PgSession({
  pool,
  tableName: "user_sessions",
  createTableIfMissing: true,
  pruneSessionInterval: 15 * 60
});

app.use(session({
  store: sessionStore,
  name: "rabh.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProd,
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "محاولات كثيرة. حاول بعد 15 دقيقة." }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 180,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

function noCache(req, res, next) {
  res.set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.set("Pragma", "no-cache");
  res.set("Expires", "0");
  next();
}

function originGuard(req, res, next) {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
    const requestOrigin = (req.get("origin") || "").replace(/\/+$/, "");
    const hostOrigin = `${req.protocol}://${req.get("host")}`.replace(/\/+$/, "");
    if (!requestOrigin) {
      if (req.get("sec-fetch-site") === "same-origin") return next();
      return res.status(403).json({ error: "مصدر الطلب غير مسموح." });
    }
    if (requestOrigin !== origin && requestOrigin !== hostOrigin) {
      return res.status(403).json({ error: "مصدر الطلب غير مسموح." });
    }
  }
  next();
}

app.use("/api", noCache, apiLimiter, originGuard);

async function requireAuth(req, res, next) {
  if (!req.session?.admin?.id) {
    return res.status(401).json({ error: "يلزم تسجيل الدخول." });
  }
  try {
    const result = await pool.query(
      "SELECT id, username, role, status, balance_cents FROM admins WHERE id=$1",
      [req.session.admin.id]
    );
    const admin = result.rows[0];
    if (!admin || admin.status !== "active") {
      return req.session.destroy(() => {
        res.clearCookie("rabh.sid", { httpOnly: true, sameSite: "strict", secure: isProd });
        res.status(401).json({ error: "الجلسة غير صالحة أو الحساب موقوف." });
      });
    }
    req.session.admin = {
      id: admin.id,
      username: admin.username,
      role: admin.role || "Admin",
      status: admin.status || "active",
      balance_cents: Number(admin.balance_cents || 0)
    };
    next();
  } catch (err) {
    next(err);
  }
}

const isOwner = (req) => req.session?.admin?.role === "Owner" || req.session?.admin?.role === "Super Admin";
const requireOwner = (req, res, next) => {
  if (!isOwner(req)) {
    return res.status(403).json({ error: "هذه الصلاحية خاصة بالأونر (Owner) فقط." });
  }
  next();
};

const keyHash = (key) => createHash("sha256").update(key).digest("hex");
const makeKey = () => String(randomInt(10000000, 100000000));
const safeKey = (key) => /^\d{8}$/.test(key);
const ALLOWED_TYPES = ["VIP", "Gold", "Pro", "Trial"];

async function seedOwner() {
  const hash = await bcrypt.hash(OWNER_PASSWORD, 12);
  const existing = await pool.query(
    "SELECT id FROM admins WHERE LOWER(username)=LOWER($1)",
    [OWNER_USERNAME]
  );
  if (existing.rowCount) {
    await pool.query(
      "UPDATE admins SET username=$1, password_hash=$2, role='Owner', status='active' WHERE id=$3",
      [OWNER_USERNAME, hash, existing.rows[0].id]
    );
    console.log(`Owner account ready: ${OWNER_USERNAME}`);
    return;
  }
  await pool.query(
    "INSERT INTO admins(username, password_hash, role, status, balance_cents) VALUES($1, $2, 'Owner', 'active', 0)",
    [OWNER_USERNAME, hash]
  );
  console.log(`Initial owner created: ${OWNER_USERNAME}`);
}

app.get("/healthz", (_req, res) => res.status(200).json({ ok: true }));

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({
      username: z.string().trim().min(1).max(64),
      password: z.string().min(1).max(200)
    }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "بيانات الدخول غير صالحة." });

    const result = await pool.query(
      "SELECT id, username, password_hash, role, status, balance_cents FROM admins WHERE LOWER(username)=LOWER($1)",
      [parsed.data.username]
    );
    const admin = result.rows[0];
    const valid = admin && await bcrypt.compare(parsed.data.password, admin.password_hash);
    if (!valid) return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة." });
    if (admin.status !== "active") return res.status(403).json({ error: "هذا الحساب موقوف." });

    await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
    req.session.admin = {
      id: admin.id,
      username: admin.username,
      role: admin.role || "Admin",
      status: admin.status,
      balance_cents: Number(admin.balance_cents || 0)
    };
    res.json({ ok: true, admin: req.session.admin });
  } catch (err) { next(err); }
});

app.post("/api/auth/logout", requireAuth, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie("rabh.sid", { httpOnly: true, sameSite: "strict", secure: isProd });
    res.json({ ok: true });
  });
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ admin: req.session.admin }));

app.get("/api/plans", requireAuth, async (_req, res, next) => {
  try {
    const r = await pool.query("SELECT code, label, days, price_cents, active FROM key_plans WHERE active=TRUE ORDER BY days ASC");
    res.json({ plans: r.rows });
  } catch (err) { next(err); }
});

// ================= OWNER ROUTES =================

app.get("/api/owner/overview", requireAuth, requireOwner, async (_req, res, next) => {
  try {
    const [adminsCount, keysStats, revenue] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total_admins, COALESCE(SUM(balance_cents),0)::bigint AS total_admins_balance_cents FROM admins WHERE role='Admin'"),
      pool.query(`SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status='active' AND (expires_at IS NULL OR expires_at>NOW()))::int AS active,
        COUNT(*) FILTER (WHERE status='revoked')::int AS revoked,
        COUNT(*) FILTER (WHERE status='expired' OR expires_at<=NOW())::int AS expired
        FROM license_keys`),
      pool.query("SELECT COALESCE(SUM(price_cents),0)::bigint AS spent_cents FROM license_keys WHERE created_by != $1", [req_owner_subquery()])
    ]);
    res.json({
      admins: adminsCount.rows[0],
      keys: keysStats.rows[0],
      spent_cents: Number(revenue.rows[0]?.spent_cents || 0)
    });
  } catch (err) { next(err); }
});

function req_owner_subquery() {
  return "00000000-0000-0000-0000-000000000000";
}

app.get("/api/owner/admins", requireAuth, requireOwner, async (_req, res, next) => {
  try {
    const r = await pool.query(`
      SELECT a.id, a.username, a.role, a.status, a.balance_cents, a.created_at,
             COUNT(k.id)::int AS keys_count,
             COALESCE(SUM(k.price_cents),0)::bigint AS spent_cents
      FROM admins a
      LEFT JOIN license_keys k ON k.created_by = a.id
      GROUP BY a.id
      ORDER BY a.created_at DESC
    `);
    res.json({ admins: r.rows });
  } catch (err) { next(err); }
});

app.post("/api/owner/admins", requireAuth, requireOwner, async (req, res, next) => {
  const parsed = z.object({
    username: z.string().trim().min(3).max(64),
    password: z.string().min(4).max(200),
    initial_balance_usd: z.coerce.number().min(0).max(1000000).default(0)
  }).safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({ error: "تحقق من اسم المستخدم، كلمة المرور، والرصيد الابتدائي." });
  }

  const initialCents = Math.round(parsed.data.initial_balance_usd * 100);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query("SELECT id FROM admins WHERE LOWER(username)=LOWER($1)", [parsed.data.username]);
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "اسم المستخدم موجود بالفعل." });
    }
    const hash = await bcrypt.hash(parsed.data.password, 12);
    const ins = await client.query(
      `INSERT INTO admins(username, password_hash, role, status, balance_cents)
       VALUES($1, $2, 'Admin', 'active', $3)
       RETURNING id, username, role, status, balance_cents, created_at`,
      [parsed.data.username, hash, initialCents]
    );
    const newAdmin = ins.rows[0];
    if (initialCents > 0) {
      await client.query(
        `INSERT INTO balance_transactions(admin_id, delta_cents, balance_after_cents, tx_type, reason, created_by)
         VALUES($1, $2, $3, 'initial', 'رصيد ابتدائي عند إنشاء الحساب', $4)`,
        [newAdmin.id, initialCents, initialCents, req.session.admin.id]
      );
    }
    await audit(client, {
      adminId: req.session.admin.id,
      action: "owner.admin_created",
      targetId: newAdmin.id,
      details: { username: newAdmin.username, initial_balance_cents: initialCents },
      ip: req.ip
    });
    await client.query("COMMIT");
    res.status(201).json({ ok: true, admin: newAdmin });
  } catch (err) {
    await client.query("ROLLBACK");
    if (err?.code === "23505") return res.status(409).json({ error: "اسم المستخدم موجود بالفعل." });
    next(err);
  } finally {
    client.release();
  }
});

app.post("/api/owner/admins/:id/balance", requireAuth, requireOwner, async (req, res, next) => {
  const parsed = z.object({
    amount_usd: z.coerce.number().refine(v => v !== 0, "المبلغ لا يمكن أن يكون صفراً").refine(v => Math.abs(v) <= 1000000, "المبلغ كبير جداً"),
    reason: z.string().trim().max(200).default("شحن/تعديل رصيد بواسطة الأونر")
  }).safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "أدخل مبلغاً صحيحاً (موجب للشحن أو سالب للخصم)." });
  }
  const deltaCents = Math.round(parsed.data.amount_usd * 100);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const r = await client.query("SELECT id, username, balance_cents FROM admins WHERE id=$1 FOR UPDATE", [req.params.id]);
    if (!r.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "الحساب غير موجود." });
    }
    const currentCents = Number(r.rows[0].balance_cents || 0);
    const nextCents = currentCents + deltaCents;
    if (nextCents < 0) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "الرصيد لا يكفي لهذا الخصم." });
    }
    await client.query("UPDATE admins SET balance_cents=$1 WHERE id=$2", [nextCents, req.params.id]);
    await client.query(
      `INSERT INTO balance_transactions(admin_id, delta_cents, balance_after_cents, tx_type, reason, created_by)
       VALUES($1, $2, $3, $4, $5, $6)`,
      [req.params.id, deltaCents, nextCents, deltaCents > 0 ? "topup" : "adjust", parsed.data.reason, req.session.admin.id]
    );
    await audit(client, {
      adminId: req.session.admin.id,
      action: "owner.balance_updated",
      targetId: req.params.id,
      details: { delta_cents: deltaCents, balance_after_cents: nextCents, reason: parsed.data.reason },
      ip: req.ip
    });
    await client.query("COMMIT");
    res.json({ ok: true, balance_cents: nextCents });
  } catch (err) {
    await client.query("ROLLBACK");
    next(err);
  } finally {
    client.release();
  }
});

app.delete("/api/owner/admins/:id", requireAuth, requireOwner, async (req, res, next) => {
  if (String(req.params.id) === String(req.session.admin.id)) {
    return res.status(400).json({ error: "لا يمكنك حذف حساب الأونر الحالي." });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const r = await client.query("SELECT id, username, role FROM admins WHERE id=$1 FOR UPDATE", [req.params.id]);
    if (!r.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "الحساب غير موجود." });
    }
    if (isOwner({ session: { admin: r.rows[0] } })) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "لا يمكن حذف حساب Owner." });
    }
    await client.query("UPDATE license_keys SET created_by=$1 WHERE created_by=$2", [req.session.admin.id, r.rows[0].id]);
    await client.query("DELETE FROM admins WHERE id=$1", [r.rows[0].id]);
    await audit(client, {
      adminId: req.session.admin.id,
      action: "owner.admin_deleted",
      targetId: r.rows[0].id,
      details: { username: r.rows[0].username },
      ip: req.ip
    });
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK");
    next(err);
  } finally {
    client.release();
  }
});

app.get("/api/owner/plans", requireAuth, requireOwner, async (_req, res, next) => {
  try {
    const r = await pool.query("SELECT code, label, days, price_cents, active FROM key_plans ORDER BY days ASC");
    res.json({ plans: r.rows });
  } catch (err) { next(err); }
});

app.put("/api/owner/plans/:code", requireAuth, requireOwner, async (req, res, next) => {
  const parsed = z.object({
    price_usd: z.coerce.number().min(0).max(10000),
    active: z.boolean().default(true)
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "سعر غير صالح." });
  const priceCents = Math.round(parsed.data.price_usd * 100);
  const r = await pool.query(
    "UPDATE key_plans SET price_cents=$1, active=$2 WHERE code=$3 RETURNING code, label, days, price_cents, active",
    [priceCents, parsed.data.active, req.params.code]
  );
  if (!r.rowCount) return res.status(404).json({ error: "الباقة غير موجودة." });
  res.json({ ok: true, plan: r.rows[0] });
});

// Owner can create free/direct keys
app.post("/api/owner/keys", requireAuth, requireOwner, async (req, res, next) => {
  const parsed = z.object({
    label: z.string().trim().max(120).default(""),
    days: z.coerce.number().int().min(0).max(3650).default(30),
    key_type: z.enum(ALLOWED_TYPES).default("VIP")
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "بيانات المفتاح غير صالحة." });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const key = makeKey();
    const id = randomUUID();
    const expiresAt = parsed.data.days === 0 ? null : new Date(Date.now() + parsed.data.days * 86400000);
    await client.query(
      `INSERT INTO license_keys(id, key_hash, key_prefix, label, key_type, price_cents, status, expires_at, created_by)
       VALUES($1,$2,$3,$4,$5,0,'active',$6,$7)`,
      [id, keyHash(key), key, parsed.data.label, parsed.data.key_type, expiresAt, req.session.admin.id]
    );
    await audit(client, {
      adminId: req.session.admin.id,
      action: "owner.key_created",
      targetId: id,
      details: { label: parsed.data.label, days: parsed.data.days, key_type: parsed.data.key_type },
      ip: req.ip
    });
    await client.query("COMMIT");
    res.status(201).json({ ok: true, key, record: { id, key_prefix: key, label: parsed.data.label, key_type: parsed.data.key_type, status: "active", expires_at: expiresAt } });
  } catch (err) {
    await client.query("ROLLBACK");
    next(err);
  } finally {
    client.release();
  }
});

app.get("/api/owner/transactions", requireAuth, requireOwner, async (_req, res, next) => {
  try {
    const r = await pool.query(`
      SELECT t.id, t.delta_cents, t.balance_after_cents, t.tx_type, t.reason, t.created_at,
             a.username AS admin_username, c.username AS created_by_username
      FROM balance_transactions t
      JOIN admins a ON a.id = t.admin_id
      LEFT JOIN admins c ON c.id = t.created_by
      ORDER BY t.created_at DESC LIMIT 200
    `);
    res.json({ transactions: r.rows });
  } catch (err) { next(err); }
});

// ================= ADMIN (RESELLER) ROUTES =================

app.get("/api/admin/me", requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query("SELECT id, username, role, status, balance_cents FROM admins WHERE id=$1", [req.session.admin.id]);
    const admin = r.rows[0];
    const stats = await pool.query(`
      SELECT
        COUNT(*)::int AS total_keys,
        COUNT(*) FILTER (WHERE status='active' AND (expires_at IS NULL OR expires_at>NOW()))::int AS active_keys,
        COALESCE(SUM(price_cents),0)::bigint AS total_spent_cents
      FROM license_keys WHERE created_by=$1
    `, [req.session.admin.id]);
    res.json({ admin, stats: stats.rows[0] });
  } catch (err) { next(err); }
});

app.post("/api/admin/keys/generate", requireAuth, async (req, res, next) => {
  const parsed = z.object({
    label: z.string().trim().max(120).default(""),
    plan_code: z.enum(["1d", "3d", "15d", "30d"]),
    key_type: z.enum(ALLOWED_TYPES).default("VIP")
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "اختر الاسم والمدة والنوع بشكل صحيح." });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const planRes = await client.query(
      "SELECT code, label, days, price_cents, active FROM key_plans WHERE code=$1 AND active=TRUE",
      [parsed.data.plan_code]
    );
    if (!planRes.rowCount) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "الباقة غير متاحة." });
    }
    const plan = planRes.rows[0];
    const priceCents = Number(plan.price_cents);

    const adminRes = await client.query(
      "SELECT id, username, balance_cents FROM admins WHERE id=$1 FOR UPDATE",
      [req.session.admin.id]
    );
    const currentBalance = Number(adminRes.rows[0]?.balance_cents || 0);
    if (currentBalance < priceCents) {
      await client.query("ROLLBACK");
      return res.status(402).json({
        error: `رصيدك غير كافٍ. سعر المفتاح $${(priceCents / 100).toFixed(2)} ورصيدك الحالي $${(currentBalance / 100).toFixed(2)}.`
      });
    }

    const nextBalance = currentBalance - priceCents;
    await client.query("UPDATE admins SET balance_cents=$1 WHERE id=$2", [nextBalance, req.session.admin.id]);

    const key = makeKey();
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + Number(plan.days) * 86400000);
    await client.query(
      `INSERT INTO license_keys(id, key_hash, key_prefix, label, key_type, price_cents, status, expires_at, created_by)
       VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8)`,
      [id, keyHash(key), key, parsed.data.label, parsed.data.key_type, priceCents, expiresAt, req.session.admin.id]
    );

    await client.query(
      `INSERT INTO balance_transactions(admin_id, delta_cents, balance_after_cents, tx_type, reason, key_id, created_by)
       VALUES($1, $2, $3, 'key_generate', $4, $5, $6)`,
      [req.session.admin.id, -priceCents, nextBalance, `توليد مفتاح ${parsed.data.key_type} (${plan.code})`, id, req.session.admin.id]
    );

    await audit(client, {
      adminId: req.session.admin.id,
      action: "admin.key_generated",
      targetId: id,
      details: { plan_code: plan.code, key_type: parsed.data.key_type, price_cents: priceCents, balance_after_cents: nextBalance },
      ip: req.ip
    });

    await client.query("COMMIT");
    res.status(201).json({
      ok: true,
      key,
      price_cents: priceCents,
      balance_cents: nextBalance,
      record: { id, key_prefix: key, label: parsed.data.label, key_type: parsed.data.key_type, price_cents: priceCents, status: "active", expires_at: expiresAt }
    });
  } catch (err) {
    await client.query("ROLLBACK");
    next(err);
  } finally {
    client.release();
  }
});

app.get("/api/keys", requireAuth, async (req, res, next) => {
  try {
    const r = isOwner(req)
      ? await pool.query(`
          SELECT k.id, k.key_prefix, k.label, k.key_type, k.price_cents, k.status, k.expires_at, k.created_at, a.username AS created_by_username
          FROM license_keys k LEFT JOIN admins a ON a.id = k.created_by
          ORDER BY k.created_at DESC LIMIT 300
        `)
      : await pool.query(`
          SELECT k.id, k.key_prefix, k.label, k.key_type, k.price_cents, k.status, k.expires_at, k.created_at, a.username AS created_by_username
          FROM license_keys k LEFT JOIN admins a ON a.id = k.created_by
          WHERE k.created_by = $1
          ORDER BY k.created_at DESC LIMIT 300
        `, [req.session.admin.id]);
    res.json({ keys: r.rows });
  } catch (err) { next(err); }
});

app.get("/api/admin/transactions", requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query(`
      SELECT id, delta_cents, balance_after_cents, tx_type, reason, created_at
      FROM balance_transactions WHERE admin_id=$1 ORDER BY created_at DESC LIMIT 100
    `, [req.session.admin.id]);
    res.json({ transactions: r.rows });
  } catch (err) { next(err); }
});

app.post("/api/validate", rateLimit({ windowMs: 60_000, limit: 60 }), async (req, res, next) => {
  const parsed = z.object({ key: z.string().trim().length(8) }).safeParse(req.body);
  if (!parsed.success || !safeKey(parsed.data.key)) return res.status(400).json({ valid: false });
  try {
    const r = await pool.query(
      "SELECT status, key_type, expires_at FROM license_keys WHERE key_hash=$1",
      [keyHash(parsed.data.key)]
    );
    const row = r.rows[0];
    const valid = !!row && row.status === "active" && (!row.expires_at || new Date(row.expires_at) > new Date());
    res.json({ valid, keyType: valid ? row.key_type : null, expiresAt: valid ? row.expires_at : null });
  } catch (err) { next(err); }
});

app.get("/owner", (_req, res) => res.sendFile(path.join(__dirname, "owner.html")));
app.get("/admin", (_req, res) => res.sendFile(path.join(__dirname, "admin.html")));
app.use(express.static(__dirname, { index: "index.html", maxAge: 0 }));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "حدث خطأ داخلي في الخادم." });
});

async function start() {
  await initDb();
  await seedOwner();
  const server = app.listen(PORT, () => console.log(`RABH VIP Reseller System listening on ${PORT}`));
  const shutdown = () => server.close(() => pool.end().finally(() => process.exit(0)));
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

start().catch((err) => {
  console.error("Startup failed:", err);
  process.exit(1);
});
