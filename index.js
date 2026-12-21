require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const admin = require("firebase-admin");

const app = express();
app.use(express.json({ limit: "32kb" }));
app.use(express.static(path.join(__dirname, "public")));

const OWNER = process.env.OWNER || "@vampire_x04";
const POWERED_BY = "𝐕𝚨𝐌𝚸𝚰𝐑𝚬 ~ ꭗ‌𝐃 ™|";
const POWERED_BY_STORE = "t.me/vampire_x04";
const SUPPORTED = ["json", "mongodb", "mysql", "postgres", "supabase", "redis", "rest", "libsql", "sqlite"];

function required(name) {
  if (!process.env[name]) throw new Error(`Missing environment variable: ${name}`);
  return process.env[name];
}

if (!admin.apps.length) {
  const privateKey = required("FIREBASE_PRIVATE_KEY")
    .replace(/^["']|["']$/g, "")
    .replace(/\\n/g, "\n")
    .replace(/\r/g, "")
    .trim();

  if (
    !privateKey.includes("-----BEGIN PRIVATE KEY-----") ||
    !privateKey.includes("-----END PRIVATE KEY-----")
  ) {
    throw new Error("Invalid FIREBASE_PRIVATE_KEY format");
  }

  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: required("FIREBASE_PROJECT_ID"),
      clientEmail: required("FIREBASE_CLIENT_EMAIL"),
      privateKey
    })
  });
}
const firestore = admin.firestore();
const keysCol = firestore.collection("api_keys");
const dbCol = firestore.collection("db_connections");

const sha256 = value => crypto.createHash("sha256").update(value).digest("hex");
const safeEqual = (a, b) => {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
const adminOK = req => safeEqual(req.get("x-admin-password"), process.env.ADMIN_PASSWORD);

function adminOnly(req, res, next) {
  if (!process.env.ADMIN_PASSWORD || !adminOK(req)) {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }
  next();
}

function encryptionKey() {
  const raw = required("DB_CONFIG_ENCRYPTION_KEY");
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) throw new Error("DB_CONFIG_ENCRYPTION_KEY must be a base64-encoded 32-byte key");
  return key;
}
function encryptConfig(config) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(config), "utf8"), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: encrypted.toString("base64")
  };
}
function decryptConfig(payload) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey(), Buffer.from(payload.iv, "base64"));
  decipher.setAuthTag(Buffer.from(payload.tag, "base64"));
  return JSON.parse(Buffer.concat([
    decipher.update(Buffer.from(payload.data, "base64")),
    decipher.final()
  ]).toString("utf8"));
}

function validRecord(record, requestedNum) {
  if (!record || String(record.num || "") !== String(requestedNum)) return null;
  return {
    num: String(record.num),
    name: record.name ?? "Demo User",
    fname: record.fname ?? null,
    address: record.address ?? "Synthetic Demo Address",
    circle: record.circle ?? "DEMO CIRCLE",
    email: record.email ?? null,
    aadhar: null,
    alt: null
  };
}

async function findRecord(num, cfg) {
  const type = cfg.type;

  if (type === "json") {
    if (!cfg.file) throw new Error("JSON config requires file");
    const records = JSON.parse(fs.readFileSync(path.resolve(cfg.file), "utf8"));
    return records.find(r => String(r.num) === String(num)) || null;
  }

  if (type === "mongodb") {
    const { MongoClient } = require("mongodb");
    const client = new MongoClient(cfg.uri);
    try {
      await client.connect();
      return await client.db(cfg.database).collection(cfg.collection || "demo_records")
        .findOne({ num: String(num) }, { projection: { _id: 0 } });
    } finally { await client.close(); }
  }

  if (type === "mysql") {
    const mysql = require("mysql2/promise");
    if (!/^[A-Za-z0-9_]+$/.test(cfg.table || "demo_records")) throw new Error("Invalid table name");
    const pool = mysql.createPool({
      host: cfg.host, port: Number(cfg.port || 3306), user: cfg.user,
      password: cfg.password, database: cfg.database, connectionLimit: 2
    });
    try {
      const table = cfg.table || "demo_records";
      const [rows] = await pool.execute(
        `SELECT num,name,fname,address,circle,email FROM \`${table}\` WHERE num = ? LIMIT 1`,
        [String(num)]
      );
      return rows[0] || null;
    } finally { await pool.end(); }
  }

  if (type === "postgres") {
    const { Pool } = require("pg");
    if (!/^[A-Za-z0-9_]+$/.test(cfg.table || "demo_records")) throw new Error("Invalid table name");
    const pool = new Pool({ connectionString: cfg.connectionString, max: 2, ssl: cfg.ssl ? { rejectUnauthorized: true } : false });
    try {
      const table = cfg.table || "demo_records";
      const result = await pool.query(
        `SELECT num,name,fname,address,circle,email FROM "${table}" WHERE num = $1 LIMIT 1`,
        [String(num)]
      );
      return result.rows[0] || null;
    } finally { await pool.end(); }
  }

  if (type === "supabase") {
    const { createClient } = require("@supabase/supabase-js");
    const supabase = createClient(cfg.url, cfg.serviceRoleKey);
    const { data, error } = await supabase.from(cfg.table || "demo_records")
      .select("num,name,fname,address,circle,email")
      .eq("num", String(num)).limit(1).maybeSingle();
    if (error) throw error;
    return data || null;
  }

  if (type === "redis") {
    const { Redis } = require("@upstash/redis");
    const redis = new Redis({ url: cfg.url, token: cfg.token });
    return await redis.get(`${cfg.prefix || "demo_record:"}${num}`);
  }

  if (type === "rest") {
    const endpoint = new URL(cfg.url);
    if (endpoint.protocol !== "https:") throw new Error("REST database URL must use HTTPS");
    endpoint.searchParams.set("num", String(num));
    const headers = {};
    if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
    const response = await fetch(endpoint, { headers, signal: AbortSignal.timeout(8000) });
    if (!response.ok) throw new Error(`Records API returned ${response.status}`);
    const body = await response.json();
    return Array.isArray(body.result) ? body.result[0] || null : (body.record || body);
  }

  if (type === "libsql") {
    const { createClient } = require("@libsql/client");
    const client = createClient({ url: cfg.url, authToken: cfg.authToken });
    const table = cfg.table || "demo_records";
    if (!/^[A-Za-z0-9_]+$/.test(table)) throw new Error("Invalid table name");
    const result = await client.execute({
      sql: `SELECT num,name,fname,address,circle,email FROM ${table} WHERE num = ? LIMIT 1`,
      args: [String(num)]
    });
    return result.rows[0] || null;
  }

  if (type === "sqlite") {
    const sqlite3 = require("sqlite3").verbose();
    const table = cfg.table || "demo_records";
    if (!/^[A-Za-z0-9_]+$/.test(table)) throw new Error("Invalid table name");
    return await new Promise((resolve, reject) => {
      const db = new sqlite3.Database(cfg.file, sqlite3.OPEN_READONLY, err => {
        if (err) return reject(err);
        db.get(`SELECT num,name,fname,address,circle,email FROM ${table} WHERE num = ? LIMIT 1`,
          [String(num)], (queryErr, row) => {
            db.close();
            if (queryErr) reject(queryErr); else resolve(row || null);
          });
      });
    });
  }
  throw new Error("Unsupported database type");
}

async function getActiveDatabase() {
  const snap = await dbCol.where("active", "==", true).limit(1).get();
  if (snap.empty) return null;
  const doc = snap.docs[0];
  return { id: doc.id, ...decryptConfig(doc.data().encrypted_config) };
}

app.get("/", (_req, res) => res.json({
  success: true,
  name: "VAMPIRE Num2Info Educational Demo API",
  owner: OWNER,
  powered_by: POWERED_BY,
  powered_by_store: POWERED_BY_STORE,
  demo: true
}));

app.get("/admin", (_req, res) => res.sendFile(path.join(__dirname, "public", "admin.html")));

app.post("/admin/api/generate", adminOnly, async (req, res) => {
  try {
    const days = Number(req.body.days), limit = Number(req.body.limit);
    if (!Number.isInteger(days) || days < 1 || days > 365) return res.status(400).json({ success:false, message:"Validity must be 1–365 days" });
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000000) return res.status(400).json({ success:false, message:"Limit must be 1–1,000,000" });
    const rawKey = `VAMP-${crypto.randomBytes(18).toString("hex").toUpperCase()}`;
    const now = Date.now(), expiresAt = now + days * 86400000;
    await keysCol.doc(sha256(rawKey)).create({
      key_hash: sha256(rawKey), status:"active", limit, used:0,
      created_at:admin.firestore.Timestamp.fromMillis(now),
      expires_at:admin.firestore.Timestamp.fromMillis(expiresAt)
    });
    res.json({ success:true, key:rawKey, limit, used:0, remaining:limit, expires_at:new Date(expiresAt).toISOString() });
  } catch (err) {
    console.error("Generate key error:", err.message);
    res.status(500).json({ success:false, message:"Could not generate key" });
  }
});

app.get("/admin/api/keys", adminOnly, async (_req, res) => {
  try {
    const snap = await keysCol.orderBy("created_at","desc").limit(300).get();
    const keys = snap.docs.map(doc => {
      const d = doc.data(), expiry = d.expires_at?.toDate?.() || new Date(0);
      return { id:doc.id, status:d.status === "active" && expiry.getTime() > Date.now() ? "active":"expired",
        limit:d.limit, used:d.used, remaining:Math.max(0,d.limit-d.used), expires_at:expiry.toISOString() };
    });
    res.json({ success:true, keys });
  } catch (err) { console.error(err.message); res.status(500).json({ success:false, message:"Could not list keys" }); }
});

app.delete("/admin/api/keys/:id", adminOnly, async (req, res) => {
  try {
    if (!/^[a-f0-9]{64}$/.test(req.params.id)) return res.status(400).json({success:false,message:"Invalid key ID"});
    await keysCol.doc(req.params.id).delete();
    res.json({success:true,message:"Key revoked"});
  } catch (err) { res.status(500).json({success:false,message:"Could not revoke key"}); }
});

// Database connections are encrypted at rest in Firestore.
app.get("/admin/api/databases", adminOnly, async (_req, res) => {
  try {
    const snap = await dbCol.orderBy("created_at","desc").limit(100).get();
    const databases = snap.docs.map(doc => {
      const d = doc.data();
      return { id:doc.id, name:d.name, type:d.type, active:!!d.active, created_at:d.created_at?.toDate?.().toISOString() };
    });
    res.json({success:true, databases});
  } catch (err) { console.error(err.message); res.status(500).json({success:false,message:"Could not list databases"}); }
});

app.post("/admin/api/databases", adminOnly, async (req, res) => {
  try {
    const { name, type, config } = req.body || {};
    if (typeof name !== "string" || !name.trim() || name.length > 60) return res.status(400).json({success:false,message:"Enter a database name (max 60 characters)"});
    if (!SUPPORTED.includes(type)) return res.status(400).json({success:false,message:"Unsupported database type"});
    if (!config || typeof config !== "object" || Array.isArray(config)) return res.status(400).json({success:false,message:"Database config must be a JSON object"});
    const id = crypto.randomUUID();
    await dbCol.doc(id).create({
      name:name.trim(), type, active:false,
      encrypted_config:encryptConfig({type,...config}),
      created_at:admin.firestore.FieldValue.serverTimestamp()
    });
    res.json({success:true,id,message:"Database connection saved. Select it as active to use it."});
  } catch (err) {
    console.error("Add database error:", err.message);
    res.status(500).json({success:false,message:"Could not save database. Check encryption key and configuration."});
  }
});

app.post("/admin/api/databases/:id/activate", adminOnly, async (req, res) => {
  try {
    const target = dbCol.doc(req.params.id);
    const targetSnap = await target.get();
    if (!targetSnap.exists) return res.status(404).json({success:false,message:"Database not found"});
    const batch = firestore.batch();
    const activeSnap = await dbCol.where("active","==",true).get();
    activeSnap.docs.forEach(doc => batch.update(doc.ref,{active:false}));
    batch.update(target,{active:true});
    await batch.commit();
    res.json({success:true,message:"Active database updated"});
  } catch (err) { console.error(err.message); res.status(500).json({success:false,message:"Could not activate database"}); }
});

app.delete("/admin/api/databases/:id", adminOnly, async (req, res) => {
  try {
    await dbCol.doc(req.params.id).delete();
    res.json({success:true,message:"Database connection removed"});
  } catch (err) { res.status(500).json({success:false,message:"Could not remove database"}); }
});

app.post("/admin/api/databases/:id/test", adminOnly, async (req, res) => {
  try {
    const snap = await dbCol.doc(req.params.id).get();
    if (!snap.exists) return res.status(404).json({success:false,message:"Database not found"});
    const cfg = decryptConfig(snap.data().encrypted_config);
    const sampleNum = String(req.body?.num || "9999999999");
    const record = await findRecord(sampleNum,cfg);
    res.json({success:true,connected:true,record_found:!!validRecord(record,sampleNum),message:"Connection query completed"});
  } catch (err) {
    console.error("Database test error:",err.message);
    res.status(400).json({success:false,connected:false,message:"Connection test failed. Check the configuration and database schema."});
  }
});

app.get("/api/num2info", async (req, res) => {
  try {
    const {key,num} = req.query;
    if (typeof key !== "string" || !key || typeof num !== "string" || !/^\d{10}$/.test(num)) {
      return res.status(400).json({success:false,message:"Provide an API key and a 10-digit synthetic demo number"});
    }
    const ref = keysCol.doc(sha256(key));
    const info = await firestore.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) return {error:"invalid"};
      const d = snap.data(), expiry = d.expires_at?.toMillis?.() || 0;
      if (d.status !== "active" || expiry <= Date.now()) return {error:"expired"};
      if (d.used >= d.limit) return {error:"limit"};
      const used = d.used + 1;
      tx.update(ref,{used});
      return {used,limit:d.limit,remaining:d.limit-used,expires:new Date(expiry).toISOString().replace("T"," ").slice(0,19)};
    });
    if (info.error === "invalid") return res.status(401).json({success:false,message:"Invalid API key"});
    if (info.error === "expired") return res.status(403).json({success:false,message:"API key expired or revoked"});
    if (info.error === "limit") return res.status(429).json({success:false,message:"Request limit exceeded"});

    const cfg = await getActiveDatabase();
    if (!cfg) return res.status(503).json({success:false,message:"No external database is active. Configure one in /admin."});
    const record = validRecord(await findRecord(num,cfg),num);
    res.json({
      Dev:OWNER, owner:OWNER, powered_by:POWERED_BY, powered_by_store:POWERED_BY_STORE,
      key_info:{Key:key,expires:info.expires,limit:info.limit,remaining:info.remaining,used:info.used},
      result:record?[record]:[], success:true, demo:true, version:"69"
    });
  } catch (err) {
    console.error("Lookup error:",err.message);
    res.status(500).json({success:false,message:"Database lookup failed"});
  }
});

module.exports = app;
if (require.main === module) app.listen(Number(process.env.PORT || 3000),()=>console.log("VAMPIRE demo API running"));
