"use strict";

require("dotenv").config();

const express    = require("express");
const helmet     = require("helmet");
const cors       = require("cors");
const rateLimit  = require("express-rate-limit");
const Database   = require("better-sqlite3");
const bcrypt     = require("bcryptjs");
const jwt        = require("jsonwebtoken");
const path       = require("path");
const fs         = require("fs");
const multer     = require("multer");

const PORT       = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const SALT       = 12;

if (!JWT_SECRET) {
  console.error("\n  FATAL: JWT_SECRET is not set.");
  console.error("  1. Copy .env.example to .env");
  console.error("  2. Set a long random value for JWT_SECRET");
  console.error("  3. Restart the server.\n");
  process.exit(1);
}

/* ── Database ──────────────────────────────────────────────────────────────── */

const db = new Database(path.join(__dirname, "lawyer_portal.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    firstName  TEXT    NOT NULL,
    lastName   TEXT    NOT NULL,
    officeName TEXT    NOT NULL,
    email      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    phone      TEXT    NOT NULL,
    password   TEXT    NOT NULL,
    createdAt  TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS cases (
    id         TEXT    PRIMARY KEY,
    userId     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    courtType  TEXT    NOT NULL,
    courtName  TEXT    NOT NULL,
    regNo      TEXT    NOT NULL,
    caseNo     TEXT    NOT NULL,
    caseTitle  TEXT    NOT NULL,
    caseType   TEXT    NOT NULL,
    clientRef  TEXT    NOT NULL,
    cellNo     TEXT    NOT NULL,
    diary      TEXT    NOT NULL DEFAULT '{}',
    createdAt  TEXT    NOT NULL DEFAULT (datetime('now')),
    updatedAt  TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_cases_user ON cases (userId);

  CREATE TABLE IF NOT EXISTS case_files (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    caseId     TEXT    NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    userId     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fileName   TEXT    NOT NULL,
    origName   TEXT    NOT NULL,
    mimeType   TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    uploadedAt TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_files_case ON case_files (caseId);
`);

/* ── File Uploads ──────────────────────────────────────────────────────────── */

const uploadsDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

const multerStorage = multer.diskStorage({
  destination: uploadsDir,
  filename: function (req, file, cb) {
    const unique = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, unique + path.extname(file.originalname));
  }
});

const ALLOWED_EXTS = /\.(jpg|jpeg|png|gif|webp|pdf|doc|docx|txt|xls|xlsx)$/i;

const upload = multer({
  storage: multerStorage,
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: function (req, file, cb) {
    if (ALLOWED_EXTS.test(path.extname(file.originalname))) cb(null, true);
    else cb(new Error("File type not allowed. Accepted: images, PDF, Word, Excel, TXT."));
  }
});

/* ── Express App ───────────────────────────────────────────────────────────── */

const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc:   ["'self'", "'unsafe-inline'"],
      scriptSrc:  ["'self'"],
      imgSrc:     ["'self'", "data:"],
      fontSrc:    ["'self'"],
    }
  }
}));

app.use(cors({ origin: `http://localhost:${PORT}`, credentials: true }));
app.use(express.json({ limit: "50kb" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again in 15 minutes." }
});

/* ── Auth Middleware ───────────────────────────────────────────────────────── */

function requireAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Authentication required." });
  }
  try {
    const payload = jwt.verify(auth.slice(7), JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: "Session expired. Please log in again." });
  }
}

/* ── Auth Routes ───────────────────────────────────────────────────────────── */

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const { firstName, lastName, officeName, email, phoneNumber, password } = req.body;

    if (!firstName?.trim() || !lastName?.trim() || !officeName?.trim() ||
        !email?.trim() || !phoneNumber?.trim() || !password) {
      return res.status(400).json({ error: "All fields are required." });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Invalid email address." });
    }

    if (!/^(\+92|92|0)3[0-9]{9}$/.test(phoneNumber.trim())) {
      return res.status(400).json({
        error: "Enter a valid Pakistani phone number (e.g. 03XXXXXXXXX)."
      });
    }

    if (
      password.length < 8 ||
      !/[A-Z]/.test(password) ||
      !/[a-z]/.test(password) ||
      !/[0-9]/.test(password) ||
      !/[^A-Za-z0-9]/.test(password)
    ) {
      return res.status(400).json({
        error: "Password must be 8+ characters with uppercase, lowercase, number, and symbol."
      });
    }

    const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email.trim());
    if (existing) {
      return res.status(409).json({ error: "An account with this email already exists." });
    }

    const hashed = await bcrypt.hash(password, SALT);

    db.prepare(
      "INSERT INTO users (firstName, lastName, officeName, email, phone, password) VALUES (?, ?, ?, ?, ?, ?)"
    ).run(
      firstName.trim(), lastName.trim(), officeName.trim(),
      email.trim().toLowerCase(), phoneNumber.trim(), hashed
    );

    return res.status(201).json({ message: "Account created successfully." });
  } catch (err) {
    console.error("Register error:", err.message);
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email?.trim() || !password) {
      return res.status(400).json({ error: "Email and password are required." });
    }

    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email.trim().toLowerCase());

    /* Always run bcrypt to prevent timing-based user enumeration */
    const dummyHash = "$2a$12$invalidsaltinvalidsaltinvalidsaltinvalidsaltinvalid";
    const match     = user
      ? await bcrypt.compare(password, user.password)
      : await bcrypt.compare(password, dummyHash).then(() => false);

    if (!user || !match) {
      return res.status(401).json({ error: "Invalid email or password." });
    }

    const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: "8h" });

    return res.json({
      token,
      user: {
        id:         user.id,
        firstName:  user.firstName,
        lastName:   user.lastName,
        officeName: user.officeName,
        email:      user.email
      }
    });
  } catch (err) {
    console.error("Login error:", err.message);
    return res.status(500).json({ error: "Server error. Please try again." });
  }
});

app.get("/api/auth/verify", requireAuth, (req, res) => {
  const user = db.prepare(
    "SELECT id, firstName, lastName, officeName, email FROM users WHERE id = ?"
  ).get(req.userId);

  if (!user) return res.status(404).json({ error: "User not found." });
  return res.json({ user });
});

app.post("/api/auth/verify-password", authLimiter, requireAuth, async (req, res) => {
  try {
    const { password } = req.body;
    if (!password) return res.status(400).json({ error: "Password is required." });

    const user = db.prepare("SELECT password FROM users WHERE id = ?").get(req.userId);
    if (!user) return res.status(404).json({ error: "User not found." });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: "Incorrect password." });

    return res.json({ valid: true });
  } catch (err) {
    console.error("Verify password error:", err.message);
    return res.status(500).json({ error: "Server error." });
  }
});

/* ── Case Routes ───────────────────────────────────────────────────────────── */

app.get("/api/cases", requireAuth, (req, res) => {
  const rows  = db.prepare(
    "SELECT * FROM cases WHERE userId = ? ORDER BY createdAt DESC"
  ).all(req.userId);

  const cases = rows.map(r => ({ ...r, diary: JSON.parse(r.diary || "{}") }));
  return res.json({ cases });
});

app.post("/api/cases", requireAuth, (req, res) => {
  try {
    const {
      id, courtType, courtName, regNo, caseNo,
      caseTitle, caseType, clientRef, cellNo, diary, createdAt
    } = req.body;

    if (!id || !courtType || !courtName || !regNo || !caseNo ||
        !caseTitle || !caseType || !clientRef || !cellNo) {
      return res.status(400).json({ error: "All case fields are required." });
    }

    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO cases
        (id, userId, courtType, courtName, regNo, caseNo, caseTitle, caseType, clientRef, cellNo, diary, createdAt, updatedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id, req.userId, courtType, courtName, regNo, caseNo,
      caseTitle, caseType, clientRef, cellNo,
      JSON.stringify(diary || {}), createdAt || now, now
    );

    return res.status(201).json({ message: "Case created." });
  } catch (err) {
    console.error("Create case error:", err.message);
    return res.status(500).json({ error: "Server error." });
  }
});

app.put("/api/cases/:id", requireAuth, (req, res) => {
  try {
    const { diary } = req.body;
    const now       = new Date().toISOString();

    const result = db.prepare(
      "UPDATE cases SET diary = ?, updatedAt = ? WHERE id = ? AND userId = ?"
    ).run(JSON.stringify(diary || {}), now, req.params.id, req.userId);

    if (result.changes === 0) return res.status(404).json({ error: "Case not found." });
    return res.json({ message: "Case updated." });
  } catch (err) {
    console.error("Update case error:", err.message);
    return res.status(500).json({ error: "Server error." });
  }
});

app.delete("/api/cases/:id", requireAuth, (req, res) => {
  const result = db.prepare(
    "DELETE FROM cases WHERE id = ? AND userId = ?"
  ).run(req.params.id, req.userId);

  if (result.changes === 0) return res.status(404).json({ error: "Case not found." });
  return res.json({ message: "Case deleted." });
});

/* ── Case File Routes ──────────────────────────────────────────────────────── */

app.post("/api/cases/:id/files", requireAuth, function (req, res, next) {
  upload.single("file")(req, res, function (err) {
    if (err) return res.status(400).json({ error: err.message });

    if (!req.file) return res.status(400).json({ error: "No file uploaded." });

    const c = db.prepare("SELECT id FROM cases WHERE id = ? AND userId = ?").get(req.params.id, req.userId);
    if (!c) {
      fs.unlink(req.file.path, () => {});
      return res.status(404).json({ error: "Case not found." });
    }

    db.prepare(
      "INSERT INTO case_files (caseId, userId, fileName, origName, mimeType, size) VALUES (?, ?, ?, ?, ?, ?)"
    ).run(req.params.id, req.userId, req.file.filename, req.file.originalname, req.file.mimetype, req.file.size);

    return res.status(201).json({ message: "File uploaded." });
  });
});

app.get("/api/cases/:id/files", requireAuth, (req, res) => {
  const c = db.prepare("SELECT id FROM cases WHERE id = ? AND userId = ?").get(req.params.id, req.userId);
  if (!c) return res.status(404).json({ error: "Case not found." });

  const files = db.prepare(
    "SELECT id, fileName, origName, mimeType, size, uploadedAt FROM case_files WHERE caseId = ? AND userId = ? ORDER BY uploadedAt DESC"
  ).all(req.params.id, req.userId);

  return res.json({ files });
});

app.delete("/api/cases/:id/files/:fileId", requireAuth, (req, res) => {
  const file = db.prepare(
    "SELECT * FROM case_files WHERE id = ? AND caseId = ? AND userId = ?"
  ).get(req.params.fileId, req.params.id, req.userId);

  if (!file) return res.status(404).json({ error: "File not found." });

  fs.unlink(path.join(uploadsDir, file.fileName), () => {});
  db.prepare("DELETE FROM case_files WHERE id = ?").run(req.params.fileId);

  return res.json({ message: "File deleted." });
});

app.get("/api/uploads/:filename", requireAuth, (req, res) => {
  const filename = path.basename(req.params.filename);
  const file = db.prepare("SELECT * FROM case_files WHERE fileName = ? AND userId = ?").get(filename, req.userId);
  if (!file) return res.status(404).json({ error: "File not found." });

  res.sendFile(path.join(uploadsDir, filename));
});

/* ── Health Check ──────────────────────────────────────────────────────────── */

app.get("/api/health", (req, res) => res.json({ status: "ok" }));

/* ── Serve Frontend Static Files ───────────────────────────────────────────── */

app.use(express.static(path.join(__dirname), { extensions: ["html"] }));

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

/* ── Global Error Handler ──────────────────────────────────────────────────── */

app.use((err, req, res, next) => {
  console.error("Unhandled error:", err.message);
  res.status(500).json({ error: "Internal server error." });
});

/* ── Start Server ──────────────────────────────────────────────────────────── */

app.listen(PORT, () => {
  console.log("\n  ╔══════════════════════════════════════════╗");
  console.log("  ║      LAWYER PORTAL — SERVER RUNNING      ║");
  console.log(`  ║   Open:  http://localhost:${PORT}             ║`);
  console.log("  ║   Stop:  Ctrl + C                         ║");
  console.log("  ╚══════════════════════════════════════════╝\n");
});
