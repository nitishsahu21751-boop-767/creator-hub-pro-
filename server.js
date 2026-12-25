require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const multer = require("multer");
const helmet = require("helmet");
const path = require("path");
const fs = require("fs");
const sqlite3 = require("sqlite3").verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const UPLOAD_DIR = path.join(__dirname, "uploads");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || !process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  console.error("Missing SESSION_SECRET, ADMIN_USERNAME or ADMIN_PASSWORD. Copy .env.example to .env and configure it.");
  process.exit(1);
}
if (process.env.ADMIN_PASSWORD.length < 12) {
  console.error("ADMIN_PASSWORD must be at least 12 characters. Set a new strong password in .env.");
  process.exit(1);
}

const db = new sqlite3.Database(path.join(DATA_DIR, "creatorhub.sqlite"));
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  db.run(`CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, icon TEXT DEFAULT '✨',
    description TEXT DEFAULT '', notes TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, category_id INTEGER NOT NULL,
    original_name TEXT NOT NULL, stored_name TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(category_id) REFERENCES categories(id) ON DELETE CASCADE
  )`);
  db.get("SELECT value FROM settings WHERE key='paused'", (err, row) => {
    if (!row) db.run("INSERT INTO settings(key,value) VALUES('paused','0')");
  });
  db.get("SELECT COUNT(*) AS n FROM categories", (err, row) => {
    if (!row || row.n === 0) {
      const starter = [
        ["Skills & ZIP","📦","ZIP skills, presets aur project files"],
        ["Prompts","✍️","AI prompts aur ready-made instructions"],
        ["Scripts","📝","Video scripts, stories aur dialogues"],
        ["Images","🖼️","Image ideas, references aur designs"],
        ["Voiceover","🎙️","Voiceover text aur audio files"],
        ["Video Tools","🎬","Video editing aur creation tools"],
        ["Thumbnails","🎨","YouTube thumbnails aur banner assets"],
        ["Other Tools","🧰","Baaki useful tools"]
      ];
      const stmt = db.prepare("INSERT INTO categories(name,icon,description) VALUES(?,?,?)");
      starter.forEach(c => stmt.run(c));
      stmt.finalize();
    }
  });
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

function adminOnly(req, res, next) {
  if (!req.session.admin) return res.status(401).json({ error: "Admin login required" });
  next();
}
function getPaused(cb) {
  db.get("SELECT value FROM settings WHERE key='paused'", (e, r) => cb(e, r?.value === "1"));
}
app.get("/api/status", (req, res) => getPaused((e, paused) => res.json({ paused })));
app.get("/api/categories", (req, res) => {
  db.all("SELECT id,name,icon,description,notes FROM categories ORDER BY id", (err, cats) => {
    if (err) return res.status(500).json({ error: "Could not load categories" });
    db.all("SELECT id,category_id,original_name FROM files ORDER BY id DESC", (e, files) => {
      res.json({ categories: cats.map(c => ({...c, files: files.filter(f => f.category_id === c.id)})) });
    });
  });
});
app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const okUser = username && username === process.env.ADMIN_USERNAME;
  const okPass = password && bcrypt.compareSync(password, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 10));
  if (!okUser || !okPass) return res.status(401).json({ error: "Username ya password galat hai" });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Login failed" });
    req.session.admin = true;
    res.json({ ok: true });
  });
});
app.post("/api/logout", adminOnly, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/me", (req, res) => res.json({ admin: !!req.session.admin }));
app.post("/api/pause", adminOnly, (req, res) => {
  const value = req.body.paused ? "1" : "0";
  db.run("UPDATE settings SET value=? WHERE key='paused'", [value], err => {
    if (err) return res.status(500).json({ error: "Could not update site status" });
    res.json({ paused: value === "1" });
  });
});
app.post("/api/categories", adminOnly, (req, res) => {
  const { name, icon = "✨", description = "" } = req.body || {};
  if (!name || !String(name).trim()) return res.status(400).json({ error: "Category name required" });
  db.run("INSERT INTO categories(name,icon,description) VALUES(?,?,?)",
    [String(name).trim().slice(0,70), String(icon).slice(0,8), String(description).slice(0,180)],
    function(err) { if (err) return res.status(500).json({error:"Could not create category"}); res.json({id:this.lastID}); });
});
app.delete("/api/categories/:id", adminOnly, (req, res) => {
  const id = Number(req.params.id);
  db.all("SELECT stored_name FROM files WHERE category_id=?", [id], (err, rows) => {
    (rows || []).forEach(r => { try { fs.unlinkSync(path.join(UPLOAD_DIR, r.stored_name)); } catch {} });
    db.run("DELETE FROM files WHERE category_id=?", [id], () =>
      db.run("DELETE FROM categories WHERE id=?", [id], () => res.json({ok:true})));
  });
});
app.put("/api/categories/:id", adminOnly, (req, res) => {
  const notes = String(req.body.notes || "").slice(0, 20000);
  db.run("UPDATE categories SET notes=? WHERE id=?", [notes, Number(req.params.id)],
    err => err ? res.status(500).json({error:"Save failed"}) : res.json({ok:true}));
});
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => cb(null, Date.now() + "-" + require("crypto").randomBytes(8).toString("hex") + path.extname(file.originalname).slice(0,12))
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024, files: 10 } });
app.post("/api/upload/:id", adminOnly, upload.array("files", 10), (req, res) => {
  const id = Number(req.params.id);
  db.get("SELECT id FROM categories WHERE id=?", [id], (err, cat) => {
    if (!cat) return res.status(404).json({error:"Category not found"});
    const stmt = db.prepare("INSERT INTO files(category_id,original_name,stored_name) VALUES(?,?,?)");
    (req.files || []).forEach(f => stmt.run(id, f.originalname.slice(0,240), f.filename));
    stmt.finalize(() => res.json({ok:true}));
  });
});
app.get("/files/:id", (req, res) => {
  db.get("SELECT original_name,stored_name FROM files WHERE id=?", [Number(req.params.id)], (err, row) => {
    if (!row) return res.sendStatus(404);
    res.download(path.join(UPLOAD_DIR, row.stored_name), row.original_name);
  });
});
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, () => console.log(`Creator Hub running on port ${PORT}`));
