/* =========================================================
   EXAMEN BACHOR — Serveur Node.js + Express + TiDB (MySQL)
   =========================================================
   Ce serveur :
   - héberge le site (dossier /public)
   - gère l'inscription / connexion (mots de passe chiffrés)
   - enregistre les commandes dans la base TiDB
   - fournit un espace administrateur protégé
   ========================================================= */

require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-please';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin';

// Prix officiels (en FCFA) — calculés cote serveur, jamais d'apres le client
const PRICES = { simple: 1700, corrige: 2100 };

/* ---------- Securite de base ---------- */
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname)));

// Anti force-brute : limite les tentatives sur les routes sensibles
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Trop de tentatives. Reessaie dans quelques minutes." }
});

/* ---------- Connexion a la base TiDB ---------- */
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT) || 4000,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'test',
  waitForConnections: true,
  connectionLimit: 10,
  maxIdle: 5,
  idleTimeout: 60000,
  enableKeepAlive: true,
  ssl: { minVersion: 'TLSv1.2', rejectUnauthorized: true } // TiDB exige TLS
});

/* ---------- Creation automatique des tables ---------- */
async function initDb() {
  const conn = await pool.getConnection();
  try {
    await conn.query(`
      CREATE TABLE IF NOT EXISTS users (
        id BIGINT PRIMARY KEY AUTO_INCREMENT,
        name VARCHAR(120) NOT NULL,
        phone VARCHAR(40) NOT NULL UNIQUE,
        email VARCHAR(160),
        password_hash VARCHAR(120) NOT NULL,
        reception_name VARCHAR(120),
        reception_phone VARCHAR(40),
        reception_phone2 VARCHAR(40),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);
    await conn.query(`
      CREATE TABLE IF NOT EXISTS orders (
        id BIGINT PRIMARY KEY AUTO_INCREMENT,
        ref VARCHAR(40) NOT NULL UNIQUE,
        user_id BIGINT NOT NULL,
        reception_name VARCHAR(120),
        reception_phone VARCHAR(40),
        reception_phone2 VARCHAR(40),
        level VARCHAR(40),
        serie VARCHAR(80),
        items JSON NOT NULL,
        total INT NOT NULL,
        pay_method VARCHAR(40),
        status VARCHAR(60) DEFAULT 'En attente de paiement',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_user (user_id)
      )
    `);
    await conn.query(`
      CREATE TABLE IF NOT EXISTS admin_log (
        id BIGINT PRIMARY KEY AUTO_INCREMENT,
        action VARCHAR(255),
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);
    console.log('Tables verifiees / creees avec succes.');
  } finally {
    conn.release();
  }
}

/* ---------- Outils ---------- */
function sign(payload) { return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' }); }

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Non connecte.' });
  try {
    const data = jwt.verify(token, JWT_SECRET);
    if (data.role !== 'user') return res.status(403).json({ error: 'Acces refuse.' });
    req.userId = data.id;
    next();
  } catch { return res.status(401).json({ error: 'Session invalide.' }); }
}

function adminAuth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Non connecte.' });
  try {
    const data = jwt.verify(token, JWT_SECRET);
    if (data.role !== 'admin') return res.status(403).json({ error: 'Acces refuse.' });
    next();
  } catch { return res.status(401).json({ error: 'Session invalide.' }); }
}

function genRef() {
  return 'BACHOR-' + Date.now().toString().slice(-6) + '-' + Math.floor(Math.random() * 900 + 100);
}

/* =========================================================
   ROUTES UTILISATEUR
   ========================================================= */

// Inscription
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    let { name, phone, password, email } = req.body || {};
    name = (name || '').trim(); phone = (phone || '').trim(); email = (email || '').trim();
    if (!name || !phone || !password) return res.status(400).json({ error: 'Nom, numero WhatsApp et mot de passe obligatoires.' });
    if (password.length < 4) return res.status(400).json({ error: 'Mot de passe trop court (4 caracteres minimum).' });

    const [exists] = await pool.execute('SELECT id FROM users WHERE phone = ?', [phone]);
    if (exists.length) return res.status(409).json({ error: 'Ce numero WhatsApp a deja un compte.' });

    const hash = await bcrypt.hash(password, 10);
    const [r] = await pool.execute(
      'INSERT INTO users (name, phone, email, password_hash) VALUES (?, ?, ?, ?)',
      [name, phone, email || null, hash]
    );
    const token = sign({ id: r.insertId, role: 'user' });
    res.json({ token, user: { id: r.insertId, name, phone, email } });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erreur serveur.' }); }
});

// Connexion (numero WhatsApp OU e-mail + mot de passe)
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { identifier, password } = req.body || {};
    if (!identifier || !password) return res.status(400).json({ error: 'Identifiant et mot de passe requis.' });
    const [rows] = await pool.execute(
      'SELECT * FROM users WHERE phone = ? OR (email IS NOT NULL AND email = ?) LIMIT 1',
      [identifier.trim(), identifier.trim()]
    );
    const u = rows[0];
    if (!u) return res.status(401).json({ error: 'Identifiants incorrects.' });
    const ok = await bcrypt.compare(password, u.password_hash);
    if (!ok) return res.status(401).json({ error: 'Identifiants incorrects.' });
    const token = sign({ id: u.id, role: 'user' });
    res.json({
      token,
      user: { id: u.id, name: u.name, phone: u.phone, email: u.email },
      reception: u.reception_phone ? { name: u.reception_name, phone: u.reception_phone, phone2: u.reception_phone2 } : null
    });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erreur serveur.' }); }
});

// Mes infos
app.get('/api/me', auth, async (req, res) => {
  const [rows] = await pool.execute('SELECT id, name, phone, email, reception_name, reception_phone, reception_phone2 FROM users WHERE id = ?', [req.userId]);
  const u = rows[0];
  if (!u) return res.status(404).json({ error: 'Introuvable.' });
  res.json({
    user: { id: u.id, name: u.name, phone: u.phone, email: u.email },
    reception: u.reception_phone ? { name: u.reception_name, phone: u.reception_phone, phone2: u.reception_phone2 } : null
  });
});

// Enregistrer les infos de reception
app.post('/api/reception', auth, async (req, res) => {
  const { name, phone, phone2 } = req.body || {};
  if (!name || !phone) return res.status(400).json({ error: 'Nom et numero de reception obligatoires.' });
  await pool.execute(
    'UPDATE users SET reception_name = ?, reception_phone = ?, reception_phone2 = ? WHERE id = ?',
    [name.trim(), phone.trim(), (phone2 || '').trim() || null, req.userId]
  );
  res.json({ ok: true });
});

// Creer une commande (le total est recalcule cote serveur)
app.post('/api/orders', auth, async (req, res) => {
  try {
    const { level, serie, items, payMethod } = req.body || {};
    if (!Array.isArray(items) || !items.length) return res.status(400).json({ error: 'Panier vide.' });

    let total = 0;
    const clean = items.map(it => {
      const type = it.type === 'corrige' ? 'corrige' : 'simple';
      total += PRICES[type];
      return { serie: it.serie, matiere: it.matiere, type };
    });

    const [urows] = await pool.execute('SELECT * FROM users WHERE id = ?', [req.userId]);
    const u = urows[0];
    if (!u.reception_phone) return res.status(400).json({ error: "Renseigne d'abord tes infos de reception." });

    const ref = genRef();
    await pool.execute(
      `INSERT INTO orders (ref, user_id, reception_name, reception_phone, reception_phone2, level, serie, items, total, pay_method)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [ref, u.id, u.reception_name, u.reception_phone, u.reception_phone2, level || null, serie || null, JSON.stringify(clean), total, payMethod || null]
    );
    res.json({ ref, total, items: clean });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erreur serveur.' }); }
});

// Mon historique
app.get('/api/orders', auth, async (req, res) => {
  const [rows] = await pool.execute('SELECT ref, level, serie, items, total, pay_method, status, created_at FROM orders WHERE user_id = ? ORDER BY id DESC', [req.userId]);
  res.json(rows.map(o => ({ ...o, items: typeof o.items === 'string' ? JSON.parse(o.items) : o.items })));
});

/* =========================================================
   ROUTES ADMINISTRATEUR
   ========================================================= */

app.post('/api/admin/login', authLimiter, async (req, res) => {
  const { user, pass } = req.body || {};
  if (user === ADMIN_USER && pass === ADMIN_PASS) {
    return res.json({ token: sign({ role: 'admin' }) });
  }
  res.status(401).json({ error: 'Identifiants administrateur incorrects.' });
});

app.get('/api/admin/orders', adminAuth, async (req, res) => {
  const [orders] = await pool.query(`
    SELECT o.*, u.name AS user_name, u.phone AS user_phone
    FROM orders o JOIN users u ON u.id = o.user_id
    ORDER BY o.id DESC
  `);
  const [users] = await pool.query('SELECT name, phone, email, created_at FROM users ORDER BY id DESC');
  res.json({
    orders: orders.map(o => ({ ...o, items: typeof o.items === 'string' ? JSON.parse(o.items) : o.items })),
    users
  });
});

app.get('/api/admin/stats', adminAuth, async (req, res) => {
  // On compte les revenus des commandes payees/envoyees/terminees
  const paidStatuses = ['Paiement confirme', 'Epreuves envoyees', 'Commande terminee'];
  const [[day]] = await pool.query(
    `SELECT COALESCE(SUM(total),0) AS s FROM orders WHERE status IN (?) AND DATE(created_at) = CURDATE()`, [paidStatuses]);
  const [[month]] = await pool.query(
    `SELECT COALESCE(SUM(total),0) AS s FROM orders WHERE status IN (?) AND YEAR(created_at)=YEAR(CURDATE()) AND MONTH(created_at)=MONTH(CURDATE())`, [paidStatuses]);
  const [[total]] = await pool.query(
    `SELECT COALESCE(SUM(total),0) AS s FROM orders WHERE status IN (?)`, [paidStatuses]);
  res.json({ day: day.s, month: month.s, total: total.s });
});

app.patch('/api/admin/orders/:ref', adminAuth, async (req, res) => {
  const allowed = ['En attente de paiement', 'Paiement confirme', 'Epreuves envoyees', 'Commande terminee', 'Commande annulee'];
  const { status } = req.body || {};
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Statut invalide.' });
  await pool.execute('UPDATE orders SET status = ? WHERE ref = ?', [status, req.params.ref]);
  await pool.execute('INSERT INTO admin_log (action) VALUES (?)', [`Commande ${req.params.ref} -> ${status}`]);
  res.json({ ok: true });
});

/* ---------- Demarrage ---------- */
app.get('/api/health', (req, res) => res.json({ ok: true }));

initDb()
  .then(() => app.listen(PORT, () => console.log('Serveur Examen Bachor demarre sur le port ' + PORT)))
  .catch(err => { console.error('Echec connexion base de donnees :', err.message); process.exit(1); });
