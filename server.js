// ============================================================
//  SpendWise Backend — server.js
//  Run: node server.js
// ============================================================

const express    = require('express');
const mongoose   = require('mongoose');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const path       = require('path');

const app = express();

// ── Config ───────────────────────────────────────────────────
const MONGO_URI  = 'mongodb+srv://khanshariffy786_db_user:WIWiJAbGmwIEKXGO@cluster0.cg9nevi.mongodb.net/spendwise?retryWrites=true&w=majority&appName=Cluster0';
const JWT_SECRET = 'spendwise_jwt_secret_2025_sharif';
const PORT       = process.env.PORT || 3001;
const SUPER_USER = { username: 'sharifmolla354', password: '7506035297' };

// ── Middleware ────────────────────────────────────────────────
app.use(cors({ origin: '*' }));
app.use(express.json());
app.use(express.static(path.join(__dirname)));   // serve index.html

// ── Mongoose Schemas ──────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username:  { type: String, required: true, unique: true, trim: true },
  password:  { type: String, required: true },         // hashed (superadmin stored plain for recovery)
  plainPass: { type: String },                         // kept only for superadmin view
  email:     { type: String, default: '' },
  role:      { type: String, default: 'user' },        // 'user' | 'superadmin'
  jars: {
    Cash:           { type: Number, default: 0 },
    Bank:           { type: Number, default: 0 },
    'Online Wallet':{ type: Number, default: 0 },
    Savings:        { type: Number, default: 0 },
  },
  createdAt: { type: Date, default: Date.now }
});

const transactionSchema = new mongoose.Schema({
  userId:      { type: String, required: true },       // username
  type:        { type: String, enum: ['credit','debit'], required: true },
  amount:      { type: Number, required: true },
  book:        { type: String, default: 'Daily Expenses' },
  jar:         { type: String, default: '' },
  category:    { type: String, default: 'other' },
  description: { type: String, default: '' },
  datetime:    { type: Date, default: Date.now }
});

const User        = mongoose.model('User',        userSchema);
const Transaction = mongoose.model('Transaction', transactionSchema);

// ── Auth Middleware ───────────────────────────────────────────
function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function superAuth(req, res, next) {
  auth(req, res, () => {
    if (req.user.role !== 'superadmin')
      return res.status(403).json({ error: 'Super admin only' });
    next();
  });
}

// ── Seed Super Admin ──────────────────────────────────────────
async function seedSuperAdmin() {
  const exists = await User.findOne({ username: SUPER_USER.username });
  if (!exists) {
    const hashed = await bcrypt.hash(SUPER_USER.password, 10);
    await User.create({
      username:  SUPER_USER.username,
      password:  hashed,
      plainPass: SUPER_USER.password,
      role:      'superadmin',
      email:     'admin@spendwise.app'
    });
    console.log('✅ Super admin seeded');
  }
}

// ════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ════════════════════════════════════════════════════════════

// POST /api/auth/signup
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { username, password, email } = req.body;
    if (!username || !password)
      return res.status(400).json({ error: 'Username and password required' });

    const exists = await User.findOne({ username });
    if (exists) return res.status(400).json({ error: 'Username already taken' });

    const hashed = await bcrypt.hash(password, 10);
    const user   = await User.create({ username, password: hashed, plainPass: password, email });

    const token = jwt.sign({ id: user._id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { username: user.username, role: user.role, email: user.email, jars: user.jars } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) return res.status(400).json({ error: 'Invalid username or password' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ error: 'Invalid username or password' });

    const token = jwt.sign({ id: user._id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { username: user.username, role: user.role, email: user.email, jars: user.jars } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ════════════════════════════════════════════════════════════
//  USER ROUTES
// ════════════════════════════════════════════════════════════

// GET /api/user/me  — get current user profile + jars
app.get('/api/user/me', auth, async (req, res) => {
  try {
    const user = await User.findOne({ username: req.user.username }).select('-password');
    res.json(user);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PUT /api/user/jars  — update jar balances
app.put('/api/user/jars', auth, async (req, res) => {
  try {
    const { jars } = req.body;
    await User.updateOne({ username: req.user.username }, { $set: { jars } });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════
//  TRANSACTION ROUTES
// ════════════════════════════════════════════════════════════

// GET /api/transactions  — get all for current user
app.get('/api/transactions', auth, async (req, res) => {
  try {
    const { book, type, category, month, year } = req.query;
    const filter = { userId: req.user.username };
    if (book     && book     !== 'all') filter.book     = book;
    if (type     && type     !== 'all') filter.type     = type;
    if (category && category !== 'all') filter.category = category;
    if (month && year) {
      const start = new Date(year, month - 1, 1);
      const end   = new Date(year, month, 1);
      filter.datetime = { $gte: start, $lt: end };
    }
    const txs = await Transaction.find(filter).sort({ datetime: -1 }).limit(500);
    res.json(txs);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST /api/transactions  — add new transaction
app.post('/api/transactions', auth, async (req, res) => {
  try {
    const { type, amount, book, jar, category, description } = req.body;
    if (!type || !amount) return res.status(400).json({ error: 'type and amount required' });

    const tx = await Transaction.create({
      userId: req.user.username,
      type, amount: parseFloat(amount), book, jar, category, description,
      datetime: new Date()
    });

    // Update jar balance
    if (jar) {
      const delta = type === 'credit' ? amount : -amount;
      const key   = `jars.${jar}`;
      await User.updateOne({ username: req.user.username }, { $inc: { [key]: parseFloat(delta) } });
    }

    res.json(tx);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE /api/transactions/:id
app.delete('/api/transactions/:id', auth, async (req, res) => {
  try {
    const tx = await Transaction.findOne({ _id: req.params.id, userId: req.user.username });
    if (!tx) return res.status(404).json({ error: 'Transaction not found' });

    // Reverse jar balance
    if (tx.jar) {
      const delta = tx.type === 'credit' ? -tx.amount : tx.amount;
      const key   = `jars.${tx.jar}`;
      await User.updateOne({ username: req.user.username }, { $inc: { [key]: delta } });
    }

    await Transaction.deleteOne({ _id: req.params.id });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════
//  SUPER ADMIN ROUTES
// ════════════════════════════════════════════════════════════

// GET /api/admin/users  — all users with plain passwords
app.get('/api/admin/users', superAuth, async (req, res) => {
  try {
    const users = await User.find({}).select('-password').sort({ createdAt: -1 });
    res.json(users);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/admin/transactions/:username  — all transactions for a specific user
app.get('/api/admin/transactions/:username', superAuth, async (req, res) => {
  try {
    const txs = await Transaction.find({ userId: req.params.username }).sort({ datetime: -1 });
    res.json(txs);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE /api/admin/users/:username  — delete a user + their data
app.delete('/api/admin/users/:username', superAuth, async (req, res) => {
  try {
    if (req.params.username === SUPER_USER.username)
      return res.status(403).json({ error: 'Cannot delete super admin' });
    await User.deleteOne({ username: req.params.username });
    await Transaction.deleteMany({ userId: req.params.username });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Serve frontend ────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ── Start ─────────────────────────────────────────────────────
mongoose.connect(MONGO_URI)
  .then(async () => {
    console.log('✅ MongoDB Atlas connected');
    await seedSuperAdmin();
    app.listen(PORT, () => console.log(`🚀 SpendWise running at http://localhost:${PORT}`));
  })
  .catch(err => {
    console.error('❌ MongoDB connection failed:', err.message);
    process.exit(1);
  });
