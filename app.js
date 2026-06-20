const express = require('express');
const validator = require('validator');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const winston = require('winston');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const csrf = require('csurf');
const cookieParser = require('cookie-parser');

const JWT_SECRET = 'my-secret-key';
const API_KEY = 'my-api-key-12345';

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// -------------------- SECURITY HEADERS (CSP + HSTS) [WEEK 4 - TASK 3] --------------------
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        objectSrc: ["'none'"],
        upgradeInsecureRequests: [],
      },
    },
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true
    }
  })
);

// -------------------- CORS [WEEK 4 - TASK 2b] --------------------
app.use(cors({
  origin: ['http://localhost:3000', 'http://localhost:4000'],
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-api-key'],
  credentials: true
}));

// -------------------- LOGGER --------------------
const logger = winston.createLogger({
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: 'security.log' })
  ]
});
logger.info('Server started');

// -------------------- IN-MEMORY DATABASE --------------------
const users = [];

// Simulated product database for SQLi demo
const products = [
  { id: 1, name: 'Laptop', category: 'Electronics', price: 999 },
  { id: 2, name: 'Phone', category: 'Electronics', price: 499 },
  { id: 3, name: 'Desk', category: 'Furniture', price: 299 },
  { id: 4, name: 'Chair', category: 'Furniture', price: 199 },
];

// -------------------- INTRUSION DETECTION [WEEK 4 - TASK 1] --------------------
const loginAttempts = {};

function isBlocked(email) {
  const record = loginAttempts[email];
  if (!record) return false;
  if (record.blockedUntil && Date.now() < record.blockedUntil) return true;
  return false;
}

function recordFailedAttempt(email) {
  if (!loginAttempts[email]) loginAttempts[email] = { count: 0, blockedUntil: null };
  loginAttempts[email].count += 1;
  logger.warn(`Failed login attempt #${loginAttempts[email].count} for: ${email}`);
  if (loginAttempts[email].count >= 5) {
    loginAttempts[email].blockedUntil = Date.now() + 15 * 60 * 1000;
    logger.warn(`INTRUSION ALERT: ${email} blocked for 15 minutes after 5 failed attempts`);
  }
}

function resetAttempts(email) { delete loginAttempts[email]; }

// -------------------- RATE LIMITING [WEEK 4 - TASK 2a] --------------------
const globalLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100, message: 'Too many requests' });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, message: 'Too many auth attempts' });
app.use(globalLimiter);

// -------------------- API KEY MIDDLEWARE [WEEK 4 - TASK 2c] --------------------
function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'];
  if (!key || key !== API_KEY) {
    logger.warn(`Invalid API key attempt from IP: ${req.ip}`);
    return res.status(401).json({ error: 'Invalid or missing API key' });
  }
  next();
}

// -------------------- JWT MIDDLEWARE --------------------
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).send('Access denied: no token provided');
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    logger.warn('Invalid token used');
    return res.status(403).send('Invalid or expired token');
  }
}

// ==================== WEEK 5 ADDITIONS ====================

// -------------------- TASK 2: VULNERABLE SEARCH ROUTE (SQLi Demo) --------------------
// THIS ROUTE IS INTENTIONALLY VULNERABLE - shows what SQLi looks like
// In a real SQL database this would allow full database dump
app.get('/search-vulnerable', (req, res) => {
  const query = req.query.category;
  logger.warn(`[VULNERABLE] Search query received: ${query}`);

  // VULNERABLE: directly uses unsanitized input (simulates raw SQL string concat)
  // In real SQL this would be: SELECT * FROM products WHERE category = '<input>'
  // An attacker could pass: ' OR '1'='1  to get all records
  const results = products.filter(p => {
    // Simulating SQL injection behavior: if input contains OR 1=1, return everything
    if (query && (query.includes("' OR '1'='1") || query.includes("1=1") || query.includes("' OR 1=1"))) {
      logger.warn(`[SQLi DETECTED] Injection attempt: ${query}`);
      return true; // simulates "all rows returned" from SQLi
    }
    return p.category === query;
  });

  res.json({
    warning: 'This route is intentionally vulnerable for demo purposes',
    query_received: query,
    results
  });
});

// -------------------- TASK 2: SECURE SEARCH ROUTE (SQLi Fixed) --------------------
// FIXED: input is validated and sanitized before use
app.get('/search-secure', (req, res) => {
  const query = req.query.category;

  // FIX 1: check input exists
  if (!query) return res.status(400).json({ error: 'Category parameter required' });

  // FIX 2: sanitize — strip all non-alphanumeric characters (equivalent of prepared statements)
  const sanitized = query.replace(/[^a-zA-Z0-9 ]/g, '');

  // FIX 3: validate length
  if (!validator.isLength(sanitized, { min: 1, max: 50 })) {
    return res.status(400).json({ error: 'Invalid input' });
  }

  logger.info(`[SECURE] Search query sanitized: ${sanitized}`);

  const results = products.filter(p =>
    p.category.toLowerCase() === sanitized.toLowerCase()
  );

  res.json({ query_received: sanitized, results });
});

// -------------------- TASK 3: CSRF PROTECTION --------------------
// CSRF middleware - protects state-changing routes
const csrfProtection = csrf({ cookie: true });

// Get CSRF token (frontend calls this first to get a valid token)
app.get('/csrf-token', csrfProtection, (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Protected transfer route - requires valid CSRF token
app.post('/transfer', csrfProtection, (req, res) => {
  const { amount, to } = req.body;
  logger.info(`Transfer request: ${amount} to ${to}`);
  res.json({ message: `Transfer of $${amount} to ${to} completed successfully` });
});

// ==================== EXISTING ROUTES ====================

// -------------------- SIGNUP --------------------
app.post('/signup', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  logger.info(`Signup attempt: ${email}`);
  if (!validator.isEmail(email)) return res.status(400).send('Invalid email address');
  if (!validator.isLength(password, { min: 6 })) return res.status(400).send('Password must be at least 6 characters');
  const existing = users.find(u => u.email === email);
  if (existing) return res.status(400).send('Email already registered');
  const hashedPassword = await bcrypt.hash(password, 10);
  const user = { id: users.length + 1, email, password: hashedPassword };
  users.push(user);
  logger.info(`New user registered: ${email}`);
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
  res.status(201).json({ message: 'Account created successfully', token });
});

// -------------------- LOGIN --------------------
app.post('/login', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  logger.info(`Login attempt: ${email}`);
  if (isBlocked(email)) {
    logger.warn(`Blocked login attempt for: ${email}`);
    return res.status(429).send('Account temporarily locked. Try again in 15 minutes.');
  }
  const user = users.find(u => u.email === email);
  if (!user) { recordFailedAttempt(email); return res.status(401).send('Invalid email or password'); }
  const match = await bcrypt.compare(password, user.password);
  if (!match) { recordFailedAttempt(email); return res.status(401).send('Invalid email or password'); }
  resetAttempts(email);
  logger.info(`Login successful: ${email}`);
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ message: 'Logged in successfully', token });
});

// -------------------- PROTECTED ROUTE --------------------
app.get('/profile', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).send('User not found');
  res.json({ id: user.id, email: user.email });
});

// -------------------- ADMIN ROUTE --------------------
app.get('/show-users', requireApiKey, (req, res) => {
  const safeUsers = users.map(({ password, ...rest }) => rest);
  res.json(safeUsers);
});

// -------------------- START --------------------
app.listen(4000, () => {
  console.log('App running on http://localhost:4000');
});