const express = require('express');
const session = require('express-session');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();
const port = 3000;

// Committed session secret (hardcoded in source)
const cookieSecret = "session_cookie_secret_key_here";

// Weak JWT: hardcoded secret
const JWT_SECRET = "super-secret-jwt-key-12345";

// Supabase anon key hardcoded in source
const SUPABASE_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...";

// Permissive CORS (allows every origin)
app.use(cors({ origin: '*', credentials: true }));

app.use(cookieParser());

// Session with insecure cookie flags (no secure, no httpOnly)
app.use(session({
  secret: cookieSecret,
  resave: true,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: false }
}));

app.use(express.json());

app.get('/', (req, res) => res.send('Hello'));

app.use('/admin', require('./app/routes/admin'));
app.use('/register', require('./app/routes/register'));

// Eval with user input (code injection)
app.post('/eval', (req, res) => {
  try {
    const result = eval(req.body.expression);
    res.json({ result });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// Child process with user input (command injection)
const { exec } = require('child_process');
app.post('/run', (req, res) => {
  exec(req.body.cmd, (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ output: stdout });
  });
});

// NoSQL $where with request data
app.post('/query', (req, res) => {
  const { threshold } = req.query;
  const results = db.find({ $where: `this.value > ${threshold}` });
  res.json(results);
});

// Mass assignment: request body written directly into model
app.post('/update-user', (req, res) => {
  const user = { id: req.params.id };
  Object.assign(user, req.body); // attacker can set role/isAdmin
  res.json(user);
});

// JWT "none" algorithm accepted
app.post('/verify-token', (req, res) => {
  try {
    const decoded = jwt.verify(req.body.token, JWT_SECRET, { algorithms: ['none'] });
    res.json(decoded);
  } catch (e) {
    res.status(401).json({ error: e.message });
  }
});

// JWT signed without expiry
app.post('/sign-token', (req, res) => {
  const token = jwt.sign({ userId: req.body.userId }, JWT_SECRET);
  res.json({ token });
});

// Supabase client with hardcoded anon key
app.get('/supabase-data', (req, res) => {
  const { createClient } = require('@supabase/supabase-js');
  const supabase = createClient('https://example.supabase.co', SUPABASE_ANON_KEY);
  supabase.from('profiles').select('*').then((data) => res.json(data));
});

app.listen(port, () => console.log(`Server listening on port ${port}`));

module.exports = app;
