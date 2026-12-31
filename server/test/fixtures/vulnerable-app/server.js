const express = require('express');
const session = require('express-session');
const cors = require('cors');
const users = require('./routes/users');
const admin = require('./routes/admin');
const { requireAuth } = require('./middleware/auth');
const errorHandler = require('./middleware/error');

const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'dev-session-secret',
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false }
}));

app.get('/health', (req, res) => res.json({ ok: true }));
app.use('/api/users', users);
app.use('/api/admin', admin);
app.use(errorHandler);

app.listen(3000, () => console.log('listening'));
module.exports = app;
