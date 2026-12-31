const jwt = require('jsonwebtoken');

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, 'super-secret-jwt-key-12345');
    next();
  } catch (error) {
    res.status(401).json({ error: 'unauthorized' });
  }
}

module.exports = { requireAuth };
