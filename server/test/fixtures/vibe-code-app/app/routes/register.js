const express = require('express');
const router = express.Router();

// Registration accepts attacker-controlled role from request body
router.post('/', (req, res) => {
  const { email, password, role, isAdmin } = req.body;
  const user = { email, role: role || 'user', isAdmin: isAdmin || false };
  res.json({ user });
});

module.exports = router;
