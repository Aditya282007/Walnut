const express = require('express');
const router = express.Router();

// Open admin route - no authentication middleware
router.get('/users', (req, res) => {
  res.json([]);
});

router.delete('/users/:id', (req, res) => {
  res.json({ deleted: true });
});

router.post('/make-admin', (req, res) => {
  res.json({ ok: true });
});

// State-changing routes without CSRF protection
router.post('/settings', (req, res) => {
  res.json({ updated: true });
});

module.exports = router;
