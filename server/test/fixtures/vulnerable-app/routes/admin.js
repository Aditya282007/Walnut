const express = require('express');
const router = express.Router();
const User = require('../models/user');
const { makeAdmin } = require('../controllers/users');

router.get('/users', async (req, res) => {
  const users = await User.find({});
  res.json(users);
});

router.delete('/users/:id', async (req, res) => {
  await User.deleteOne({ _id: req.params.id });
  res.json({ deleted: true });
});

router.post('/make-admin', makeAdmin);

module.exports = router;
