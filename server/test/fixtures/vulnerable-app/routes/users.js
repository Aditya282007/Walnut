const express = require('express');
const router = express.Router();
const { requireAuth } = require('../middleware/auth');
const {
  getUser,
  register,
  login,
  searchUsers,
  importAvatar,
  readDocument,
} = require('../controllers/users');

router.get('/:id', requireAuth, getUser);
router.post('/register', register);
router.post('/login', login);
router.get('/search', searchUsers);
router.post('/import', requireAuth, importAvatar);
router.get('/documents/:name', readDocument);

module.exports = router;
