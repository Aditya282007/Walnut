const fs = require('fs');
const path = require('path');
const axios = require('axios');
const db = require('../db');
const User = require('../models/user');

async function getUser(req, res) {
  const user = await User.findById(req.params.id);
  res.json(user);
}

async function register(req, res) {
  const user = await User.create({
    email: req.body.email,
    password: req.body.password,
    role: req.body.role,
    isAdmin: req.body.isAdmin,
  });
  res.json(user);
}

async function login(req, res) {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).json({ error: 'invalid' });
  res.json(user);
}

async function searchUsers(req, res) {
  const rows = await db.query(`SELECT * FROM users WHERE name LIKE '%${req.query.q}%'`);
  res.json(rows);
}

async function importAvatar(req, res) {
  const response = await axios.get(req.body.avatarUrl);
  res.json({ size: response.data.length });
}

function readDocument(req, res) {
  fs.readFile(path.join(__dirname, '..', 'documents', req.params.name), 'utf8', (err, data) => {
    if (err) return res.status(404).end();
    res.send(data);
  });
}

async function makeAdmin(req, res) {
  const user = await User.findOneAndUpdate(
    { email: req.body.email },
    { role: 'admin', isAdmin: true },
    { new: true },
  );
  res.json(user);
}

module.exports = { getUser, register, login, searchUsers, importAvatar, readDocument, makeAdmin };
