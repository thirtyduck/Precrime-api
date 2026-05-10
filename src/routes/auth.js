const express = require('express');
const jwt = require('jsonwebtoken');

module.exports = function createAuthRoutes(userService) {
  const router = express.Router();

  router.post('/login', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    const user = await userService.validateCredentials(username, password);
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '24h' }
    );

    res.json({
      token,
      expiresIn: process.env.JWT_EXPIRES_IN || '24h',
      username: user.username,
      role: user.role,
    });
  });

  router.get('/verify', (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
      return res.status(401).json({ valid: false });
    }

    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      res.json({ valid: true, username: decoded.username, role: decoded.role });
    } catch {
      res.status(401).json({ valid: false });
    }
  });

  return router;
};
