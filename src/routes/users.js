const express = require('express');
const { requireRole } = require('../middleware/auth');

module.exports = function createUserRoutes(userService) {
  const router = express.Router();

  router.get('/', requireRole('admin'), (req, res) => {
    const users = userService.getAllUsers();
    res.json({ users });
  });

  router.post('/', requireRole('admin'), async (req, res) => {
    const { username, password, role } = req.body;

    if (!username || !password || !role) {
      return res.status(400).json({ error: 'Username, password, and role are required' });
    }

    try {
      const user = await userService.createUser(username, password, role);
      res.status(201).json({ user });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.put('/me/password', async (req, res) => {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    try {
      await userService.changePassword(req.user.id, currentPassword, newPassword);
      res.json({ message: 'Password changed successfully' });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.put('/:id', requireRole('admin'), (req, res) => {
    const { username, role } = req.body;

    try {
      const user = userService.updateUser(req.params.id, { username, role });
      res.json({ user });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.delete('/:id', requireRole('admin'), (req, res) => {
    if (req.params.id === req.user.id) {
      return res.status(400).json({ error: 'Cannot delete your own account' });
    }

    try {
      userService.deleteUser(req.params.id);
      res.json({ message: 'User deleted' });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.put('/:id/password', requireRole('admin'), async (req, res) => {
    const { newPassword } = req.body;

    if (!newPassword) {
      return res.status(400).json({ error: 'New password is required' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    try {
      await userService.resetPassword(req.params.id, newPassword);
      res.json({ message: 'Password reset successfully' });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  return router;
};
