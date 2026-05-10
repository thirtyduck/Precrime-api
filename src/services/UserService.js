const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

const USERS_PATH = path.join(process.cwd(), '.users.json');

class UserService {
  constructor() {
    this.users = [];
    this.load();
  }

  load() {
    try {
      if (fs.existsSync(USERS_PATH)) {
        const data = fs.readFileSync(USERS_PATH, 'utf-8');
        this.users = JSON.parse(data);
        console.log(`Loaded ${this.users.length} users from ${USERS_PATH}`);
        return;
      }
    } catch (err) {
      console.error('Error loading users file:', err.message);
    }

    this.bootstrap();
  }

  async bootstrap() {
    const username = process.env.ADMIN_USERNAME || 'admin';
    const hash = process.env.ADMIN_PASSWORD_HASH;

    if (!hash) {
      console.error('ADMIN_PASSWORD_HASH not set — cannot bootstrap admin user');
      return;
    }

    this.users = [{
      id: crypto.randomUUID(),
      username,
      passwordHash: hash,
      role: 'admin',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }];

    this.save();
    console.log(`Bootstrapped admin user "${username}"`);
  }

  save() {
    try {
      fs.writeFileSync(USERS_PATH, JSON.stringify(this.users, null, 2));
    } catch (err) {
      console.error('Error saving users file:', err.message);
    }
  }

  getAllUsers() {
    return this.users.map(({ passwordHash, ...u }) => u);
  }

  getUserByUsername(username) {
    return this.users.find(u => u.username === username) || null;
  }

  getUserById(id) {
    return this.users.find(u => u.id === id) || null;
  }

  async createUser(username, password, role) {
    if (this.users.find(u => u.username === username)) {
      throw new Error('Username already exists');
    }

    if (!['admin', 'analyst', 'viewer'].includes(role)) {
      throw new Error('Invalid role');
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const user = {
      id: crypto.randomUUID(),
      username,
      passwordHash,
      role,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    this.users.push(user);
    this.save();

    const { passwordHash: _, ...safe } = user;
    return safe;
  }

  updateUser(id, updates) {
    const index = this.users.findIndex(u => u.id === id);
    if (index === -1) throw new Error('User not found');

    if (updates.username && updates.username !== this.users[index].username) {
      if (this.users.find(u => u.username === updates.username)) {
        throw new Error('Username already exists');
      }
    }

    if (updates.role && !['admin', 'analyst', 'viewer'].includes(updates.role)) {
      throw new Error('Invalid role');
    }

    if (updates.username) this.users[index].username = updates.username;
    if (updates.role) this.users[index].role = updates.role;
    this.users[index].updatedAt = new Date().toISOString();

    this.save();

    const { passwordHash, ...safe } = this.users[index];
    return safe;
  }

  deleteUser(id) {
    const user = this.users.find(u => u.id === id);
    if (!user) throw new Error('User not found');

    const adminCount = this.users.filter(u => u.role === 'admin').length;
    if (user.role === 'admin' && adminCount <= 1) {
      throw new Error('Cannot delete the last admin user');
    }

    this.users = this.users.filter(u => u.id !== id);
    this.save();
  }

  async changePassword(id, currentPassword, newPassword) {
    const user = this.users.find(u => u.id === id);
    if (!user) throw new Error('User not found');

    const valid = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!valid) throw new Error('Current password is incorrect');

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    user.updatedAt = new Date().toISOString();
    this.save();
  }

  async resetPassword(id, newPassword) {
    const user = this.users.find(u => u.id === id);
    if (!user) throw new Error('User not found');

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    user.updatedAt = new Date().toISOString();
    this.save();
  }

  async validateCredentials(username, password) {
    const user = this.users.find(u => u.username === username);
    if (!user) return null;

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return null;

    const { passwordHash, ...safe } = user;
    return safe;
  }
}

module.exports = UserService;
