const session = require('express-session');

const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;

class SQLiteSessionStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
    this.getStatement = db.prepare('SELECT data, expires_at FROM web_sessions WHERE sid = ?');
    this.setStatement = db.prepare(`
      INSERT INTO web_sessions (sid, data, user_id, expires_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(sid) DO UPDATE SET data = excluded.data, user_id = excluded.user_id, expires_at = excluded.expires_at
    `);
    this.touchStatement = db.prepare('UPDATE web_sessions SET expires_at = ? WHERE sid = ?');
    this.destroyStatement = db.prepare('DELETE FROM web_sessions WHERE sid = ?');
    this.cleanupStatement = db.prepare('DELETE FROM web_sessions WHERE expires_at <= ?');
    this.cleanupStatement.run(Date.now());
    this.cleanupTimer = setInterval(() => {
      try {
        this.cleanupStatement.run(Date.now());
      } catch (error) {
        console.error('Expired session cleanup failed:', error);
      }
    }, 15 * 60 * 1000);
    this.cleanupTimer.unref();
  }

  get(sid, callback) {
    let data = null;
    try {
      const row = this.getStatement.get(sid);
      if (row) {
        if (row.expires_at <= Date.now()) {
          this.destroyStatement.run(sid);
        } else {
          data = JSON.parse(row.data);
        }
      }
    } catch (error) {
      return callback(error);
    }
    return callback(null, data);
  }

  set(sid, data, callback) {
    try {
      const expiry = data.cookie && data.cookie.expires
        ? new Date(data.cookie.expires).getTime()
        : Date.now() + (Number(data.cookie && data.cookie.originalMaxAge) || DEFAULT_TTL_MS);
      this.setStatement.run(sid, JSON.stringify(data), data.uid || null, expiry);
    } catch (error) {
      if (callback) return callback(error);
      throw error;
    }
    if (callback) callback(null);
  }

  touch(sid, data, callback) {
    try {
      const expiry = data.cookie && data.cookie.expires
        ? new Date(data.cookie.expires).getTime()
        : Date.now() + (Number(data.cookie && data.cookie.originalMaxAge) || DEFAULT_TTL_MS);
      this.touchStatement.run(expiry, sid);
    } catch (error) {
      if (callback) return callback(error);
      throw error;
    }
    if (callback) callback(null);
  }

  destroy(sid, callback) {
    try {
      this.destroyStatement.run(sid);
      this.emit('destroy', sid);
    } catch (error) {
      if (callback) return callback(error);
      throw error;
    }
    if (callback) callback(null);
  }

  close() {
    clearInterval(this.cleanupTimer);
  }
}

module.exports = SQLiteSessionStore;
