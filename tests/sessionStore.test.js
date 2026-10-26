const test = require('node:test');
const assert = require('node:assert/strict');
const Database = require('better-sqlite3');
const SQLiteSessionStore = require('../src/sessionStore');

test('SQLite session store persists, retrieves, touches, expires, and deletes sessions', async () => {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE web_sessions (
      sid TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      user_id INTEGER,
      expires_at INTEGER NOT NULL
    )
  `);
  const store = new SQLiteSessionStore(db);
  const savedSession = { cookie: { originalMaxAge: 60000 }, uid: 42, role: 'ADMIN' };

  const setSession = () => new Promise((resolve, reject) => {
    store.set('active', savedSession, (error) => error ? reject(error) : resolve());
  });
  const getSession = (sid) => new Promise((resolve, reject) => {
    store.get(sid, (error, value) => error ? reject(error) : resolve(value));
  });
  const touchSession = () => new Promise((resolve, reject) => {
    store.touch('active', savedSession, (error) => error ? reject(error) : resolve());
  });
  const deleteSession = () => new Promise((resolve, reject) => {
    store.destroy('active', (error) => error ? reject(error) : resolve());
  });

  try {
    await setSession();
    assert.deepEqual(await getSession('active'), savedSession);
    const secondStore = new SQLiteSessionStore(db);
    try {
      const persistedSession = await new Promise((resolve, reject) => {
        secondStore.get('active', (error, value) => error ? reject(error) : resolve(value));
      });
      assert.deepEqual(persistedSession, savedSession);
    } finally {
      secondStore.close();
    }
    await touchSession();
    db.prepare('UPDATE web_sessions SET expires_at = ? WHERE sid = ?').run(Date.now() - 1, 'active');
    assert.equal(await getSession('active'), null);
    await setSession();
    await deleteSession();
    assert.equal(await getSession('active'), null);
  } finally {
    store.close();
    db.close();
  }
});
