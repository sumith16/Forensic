const test = require('node:test');
const assert = require('node:assert/strict');
const { parseTrustProxy, validateRuntimeConfig } = require('../src/runtimeConfig');

test('production configuration requires independent strong secrets and trusted HTTPS proxy', () => {
  const errors = validateRuntimeConfig({
    NODE_ENV: 'production',
    PORT: '3000',
    SESSION_SECRET: 'short',
    HANDOFF_SECRET: '',
    CASE_MESSAGE_ENCRYPTION_KEY: '',
    TRUST_PROXY: 'false'
  });

  assert.equal(errors.length, 4);
  assert.match(errors[0], /SESSION_SECRET/);
  assert.match(errors[1], /HANDOFF_SECRET/);
  assert.match(errors[2], /CASE_MESSAGE_ENCRYPTION_KEY/);
  assert.match(errors[3], /HTTPS-terminating reverse proxy/);
});

test('valid production configuration passes and proxy hops are parsed', () => {
  const errors = validateRuntimeConfig({
    NODE_ENV: 'production',
    PORT: '8443',
    SESSION_SECRET: 's'.repeat(32),
    HANDOFF_SECRET: 'h'.repeat(32),
    CASE_MESSAGE_ENCRYPTION_KEY: 'a'.repeat(64),
    TRUST_PROXY: '1'
  });

  assert.deepEqual(errors, []);
  assert.equal(parseTrustProxy('1'), 1);
  assert.equal(parseTrustProxy('false'), false);
});

test('production configuration rejects reused secrets', () => {
  const secret = 'same-secret-value-that-is-longer-than-32-bytes';
  const errors = validateRuntimeConfig({
    NODE_ENV: 'production',
    SESSION_SECRET: secret,
    HANDOFF_SECRET: secret,
    CASE_MESSAGE_ENCRYPTION_KEY: 'a'.repeat(64),
    TRUST_PROXY: '1'
  });

  assert.ok(errors.some((error) => /must be different/.test(error)));
});

test('invalid ports are reported', () => {
  assert.match(validateRuntimeConfig({ PORT: '70000' })[0], /PORT/);
});

test('upload size limit is bounded', () => {
  assert.match(validateRuntimeConfig({ MAX_UPLOAD_BYTES: '200000000' })[0], /MAX_UPLOAD_BYTES/);
});
