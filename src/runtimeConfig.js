function validateRuntimeConfig(env = process.env) {
  const errors = [];
  const port = Number(env.PORT || 3000);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push('PORT must be an integer between 1 and 65535.');
  }

  const uploadLimit = Number(env.MAX_UPLOAD_BYTES || 10485760);
  if (!Number.isSafeInteger(uploadLimit) || uploadLimit < 1 || uploadLimit > 104857600) {
    errors.push('MAX_UPLOAD_BYTES must be an integer between 1 and 104857600.');
  }

  if (env.NODE_ENV === 'production') {
    for (const name of ['SESSION_SECRET', 'HANDOFF_SECRET', 'CASE_MESSAGE_ENCRYPTION_KEY']) {
      if (!env[name] || Buffer.byteLength(env[name], 'utf8') < 32) {
        errors.push(`${name} must be set to a unique secret of at least 32 bytes in production.`);
      }
    }
    if (env.SESSION_SECRET && env.HANDOFF_SECRET &&
        env.SESSION_SECRET === env.HANDOFF_SECRET) {
      errors.push('SESSION_SECRET and HANDOFF_SECRET must be different values.');
    }
    if (env.TRUST_PROXY === undefined || env.TRUST_PROXY.trim() === '' ||
        env.TRUST_PROXY === 'false' || env.TRUST_PROXY === '0') {
      errors.push('Production requires an HTTPS-terminating reverse proxy. Set TRUST_PROXY to its trusted hop count or subnet.');
    }
  }

  if (env.CASE_MESSAGE_ENCRYPTION_KEY &&
      !/^[a-f0-9]{64}$/i.test(env.CASE_MESSAGE_ENCRYPTION_KEY)) {
    errors.push('CASE_MESSAGE_ENCRYPTION_KEY must be exactly 64 hexadecimal characters.');
  }

  return errors;
}

function parseTrustProxy(value) {
  if (value === undefined || value === '' || value === 'false') return false;
  if (value === 'true') return 1;
  if (/^\d+$/.test(value)) return Number(value);
  return value;
}

module.exports = { validateRuntimeConfig, parseTrustProxy };
