const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';

function encryptionKey() {
  const configuredKey = process.env.CASE_MESSAGE_ENCRYPTION_KEY;
  if (!configuredKey || !/^[a-f0-9]{64}$/i.test(configuredKey)) {
    throw new Error('Case-message encryption is unavailable: configure CASE_MESSAGE_ENCRYPTION_KEY as 64 hexadecimal characters.');
  }
  return Buffer.from(configuredKey, 'hex');
}

function encryptMessage(payload) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, encryptionKey(), iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final()
  ]);
  return {
    ciphertext: ciphertext.toString('base64'),
    iv: iv.toString('hex'),
    auth_tag: cipher.getAuthTag().toString('hex')
  };
}

function decryptMessage(record) {
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    encryptionKey(),
    Buffer.from(record.iv, 'hex')
  );
  decipher.setAuthTag(Buffer.from(record.auth_tag, 'hex'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, 'base64')),
    decipher.final()
  ]).toString('utf8');
  return JSON.parse(plaintext);
}

module.exports = { encryptMessage, decryptMessage };
