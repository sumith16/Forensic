const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateImageUploads } = require('../src/services/imageUpload');

test('upload validation accepts valid PNG signatures', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'femis-image-test-'));
  const filePath = path.join(directory, 'image.png');
  fs.writeFileSync(filePath, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1]));
  let advanced = false;

  try {
    await validateImageUploads({
      file: { path: filePath, originalname: 'image.png' }
    }, {
      status() { throw new Error('Unexpected response'); },
      send() { throw new Error('Unexpected response'); }
    }, () => { advanced = true; });
    assert.equal(advanced, true);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('upload validation rejects mismatched content and removes the uploaded file', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'femis-image-test-'));
  const filePath = path.join(directory, 'fake.png');
  fs.writeFileSync(filePath, 'not actually a PNG');
  let responseStatus;
  let responseMessage;

  try {
    await validateImageUploads({
      file: { path: filePath, originalname: 'fake.png' }
    }, {
      status(status) {
        responseStatus = status;
        return this;
      },
      send(message) {
        responseMessage = message;
      }
    }, () => { throw new Error('Invalid file should not be accepted'); });
    assert.equal(responseStatus, 400);
    assert.match(responseMessage, /matching file format/);
    assert.equal(fs.existsSync(filePath), false);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
