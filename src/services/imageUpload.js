const fs = require('fs');
const path = require('path');

const signatures = {
  '.jpg': (buffer) => buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff,
  '.jpeg': (buffer) => buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff,
  '.png': (buffer) => buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
  '.gif': (buffer) => buffer.subarray(0, 6).toString('ascii').match(/^GIF8[79]a$/) !== null,
  '.bmp': (buffer) => buffer.subarray(0, 2).toString('ascii') === 'BM',
  '.webp': (buffer) => buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
};

function uploadedFiles(req) {
  if (req.file) return [req.file];
  if (Array.isArray(req.files)) return req.files;
  if (req.files && typeof req.files === 'object') return Object.values(req.files).flat();
  return [];
}

function imageSignatureMatches(filename, buffer) {
  const extension = path.extname(filename || '').toLowerCase();
  const validateSignature = signatures[extension];
  return Boolean(validateSignature && validateSignature(buffer));
}

async function removeUploadedFiles(req) {
  await Promise.all(uploadedFiles(req).map(async (file) => {
    try {
      await fs.promises.unlink(file.path);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }));
}

async function validateImageUploads(req, res, next) {
  const files = uploadedFiles(req);
  for (const file of files) {
    let handle;
    let signatureMatches;
    try {
      handle = await fs.promises.open(file.path, 'r');
      const header = Buffer.alloc(12);
      const { bytesRead } = await handle.read(header, 0, header.length, 0);
      signatureMatches = imageSignatureMatches(file.originalname, header.subarray(0, bytesRead));
    } finally {
      if (handle) await handle.close();
    }
    if (!signatureMatches) {
      await removeUploadedFiles(req);
      return res.status(400).send('Upload a supported image file with a matching file format.');
    }
  }
  return next();
}

module.exports = { removeUploadedFiles, validateImageUploads, imageSignatureMatches };
