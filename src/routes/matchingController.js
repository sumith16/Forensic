const express = require('express');
const multer = require('multer');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { Pool } = require('pg');
const db = require('../database');
const { evidencePath } = require('../runtimePaths');
const { hasPermission, audit } = require('../auth');
const { getImageEmbeddingConfig } = require('../services/imageEmbeddingWorker');
const { imageSignatureMatches } = require('../services/imageUpload');

const router = express.Router();
const MODEL_NAME = 'ViT-B-32-quickgelu:openai';
const EMBEDDING_DIMENSIONS = 512;
const MAX_UPLOAD_BYTES = Math.min(
  10 * 1024 * 1024,
  Number(process.env.MAX_UPLOAD_BYTES) || 10 * 1024 * 1024
);
const SUPPORTED_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png', '.bmp', '.webp']);
let pool;
let localSchemaReady = false;

class MatchingError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getPool() {
  if (!pool) {
    pool = new Pool({
      connectionString: process.env.MATCHING_DATABASE_URL,
      max: Number(process.env.MATCHING_DATABASE_POOL_SIZE) || 5,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000
    });
    pool.on('error', (error) => console.error('Matching PostgreSQL pool error:', error));
  }
  return pool;
}

function usesPostgresMatching() {
  return Boolean(process.env.MATCHING_DATABASE_URL);
}

function ensureLocalMatchingSchema() {
  if (localSchemaReady) return;
  db.exec(`
    CREATE TABLE IF NOT EXISTS evidence_photos (
      photo_id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id INTEGER NOT NULL,
      evidence_id INTEGER NOT NULL UNIQUE,
      relative_path TEXT NOT NULL,
      image_sha256 TEXT NOT NULL,
      image_embedding TEXT,
      embedding_model TEXT,
      embedding_updated_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      CHECK (length(image_sha256) = 64),
      CHECK ((image_embedding IS NULL) = (embedding_model IS NULL))
    );
    CREATE INDEX IF NOT EXISTS evidence_photos_case_id_idx
      ON evidence_photos (case_id);

    CREATE TABLE IF NOT EXISTS photo_comparisons (
      comparison_id INTEGER PRIMARY KEY AUTOINCREMENT,
      photo_a_id INTEGER NOT NULL REFERENCES evidence_photos(photo_id) ON DELETE CASCADE,
      photo_b_id INTEGER NOT NULL REFERENCES evidence_photos(photo_id) ON DELETE CASCADE,
      similarity_score REAL NOT NULL CHECK (similarity_score BETWEEN -100 AND 100),
      match_tier TEXT NOT NULL CHECK (match_tier IN ('HIGH_SIMILARITY', 'REVIEW', 'LOW_SIMILARITY')),
      model_name TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      CHECK (photo_a_id < photo_b_id),
      UNIQUE (photo_a_id, photo_b_id)
    );
    CREATE INDEX IF NOT EXISTS photo_comparisons_score_idx
      ON photo_comparisons (similarity_score DESC);
  `);
  localSchemaReady = true;
}

function closeMatchingPool() {
  if (!pool) return Promise.resolve();
  const currentPool = pool;
  pool = null;
  return currentPool.end();
}

function apiAccess(req, res, next) {
  if (!req.session || !req.session.uid) {
    return res.status(401).json({ error: 'Sign in to use image matching.' });
  }
  if (!hasPermission(req.session.uid, 'compare_images')) {
    return res.status(403).json({ error: 'You do not have permission to compare images.' });
  }
  return next();
}

function apiCsrf(req, res, next) {
  const supplied = req.get('x-csrf-token');
  const expected = req.session && req.session.csrf;
  const suppliedBytes = typeof supplied === 'string' ? Buffer.from(supplied) : Buffer.alloc(0);
  const expectedBytes = typeof expected === 'string' ? Buffer.from(expected) : Buffer.alloc(0);
  if (suppliedBytes.length === 0 || suppliedBytes.length !== expectedBytes.length ||
      !crypto.timingSafeEqual(suppliedBytes, expectedBytes)) {
    return res.status(419).json({ error: 'Your session expired. Refresh the page and try again.' });
  }
  return next();
}

function getAvailableCases(req) {
  if (req.session.role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer) return [];
    return db.prepare(`
      SELECT case_id, case_no, address
      FROM cases
      WHERE assigned_officer_id = ?
      ORDER BY case_no
    `).all(officer.officer_id);
  }
  return db.prepare('SELECT case_id, case_no, address FROM cases ORDER BY case_no').all();
}

function getAccessibleCase(req, rawCaseId) {
  const caseId = Number(rawCaseId);
  if (!Number.isSafeInteger(caseId) || caseId < 1) {
    throw new MatchingError(400, 'Choose a valid case.');
  }
  const caseRecord = db.prepare(`
    SELECT c.case_id, c.case_no, c.assigned_officer_id
    FROM cases c
    WHERE c.case_id = ?
  `).get(caseId);
  if (!caseRecord) throw new MatchingError(404, 'The selected case does not exist.');

  if (req.session.role === 'OFFICER') {
    const officer = db.prepare('SELECT officer_id FROM officers WHERE user_id = ?').get(req.session.uid);
    if (!officer || caseRecord.assigned_officer_id !== officer.officer_id) {
      throw new MatchingError(403, 'You are not assigned to the selected case.');
    }
  }
  return caseRecord;
}

function validateImageBuffer(buffer, filename) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 1 || buffer.length > MAX_UPLOAD_BYTES) {
    throw new MatchingError(400, 'Each image must be between 1 byte and 10 MB.');
  }
  const extension = path.extname(filename || '').toLowerCase();
  if (!SUPPORTED_EXTENSIONS.has(extension)) {
    throw new MatchingError(415, 'Use a JPG, PNG, BMP, or WebP image.');
  }
  if (!imageSignatureMatches(filename, buffer)) {
    throw new MatchingError(415, 'The image content does not match its file extension.');
  }
  return extension === '.jpg' || extension === '.jpeg' ? 'jpeg' : extension.slice(1);
}

function validateEmbedding(value) {
  if (!Array.isArray(value) || value.length !== EMBEDDING_DIMENSIONS ||
      value.some((component) => typeof component !== 'number' || !Number.isFinite(component))) {
    throw new MatchingError(502, 'The local image model returned an invalid 512-dimensional embedding.');
  }
  const norm = Math.hypot(...value);
  if (!Number.isFinite(norm) || norm === 0) {
    throw new MatchingError(502, 'The local image model returned an empty embedding.');
  }
  return value.map((component) => component / norm);
}

async function requestEmbedding(buffer) {
  let config = getImageEmbeddingConfig();
  if (!config.available && !config.starting) {
    throw new MatchingError(503, config.error
      ? 'The local image model is unavailable. Check the server log and install matching-model/requirements.txt.'
      : 'The local image model has not started. Restart FEMIS after installing matching-model/requirements.txt.');
  }

  let ready = false;
  let readyConfig;
  for (let attempt = 0; attempt < 180; attempt += 1) {
    config = getImageEmbeddingConfig();
    if (config.error) break;
    if (config.available && config.url) {
      try {
        const health = await fetch(`${config.url}/health`, { signal: AbortSignal.timeout(1000) });
        if (health.ok) {
          const status = await health.json();
          if (status.status === 'ready' && status.dimensions === EMBEDDING_DIMENSIONS) {
            ready = true;
            readyConfig = config;
            break;
          }
        }
      } catch {
        if (config.error) break;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  if (!ready) {
    throw new MatchingError(503, config.error
      ? 'The local image model is unavailable. Check the server log and restart FEMIS.'
      : 'The local image model is still loading or is unavailable. Check the server log and retry.');
  }

  let response;
  try {
    response = await fetch(`${readyConfig.url}/embed`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(buffer.length),
        'X-Image-Embedding-Token': readyConfig.token
      },
      body: buffer,
      signal: AbortSignal.timeout(120000)
    });
  } catch (error) {
    console.error('Local image embedding request failed:', error);
    throw new MatchingError(503, 'The local image model could not be reached.');
  }

  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    console.error('Local image embedding service returned an error:', response.status, payload?.error);
    throw new MatchingError(response.status === 400 || response.status === 415 ? 415 : 503,
      payload?.error || 'The local image model could not analyze this image.');
  }
  if (payload?.model !== MODEL_NAME || payload?.dimensions !== EMBEDDING_DIMENSIONS) {
    throw new MatchingError(502, 'The local image model does not match the configured CLIP model.');
  }
  return validateEmbedding(payload.embedding);
}

function vectorLiteral(embedding) {
  return `[${embedding.join(',')}]`;
}

function matchTier(score) {
  if (score >= 88) return 'HIGH_SIMILARITY';
  if (score >= 68) return 'REVIEW';
  return 'LOW_SIMILARITY';
}

function compareEmbeddings(first, second) {
  let dotProduct = 0;
  for (let index = 0; index < EMBEDDING_DIMENSIONS; index += 1) {
    dotProduct += first[index] * second[index];
  }
  return Math.round(dotProduct * 10000) / 100;
}

async function resolveEvidenceFile(relativePath) {
  if (typeof relativePath !== 'string' || !relativePath.trim()) {
    throw new MatchingError(422, 'An evidence image has no stored file path.');
  }
  const root = path.resolve(evidencePath);
  const candidate = path.resolve(root, relativePath);
  const relative = path.relative(root, candidate);
  if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new MatchingError(422, 'An evidence image path is invalid.');
  }

  try {
    const realRoot = await fs.realpath(root);
    const realFile = await fs.realpath(candidate);
    const realRelative = path.relative(realRoot, realFile);
    const stat = await fs.stat(realFile);
    if (!realRelative || realRelative === '..' || realRelative.startsWith(`..${path.sep}`) ||
        path.isAbsolute(realRelative) || !stat.isFile()) {
      throw new MatchingError(422, 'An evidence image path is invalid.');
    }
    return realFile;
  } catch (error) {
    if (error instanceof MatchingError) throw error;
    if (error.code === 'ENOENT') throw new MatchingError(422, 'A stored evidence image is missing.');
    throw error;
  }
}

async function readValidatedEvidenceImage(record) {
  const filePath = await resolveEvidenceFile(record.photo_path);
  const buffer = await fs.readFile(filePath);
  validateImageBuffer(buffer, record.photo_path);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  if (record.photo_sha256 && record.photo_sha256.toLowerCase() !== sha256) {
    throw new MatchingError(409, `Evidence image #${record.evidence_id} failed its SHA-256 integrity check.`);
  }
  return { buffer, sha256, filePath };
}

async function syncCasePhotos(caseId, records) {
  if (!usesPostgresMatching()) {
    ensureLocalMatchingSchema();
    const recordIds = new Set(records.map((record) => record.evidence_id));
    const existingForCase = db.prepare('SELECT photo_id, evidence_id FROM evidence_photos WHERE case_id = ?').all(caseId);
    const removePhoto = db.prepare('DELETE FROM evidence_photos WHERE photo_id = ?');
    const prunePhotos = db.transaction(() => {
      for (const photo of existingForCase) {
        if (!recordIds.has(photo.evidence_id)) removePhoto.run(photo.photo_id);
      }
    });
    prunePhotos();

    const findPhoto = db.prepare(`
      SELECT photo_id, case_id, image_sha256, image_embedding, embedding_model
      FROM evidence_photos
      WHERE evidence_id = ?
    `);
    const deleteComparisons = db.prepare(
      'DELETE FROM photo_comparisons WHERE photo_a_id = ? OR photo_b_id = ?'
    );
    const upsertPhoto = db.prepare(`
      INSERT INTO evidence_photos
        (case_id, evidence_id, relative_path, image_sha256, image_embedding,
         embedding_model, embedding_updated_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
      ON CONFLICT (evidence_id) DO UPDATE SET
        case_id = excluded.case_id,
        relative_path = excluded.relative_path,
        image_sha256 = excluded.image_sha256,
        image_embedding = excluded.image_embedding,
        embedding_model = excluded.embedding_model,
        embedding_updated_at = datetime('now'),
        updated_at = datetime('now')
    `);

    for (const record of records) {
      const { buffer, sha256 } = await readValidatedEvidenceImage(record);
      const cached = findPhoto.get(record.evidence_id);
      const needsEmbedding = !cached || cached.image_sha256 !== sha256 ||
        cached.embedding_model !== MODEL_NAME || Number(cached.case_id) !== caseId ||
        !cached.image_embedding;
      if (!needsEmbedding) {
        db.prepare(`
          UPDATE evidence_photos
          SET relative_path = ?, updated_at = datetime('now')
          WHERE photo_id = ?
        `).run(record.photo_path, cached.photo_id);
        continue;
      }

      const embedding = await requestEmbedding(buffer);
      const updatePhoto = db.transaction(() => {
        if (cached) deleteComparisons.run(cached.photo_id, cached.photo_id);
        upsertPhoto.run(
          caseId, record.evidence_id, record.photo_path, sha256,
          JSON.stringify(embedding), MODEL_NAME
        );
      });
      updatePhoto();
    }
    return;
  }

  const pgPool = getPool();
  const evidenceIds = records.map((record) => record.evidence_id);

  const pruneClient = await pgPool.connect();
  try {
    await pruneClient.query('BEGIN');
    await pruneClient.query('SELECT pg_advisory_xact_lock($1::bigint)', [caseId]);
    if (evidenceIds.length) {
      await pruneClient.query(`
        DELETE FROM evidence_photos
        WHERE case_id = $1 AND NOT (evidence_id = ANY($2::bigint[]))
      `, [caseId, evidenceIds]);
    } else {
      await pruneClient.query('DELETE FROM evidence_photos WHERE case_id = $1', [caseId]);
    }
    await pruneClient.query('COMMIT');
  } catch (error) {
    await pruneClient.query('ROLLBACK');
    throw error;
  } finally {
    pruneClient.release();
  }

  for (const record of records) {
    const { buffer, sha256 } = await readValidatedEvidenceImage(record);
    const existing = await pgPool.query(`
      SELECT photo_id, case_id, image_sha256, embedding_model
      FROM evidence_photos
      WHERE evidence_id = $1
    `, [record.evidence_id]);
    const cached = existing.rows[0];
    const needsEmbedding = !cached || cached.image_sha256.trim() !== sha256 ||
      cached.embedding_model !== MODEL_NAME || Number(cached.case_id) !== caseId;

    if (!needsEmbedding) {
      await pgPool.query(`
        UPDATE evidence_photos
        SET case_id = $1, relative_path = $2, updated_at = now()
        WHERE photo_id = $3
      `, [caseId, record.photo_path, cached.photo_id]);
      continue;
    }

    const embedding = await requestEmbedding(buffer);
    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1::bigint)', [caseId]);
      if (cached) {
        await client.query(
          'DELETE FROM photo_comparisons WHERE photo_a_id = $1 OR photo_b_id = $1',
          [cached.photo_id]
        );
      }
      await client.query(`
        INSERT INTO evidence_photos
          (case_id, evidence_id, relative_path, image_sha256, image_embedding,
           embedding_model, embedding_updated_at, updated_at)
        VALUES ($1, $2, $3, $4, $5::vector, $6, now(), now())
        ON CONFLICT (evidence_id) DO UPDATE SET
          case_id = EXCLUDED.case_id,
          relative_path = EXCLUDED.relative_path,
          image_sha256 = EXCLUDED.image_sha256,
          image_embedding = EXCLUDED.image_embedding,
          embedding_model = EXCLUDED.embedding_model,
          embedding_updated_at = now(),
          updated_at = now()
      `, [caseId, record.evidence_id, record.photo_path, sha256, vectorLiteral(embedding), MODEL_NAME]);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}

async function createMissingComparisons(caseId) {
  if (!usesPostgresMatching()) {
    ensureLocalMatchingSchema();
    const photos = db.prepare(`
      SELECT photo_id, evidence_id, relative_path, image_embedding
      FROM evidence_photos
      WHERE case_id = ? AND image_embedding IS NOT NULL
      ORDER BY photo_id
    `).all(caseId);
    const findComparison = db.prepare(`
      SELECT comparison_id
      FROM photo_comparisons
      WHERE photo_a_id = ? AND photo_b_id = ?
    `);
    const insertComparison = db.prepare(`
      INSERT INTO photo_comparisons
        (photo_a_id, photo_b_id, similarity_score, match_tier, model_name)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (photo_a_id, photo_b_id) DO NOTHING
    `);
    const createPairs = db.transaction(() => {
      for (let firstIndex = 0; firstIndex < photos.length; firstIndex += 1) {
        const first = photos[firstIndex];
        const firstEmbedding = JSON.parse(first.image_embedding);
        for (let secondIndex = firstIndex + 1; secondIndex < photos.length; secondIndex += 1) {
          const second = photos[secondIndex];
          if (findComparison.get(first.photo_id, second.photo_id)) continue;
          const similarity = compareEmbeddings(firstEmbedding, JSON.parse(second.image_embedding));
          insertComparison.run(
            first.photo_id, second.photo_id, similarity, matchTier(similarity), MODEL_NAME
          );
        }
      }
    });
    createPairs();
    return db.prepare(`
      SELECT
        comparison.comparison_id,
        comparison.similarity_score,
        comparison.match_tier,
        comparison.created_at,
        first_photo.photo_id AS photo_a_id,
        first_photo.evidence_id AS evidence_a_id,
        first_photo.relative_path AS path_a,
        second_photo.photo_id AS photo_b_id,
        second_photo.evidence_id AS evidence_b_id,
        second_photo.relative_path AS path_b
      FROM photo_comparisons comparison
      JOIN evidence_photos first_photo ON first_photo.photo_id = comparison.photo_a_id
      JOIN evidence_photos second_photo ON second_photo.photo_id = comparison.photo_b_id
      WHERE first_photo.case_id = ? AND second_photo.case_id = ?
      ORDER BY comparison.similarity_score DESC, comparison.comparison_id
    `).all(caseId, caseId);
  }

  const pgPool = getPool();
  const client = await pgPool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1::bigint)', [caseId]);
    await client.query(`
      INSERT INTO photo_comparisons
        (photo_a_id, photo_b_id, similarity_score, match_tier, model_name)
      SELECT
        a.photo_id,
        b.photo_id,
        ROUND(CAST((1 - (a.image_embedding <=> b.image_embedding)) * 100 AS numeric), 2),
        CASE
          WHEN (1 - (a.image_embedding <=> b.image_embedding)) * 100 >= 88 THEN 'HIGH_SIMILARITY'
          WHEN (1 - (a.image_embedding <=> b.image_embedding)) * 100 >= 68 THEN 'REVIEW'
          ELSE 'LOW_SIMILARITY'
        END,
        $2
      FROM evidence_photos a
      JOIN evidence_photos b
        ON a.case_id = b.case_id AND a.photo_id < b.photo_id
      WHERE a.case_id = $1
        AND a.image_embedding IS NOT NULL
        AND b.image_embedding IS NOT NULL
        AND NOT EXISTS (
          SELECT 1
          FROM photo_comparisons cached
          WHERE cached.photo_a_id = a.photo_id
            AND cached.photo_b_id = b.photo_id
        )
      ON CONFLICT (photo_a_id, photo_b_id) DO NOTHING
    `, [caseId, MODEL_NAME]);
    const result = await client.query(`
      SELECT
        comparison.comparison_id,
        comparison.similarity_score,
        comparison.match_tier,
        comparison.created_at,
        first_photo.photo_id AS photo_a_id,
        first_photo.evidence_id AS evidence_a_id,
        first_photo.relative_path AS path_a,
        second_photo.photo_id AS photo_b_id,
        second_photo.evidence_id AS evidence_b_id,
        second_photo.relative_path AS path_b
      FROM photo_comparisons comparison
      JOIN evidence_photos first_photo ON first_photo.photo_id = comparison.photo_a_id
      JOIN evidence_photos second_photo ON second_photo.photo_id = comparison.photo_b_id
      WHERE first_photo.case_id = $1 AND second_photo.case_id = $1
      ORDER BY comparison.similarity_score DESC, comparison.comparison_id
    `, [caseId]);
    await client.query('COMMIT');
    return result.rows;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

function photoUrl(photoId) {
  return `/api/matching/photos/${encodeURIComponent(photoId)}`;
}

function sendApiError(res, error) {
  if (error instanceof MatchingError) {
    return res.status(error.status).json({ error: error.message });
  }
  if (error.code === '42P01' || error.code === '42704' || error.code === '3F000') {
    console.error('Matching PostgreSQL schema is not installed:', error.message);
    return res.status(503).json({ error: 'Install migration_vector.sql before using image matching.' });
  }
  if (error.code === 'ECONNREFUSED' || error.code === 'ETIMEDOUT' || error.code === 'ENOTFOUND') {
    console.error('Matching PostgreSQL connection failed:', error.message);
    return res.status(503).json({ error: 'The matching PostgreSQL database is unavailable.' });
  }
  console.error('Image matching request failed:', error);
  return res.status(500).json({ error: 'Image matching failed. Check the server logs for details.' });
}

router.get('/', (req, res, next) => {
  if (!req.session?.uid) return res.redirect('/auth/login');
  if (!hasPermission(req.session.uid, 'compare_images')) {
    return res.status(403).send('You do not have permission to compare images.');
  }
  try {
    const cases = getAvailableCases(req);
    const selectedCaseId = Number(req.query.case_id);
    res.render('match/matching', {
      cases,
      selectedCaseId: Number.isSafeInteger(selectedCaseId) ? selectedCaseId : 0,
      csrfToken: req.session.csrf || '',
      activePage: 'match'
    });
  } catch (error) {
    return next(error);
  }
});

router.get('/splitter', (req, res) => {
  if (!req.session?.uid) return res.redirect('/auth/login');
  if (!hasPermission(req.session.uid, 'compare_images')) {
    return res.status(403).send('You do not have permission to compare images.');
  }
  return res.render('match/splitter', { activePage: 'splitter' });
});

const apiRouter = express.Router();
apiRouter.use(apiAccess);

apiRouter.post('/matching/compare', apiCsrf, (req, res, next) => {
  const upload = multer({
    dest: os.tmpdir(),
    limits: { fileSize: MAX_UPLOAD_BYTES, files: 2, fields: 0 },
    fileFilter: (uploadReq, file, callback) => {
      if (!SUPPORTED_EXTENSIONS.has(path.extname(file.originalname).toLowerCase())) {
        return callback(new MatchingError(415, 'Use a JPG, PNG, BMP, or WebP image.'));
      }
      return callback(null, true);
    }
  }).fields([
    { name: 'reference', maxCount: 1 },
    { name: 'sample', maxCount: 1 }
  ]);
  upload(req, res, async (uploadError) => {
    if (uploadError) {
      if (req.files) {
        await Promise.all(Object.values(req.files).flat().map((file) => fs.unlink(file.path).catch(() => {})));
      }
      return sendApiError(res, uploadError instanceof MatchingError
        ? uploadError
        : new MatchingError(uploadError.code === 'LIMIT_FILE_SIZE' ? 413 : 400,
          uploadError.code === 'LIMIT_FILE_SIZE'
            ? 'Each image must be 10 MB or smaller.'
            : 'The upload did not meet the image requirements.'));
    }

    const files = Object.values(req.files || {}).flat();
    try {
      const reference = req.files?.reference?.[0];
      const sample = req.files?.sample?.[0];
      if (!reference || !sample || files.length !== 2) {
        throw new MatchingError(400, 'Upload both a reference and a sample image.');
      }
      const referenceBuffer = await fs.readFile(reference.path);
      const sampleBuffer = await fs.readFile(sample.path);
      validateImageBuffer(referenceBuffer, reference.originalname);
      validateImageBuffer(sampleBuffer, sample.originalname);
      const [referenceEmbedding, sampleEmbedding] = await Promise.all([
        requestEmbedding(referenceBuffer),
        requestEmbedding(sampleBuffer)
      ]);
      let score;
      if (usesPostgresMatching()) {
        const pgPool = getPool();
        const scoreResult = await pgPool.query(`
          SELECT ROUND(CAST((1 - ($1::vector <=> $2::vector)) * 100 AS numeric), 2) AS similarity
        `, [vectorLiteral(referenceEmbedding), vectorLiteral(sampleEmbedding)]);
        score = Number(scoreResult.rows[0].similarity);
      } else {
        score = compareEmbeddings(referenceEmbedding, sampleEmbedding);
      }
      const tier = matchTier(score);
      audit(req.session.uid, 'MATCH', 'GENERAL_VISUAL_FEATURES', 0, null, {
        similarity: score,
        tier,
        model: MODEL_NAME,
        evidentiary: false
      }, req.ip);
      return res.json({
        model: MODEL_NAME,
        similarity: score,
        tier,
        disclaimer: 'Automated visual similarity is an investigative lead only and does not establish identity. Human forensic examiner verification is required.'
      });
    } catch (error) {
      return sendApiError(res, error);
    } finally {
      await Promise.all(files.map((file) => fs.unlink(file.path).catch((error) => {
        if (error.code !== 'ENOENT') console.error('Temporary match upload cleanup failed:', error);
      })));
    }
  });
});

apiRouter.post('/cases/:caseId/cross-compare', apiCsrf, async (req, res) => {
  try {
    const caseRecord = getAccessibleCase(req, req.params.caseId);
    const records = db.prepare(`
      SELECT evidence_id, photo_path, photo_sha256, description
      FROM evidence
      WHERE case_id = ? AND photo_path IS NOT NULL AND trim(photo_path) <> ''
      ORDER BY evidence_id
    `).all(caseRecord.case_id);
    await syncCasePhotos(caseRecord.case_id, records);
    const comparisons = await createMissingComparisons(caseRecord.case_id);
    audit(req.session.uid, 'MATCH', 'CASE_PHOTO_CROSS_COMPARISON', caseRecord.case_id, null, {
      comparisons: comparisons.length,
      photos: records.length,
      model: MODEL_NAME,
      evidentiary: false
    }, req.ip);
    return res.json({
      caseId: caseRecord.case_id,
      caseNo: caseRecord.case_no,
      photosCompared: records.length,
      comparisons: comparisons.map((row) => ({
        id: row.comparison_id,
        similarity: Number(row.similarity_score),
        tier: row.match_tier,
        model: MODEL_NAME,
        first: { id: row.photo_a_id, evidenceId: row.evidence_a_id, url: photoUrl(row.photo_a_id) },
        second: { id: row.photo_b_id, evidenceId: row.evidence_b_id, url: photoUrl(row.photo_b_id) }
      })),
      disclaimer: 'Automated visual similarity is an investigative lead only and does not establish identity. Human forensic examiner verification is required.'
    });
  } catch (error) {
    return sendApiError(res, error);
  }
});

apiRouter.get('/matching/photos/:photoId', async (req, res) => {
  try {
    const photoId = Number(req.params.photoId);
    if (!Number.isSafeInteger(photoId) || photoId < 1) {
      throw new MatchingError(404, 'Image not found.');
    }
    let photo;
    if (usesPostgresMatching()) {
      const result = await getPool().query(`
        SELECT photo_id, case_id, evidence_id, relative_path
        FROM evidence_photos
        WHERE photo_id = $1
      `, [photoId]);
      photo = result.rows[0];
    } else {
      ensureLocalMatchingSchema();
      photo = db.prepare(`
        SELECT photo_id, case_id, evidence_id, relative_path
        FROM evidence_photos
        WHERE photo_id = ?
      `).get(photoId);
    }
    if (!photo) throw new MatchingError(404, 'Image not found.');
    getAccessibleCase(req, photo.case_id);

    const evidence = db.prepare(`
      SELECT photo_path
      FROM evidence
      WHERE evidence_id = ? AND case_id = ?
    `).get(photo.evidence_id, photo.case_id);
    if (!evidence || evidence.photo_path !== photo.relative_path) {
      throw new MatchingError(404, 'Image not found.');
    }
    const absolutePath = await resolveEvidenceFile(evidence.photo_path);
    return res.sendFile(absolutePath, { headers: { 'Cache-Control': 'private, no-store' } });
  } catch (error) {
    return sendApiError(res, error);
  }
});

module.exports = {
  router,
  apiRouter,
  closeMatchingPool,
  validateImageBuffer,
  validateEmbedding,
  matchTier,
  ensureLocalMatchingSchema,
  vectorLiteral,
  compareEmbeddings,
  MODEL_NAME
};
