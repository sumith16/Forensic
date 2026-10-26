const express = require('express');
const { execFile } = require('child_process');
const { promisify } = require('util');
const path = require('path');
const { requirePermission } = require('../auth');
const router = express.Router();
const execFileAsync = promisify(execFile);
const { projectRoot, databasePath } = require('../runtimePaths');

function renderSearch(req, res, result = null, error = null) {
  return res.render('search/index', {
    result,
    error,
    activePage: 'search'
  });
}

router.get('/', requirePermission('case_search'), (req, res) => renderSearch(req, res));

router.post('/', requirePermission('case_search'), async (req, res) => {
  const query = typeof req.body.query === 'string' ? req.body.query.trim() : '';
  if (query.length < 3 || query.length > 500) {
    return renderSearch(req, res, null, 'Enter a search question between 3 and 500 characters.');
  }

  const persistPath = path.resolve(process.env.RAG_CHROMA_DIR || path.join(projectRoot, 'python-rag', 'chroma_db'));
  const scriptPath = path.join(projectRoot, 'python-rag', 'query.py');
  try {
    const { stdout } = await execFileAsync(
      process.env.PYTHON_BIN || 'python',
      [
        scriptPath,
        '--query', query,
        '--role', req.session.role,
        '--user-id', String(req.session.uid),
        '--db', process.env.DATABASE_URL || databasePath,
        '--persist', persistPath
      ],
      {
        cwd: projectRoot,
        timeout: 120000,
        maxBuffer: 1024 * 1024,
        windowsHide: true,
        env: process.env
      }
    );
    const result = JSON.parse(stdout);
    if (typeof result.answer !== 'string' || !Array.isArray(result.citations)) {
      throw new Error('The local search service returned an invalid response.');
    }
    return renderSearch(req, res, result);
  } catch (error) {
    console.error('Local case search failed:', error);
    let pythonError = null;
    if (typeof error.stdout === 'string' && error.stdout.trim()) {
      try {
        pythonError = JSON.parse(error.stdout.trim());
      } catch (_) {}
    }
    const message = pythonError?.error
      || (error.code === 'ENOENT'
        ? 'Python or the local RAG environment is not installed. Follow the local RAG setup instructions and index the database.'
        : error.killed
          ? 'Local search timed out. Check that the local Hugging Face model is available and try again.'
          : 'Local search is unavailable. Confirm the Python RAG runtime, Chroma index, and local models are ready.');
    return renderSearch(req, res, null, message);
  }
});

module.exports = router;
