const fs = require('fs');
const path = require('path');

const projectRoot = process.env.FEMIS_PROJECT_ROOT || (process.pkg
  ? path.dirname(process.execPath)
  : path.resolve(__dirname, '..'));

const databasePath = path.resolve(process.env.DB_PATH || path.join(projectRoot, 'data', 'femis.db'));
const evidencePath = path.resolve(process.env.EVIDENCE_DIR || path.join(projectRoot, 'storage', 'evidence'));

for (const directory of [path.dirname(databasePath), evidencePath]) {
  if (!fs.existsSync(directory)) {
    fs.mkdirSync(directory, { recursive: true });
  }
}

module.exports = {
  projectRoot,
  databasePath,
  evidencePath
};
