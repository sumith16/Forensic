const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const configuredPort = process.env.IMAGE_EMBEDDING_PORT
  ? Number(process.env.IMAGE_EMBEDDING_PORT)
  : null;
let port = null;
let worker;
let token;
let workerError;
let starting = false;

function reservePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port: availablePort } = server.address();
      server.close((error) => {
        if (error) reject(error);
        else resolve(availablePort);
      });
    });
  });
}

function workerScriptPath() {
  const candidates = [
    process.resourcesPath && path.join(process.resourcesPath, 'matching-model', 'server.py'),
    path.resolve(__dirname, '..', '..', 'matching-model', 'server.py')
  ].filter(Boolean);
  return candidates.find((candidate) => fs.existsSync(candidate));
}

function startImageEmbeddingWorker() {
  if (worker || starting) return;
  if (configuredPort !== null &&
      (!Number.isInteger(configuredPort) || configuredPort < 1 || configuredPort > 65535)) {
    throw new Error('IMAGE_EMBEDDING_PORT must be an integer between 1 and 65535.');
  }

  const script = workerScriptPath();
  if (!script) {
    workerError = new Error('The local image embedding worker script is missing.');
    console.error(workerError.message);
    return;
  }

  token = crypto.randomBytes(32).toString('hex');
  starting = true;
  const projectVenvPython = path.resolve(__dirname, '..', '..', '.venv-matching',
    process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  const pythonExecutable = process.env.PYTHON_EXECUTABLE ||
    (fs.existsSync(projectVenvPython) ? projectVenvPython : 'python');

  function launchWorker(workerPort) {
    if (!starting) return;
    port = workerPort;
    const workerEnv = {
      PATH: process.env.PATH,
      IMAGE_EMBEDDING_PORT: String(port),
      IMAGE_EMBEDDING_TOKEN: token
    };
    for (const name of [
      'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'HOME',
      'IMAGE_EMBEDDING_DEVICE', 'IMAGE_EMBEDDING_THREADS', 'HF_HOME',
      'HF_TOKEN', 'TORCH_HOME', 'CUDA_VISIBLE_DEVICES'
    ]) {
      if (process.env[name]) workerEnv[name] = process.env[name];
    }
    worker = spawn(pythonExecutable, ['-u', script], {
      env: workerEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    starting = false;

    worker.stdout.on('data', (chunk) => {
      for (const line of chunk.toString().split(/\r?\n/).filter(Boolean)) {
        console.log(line);
      }
    });
    worker.stderr.on('data', (chunk) => {
      for (const line of chunk.toString().split(/\r?\n/).filter(Boolean)) {
        console.error(line);
      }
    });
    worker.once('error', (error) => {
      workerError = error;
      console.error('Could not start the local image embedding worker:', error);
    });
    worker.once('exit', (code, signal) => {
      worker = null;
      port = null;
      token = null;
      workerError = new Error(`The local image embedding worker exited (${signal || code}).`);
      if (code !== 0) console.error(workerError.message);
    });
  }

  if (configuredPort !== null) {
    launchWorker(configuredPort);
    return;
  }
  reservePort().then(launchWorker, (error) => {
    starting = false;
    token = null;
    workerError = error;
    console.error('Could not allocate a port for the local image embedding worker:', error);
  });
}

function getImageEmbeddingConfig() {
  return {
    url: port ? `http://127.0.0.1:${port}` : null,
    token,
    available: Boolean(worker && token && !workerError),
    starting,
    error: workerError
  };
}

function stopImageEmbeddingWorker() {
  if (!worker) {
    starting = false;
    token = null;
    port = null;
    return Promise.resolve();
  }
  const current = worker;
  worker = null;
  return new Promise((resolve) => {
    current.once('exit', resolve);
    current.kill();
    const timer = setTimeout(resolve, 3000);
    timer.unref();
  });
}

module.exports = {
  startImageEmbeddingWorker,
  getImageEmbeddingConfig,
  stopImageEmbeddingWorker
};
