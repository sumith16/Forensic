const { app, BrowserWindow, dialog, session } = require('electron');
const fs = require('fs');
const path = require('path');

const PORT = 3000;
let serverModule;
let mainWindow;
let quitting = false;
let cameraPermissionGranted = false;

function isFemisOrigin(origin) {
  try {
    const url = new URL(origin);
    return url.protocol === 'http:' &&
      url.hostname === 'localhost' &&
      url.port === String(PORT);
  } catch {
    return false;
  }
}

function configureCameraPermissions() {
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback, details = {}) => {
    const requestingOrigin = details.requestingOrigin || details.requestingUrl || '';
    const mediaTypes = details.mediaTypes || [];
    if (permission !== 'media' ||
        !isFemisOrigin(requestingOrigin) ||
        !mediaTypes.includes('video') ||
        mediaTypes.includes('audio')) {
      console.warn('Denied unsupported FEMIS desktop permission request:', permission, requestingOrigin, mediaTypes);
      callback(false);
      return;
    }
    if (cameraPermissionGranted) {
      callback(true);
      return;
    }

    const options = {
      type: 'question',
      title: 'Allow FEMIS to use the camera?',
      message: 'The evidence scanner needs camera access to scan QR codes.',
      detail: 'Camera access is used only when you start the evidence scanner.',
      buttons: ['Allow camera', 'Deny'],
      defaultId: 0,
      cancelId: 1,
      noLink: true
    };
    const prompt = mainWindow
      ? dialog.showMessageBox(mainWindow, options)
      : dialog.showMessageBox(options);
    prompt.then(({ response }) => {
      cameraPermissionGranted = response === 0;
      callback(cameraPermissionGranted);
    }).catch((error) => {
      console.error('Could not request camera permission:', error);
      callback(false);
    });
  });
}

function configureRuntimePaths() {
  const resourceRoot = app.isPackaged ? process.resourcesPath : __dirname;
  process.env.FEMIS_PROJECT_ROOT = resourceRoot;
  process.env.PORT = String(PORT);
  process.env.NODE_ENV = 'desktop';
  process.env.HOST = '127.0.0.1';

  if (!app.isPackaged) return;

  const userDataPath = app.getPath('userData');
  const dataDirectory = path.join(userDataPath, 'data');
  const evidenceDirectory = path.join(userDataPath, 'storage', 'evidence');
  const ragDirectory = path.join(userDataPath, 'python-rag', 'chroma_db');
  fs.mkdirSync(dataDirectory, { recursive: true });
  fs.mkdirSync(evidenceDirectory, { recursive: true });

  const databasePath = path.join(dataDirectory, 'femis.db');
  const packagedDatabasePath = path.join(resourceRoot, 'data', 'femis.db');
  if (!fs.existsSync(databasePath) && fs.existsSync(packagedDatabasePath)) {
    fs.copyFileSync(packagedDatabasePath, databasePath);
    const packagedWalPath = `${packagedDatabasePath}-wal`;
    if (fs.existsSync(packagedWalPath)) {
      fs.copyFileSync(packagedWalPath, `${databasePath}-wal`);
    }
  }

  const packagedRagPath = path.join(resourceRoot, 'python-rag', 'chroma_db');
  if (!fs.existsSync(ragDirectory) && fs.existsSync(packagedRagPath)) {
    fs.mkdirSync(path.dirname(ragDirectory), { recursive: true });
    fs.cpSync(packagedRagPath, ragDirectory, { recursive: true });
  }

  process.env.DB_PATH = databasePath;
  process.env.EVIDENCE_DIR = evidenceDirectory;
  process.env.RAG_CHROMA_DIR = ragDirectory;
}

function waitForServer(server) {
  return new Promise((resolve, reject) => {
    if (server.listening) {
      resolve();
      return;
    }
    server.once('listening', resolve);
    server.once('error', reject);
  });
}

async function createWindow() {
  if (!serverModule) {
    configureRuntimePaths();
    serverModule = require('./server.js');
    const server = serverModule.startServer();
    await waitForServer(server);
  }

  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    backgroundColor: '#0a0b0e',
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
  await mainWindow.loadURL(`http://localhost:${PORT}`);
}

app.whenReady().then(async () => {
  try {
    configureCameraPermissions();
    await createWindow();
  } catch (error) {
    console.error('Failed to start FEMIS desktop application:', error);
    await dialog.showMessageBox({
      type: 'error',
      title: 'FEMIS could not start',
      message: 'The local FEMIS server failed to start.',
      detail: error.message
    });
    app.quit();
  }
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow().catch((error) => {
      console.error('Failed to reopen FEMIS desktop window:', error);
      app.quit();
    });
  }
});

app.on('before-quit', (event) => {
  if (!serverModule || quitting) return;
  event.preventDefault();
  quitting = true;
  serverModule.stopServer()
    .catch((error) => console.error('Failed to stop FEMIS server cleanly:', error))
    .finally(() => app.quit());
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
