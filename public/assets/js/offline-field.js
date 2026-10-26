(() => {
  const form = document.getElementById('caseMessageForm');
  const pinForm = document.getElementById('offlinePinForm');
  const pinInput = document.getElementById('offlinePin');
  const pinStatus = document.getElementById('offlinePinStatus');
  const queueStatus = document.getElementById('offlineQueueStatus');
  if (!form || !pinForm || !window.crypto?.subtle || !window.indexedDB) return;

  const databaseName = 'femis-encrypted-field-queue-v1';
  const encoder = new TextEncoder();
  let unlockedKey = null;
  let databasePromise;

  function openDatabase() {
    if (databasePromise) return databasePromise;
    databasePromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(databaseName, 1);
      request.onupgradeneeded = () => {
        const database = request.result;
        database.createObjectStore('queue', { keyPath: 'client_ref' });
        database.createObjectStore('settings');
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    return databasePromise;
  }

  async function transaction(storeName, mode, operation) {
    const database = await openDatabase();
    return new Promise((resolve, reject) => {
      const tx = database.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let result;
      try {
        result = operation(store);
      } catch (error) {
        reject(error);
        return;
      }
      tx.oncomplete = () => resolve(result?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('Offline storage transaction aborted.'));
    });
  }

  async function getSalt(ownerId) {
    const settingKey = `salt:${ownerId}`;
    let salt = await transaction('settings', 'readonly', (store) => store.get(settingKey));
    if (salt) return salt;
    if ((await queueItems(ownerId)).length) {
      salt = await transaction('settings', 'readonly', (store) => store.get('salt'));
    }
    if (!salt) salt = crypto.getRandomValues(new Uint8Array(16));
    await transaction('settings', 'readwrite', (store) => store.put(salt, settingKey));
    return salt;
  }

  async function deriveKey(pin, salt) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function queueItems(ownerId) {
    if (!Number.isSafeInteger(ownerId) || ownerId < 1) return [];
    const items = await transaction('queue', 'readonly', (store) => store.getAll());
    return items.filter((item) => item.metadata?.owner_id === ownerId);
  }

  async function currentOwnerId() {
    const pageOwner = Number(form.dataset.userId);
    if (Number.isSafeInteger(pageOwner) && pageOwner > 0) {
      await transaction('settings', 'readwrite', (store) => store.put(pageOwner, 'owner_id'));
      return pageOwner;
    }
    return Number(await transaction('settings', 'readonly', (store) => store.get('owner_id')));
  }

  async function refreshQueueCount() {
    const items = await queueItems(await currentOwnerId());
    queueStatus.textContent = `${items.length} encrypted record${items.length === 1 ? '' : 's'} queued on this device.`;
  }

  async function syncQueue() {
    if (!navigator.onLine || !unlockedKey) return;
    const ownerId = await currentOwnerId();
    if (!Number.isSafeInteger(ownerId) || ownerId < 1) {
      throw new Error('Sign in and open FEMIS before synchronizing offline field records.');
    }
    const items = await queueItems(ownerId);
    if (!items.length) return;
    let csrf = form.querySelector('input[name="_csrf"]')?.value;
    if (!csrf) {
      const tokenResponse = await fetch('/cases/offline-sync-token', {
        credentials: 'same-origin',
        cache: 'no-store'
      });
      if (!tokenResponse.ok || tokenResponse.redirected ||
          !tokenResponse.headers.get('content-type')?.includes('application/json')) {
        throw new Error('Sign in again before synchronizing offline field records.');
      }
      csrf = (await tokenResponse.json()).csrfToken;
    }
    if (!csrf) throw new Error('A valid security token could not be obtained. Reload FEMIS and retry.');
    for (let offset = 0; offset < items.length; offset += 20) {
      const batch = items.slice(offset, offset + 20);
      const plaintextItems = [];
      for (const item of batch) {
        const clear = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: item.iv },
          unlockedKey,
          item.ciphertext
        );
        plaintextItems.push({ ...item.metadata, payload: JSON.parse(new TextDecoder().decode(clear)) });
      }
      const response = await fetch('/cases/offline-sync', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ items: plaintextItems })
      });
      if (!response.ok) {
        const result = await response.json().catch(() => ({}));
        throw new Error(result.error || `Sync failed (${response.status}).`);
      }
      const result = await response.json();
      const synced = new Set(result.results.filter((row) => row.synced).map((row) => row.client_ref));
      for (const clientRef of synced) {
        await transaction('queue', 'readwrite', (store) => store.delete(clientRef));
      }
      const failures = result.results.filter((row) => !row.synced);
      if (failures.length) throw new Error(failures[0].error || 'Some queued records could not be synced.');
    }
    await refreshQueueCount();
    pinStatus.textContent = 'Encrypted field records synchronized.';
  }

  pinForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const pin = pinInput.value;
    if (pin.length < 8) {
      pinStatus.textContent = 'Use a local passphrase with at least 8 characters.';
      return;
    }
    try {
      const ownerId = await currentOwnerId();
      if (!Number.isSafeInteger(ownerId) || ownerId < 1) {
        throw new Error('Open an authorized case while online before using offline field storage.');
      }
      unlockedKey = await deriveKey(pin, await getSalt(ownerId));
      pinInput.value = '';
      pinStatus.textContent = 'Offline encryption unlocked for this session.';
      await syncQueue();
    } catch (error) {
      console.error('Could not unlock encrypted field storage:', error);
      pinStatus.textContent = 'Could not unlock local field storage. Check the passphrase and try again.';
    }
  });

  form.addEventListener('submit', async (event) => {
    if (navigator.onLine && form.dataset.offlineOnly === 'true') {
      event.preventDefault();
      pinStatus.textContent = 'Reconnect detected. Return to FEMIS and sign in to synchronize queued records.';
      return;
    }
    if (navigator.onLine) return;
    event.preventDefault();
    if (!unlockedKey) {
      pinStatus.textContent = 'Unlock offline encryption with your local passphrase before saving a field record.';
      return;
    }
    const note = form.elements.note.value.trim();
    const type = form.elements.record_type.value;
    const caseId = Number(form.elements.case_id?.value || form.dataset.caseId);
    const latitudeValue = form.elements.latitude.value;
    const longitudeValue = form.elements.longitude.value;
    const latitude = latitudeValue === '' ? null : Number(latitudeValue);
    const longitude = longitudeValue === '' ? null : Number(longitudeValue);
    if (!Number.isSafeInteger(caseId) || caseId < 1 || !note || note.length > 5000 ||
        (type === 'FIELD_OBSERVATION' &&
          (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
           !Number.isFinite(longitude) || longitude < -180 || longitude > 180))) {
      pinStatus.textContent = 'Add a note (up to 5000 characters) and valid coordinate pairs for field observations.';
      return;
    }
    try {
      const ownerId = await currentOwnerId();
      if (!Number.isSafeInteger(ownerId) || ownerId < 1) {
        throw new Error('Return online and open an authorized case before using offline field storage.');
      }
      const clientRef = crypto.randomUUID();
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        unlockedKey,
        encoder.encode(JSON.stringify({ note, latitude, longitude }))
      );
      await transaction('queue', 'readwrite', (store) => store.put({
        client_ref: clientRef,
        metadata: { client_ref: clientRef, case_id: caseId, owner_id: ownerId, type },
        iv,
        ciphertext
      }));
      form.reset();
      await refreshQueueCount();
      pinStatus.textContent = 'Saved encrypted on this device. Reconnect to synchronize.';
      if ('serviceWorker' in navigator && 'SyncManager' in window) {
        try {
          const registration = await navigator.serviceWorker.ready;
          await registration.sync.register('femis-field-sync');
        } catch (error) {
          console.error('Background sync registration failed; will sync when the app reconnects:', error);
        }
      }
    } catch (error) {
      console.error('Could not save encrypted field record:', error);
      pinStatus.textContent = 'The field record could not be saved securely on this device.';
    }
  });

  async function handleReconnect() {
    if (!unlockedKey) {
      pinStatus.textContent = 'You are online. Unlock offline encryption to synchronize queued field records.';
      return;
    }
    try {
      await syncQueue();
    } catch (error) {
      console.error('Field record synchronization failed:', error);
      pinStatus.textContent = error.message;
    }
  }

  window.addEventListener('online', handleReconnect);
  navigator.serviceWorker?.addEventListener('message', (event) => {
    if (event.data?.type === 'FEMIS_SYNC_REQUESTED') handleReconnect();
  });
  currentOwnerId().then(refreshQueueCount).catch((error) => {
    console.error('Could not read encrypted field queue:', error);
    queueStatus.textContent = 'Local encrypted storage is unavailable.';
  });
})();
