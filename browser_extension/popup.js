const status = document.getElementById('status');
const sync = document.getElementById('sync');
const form = document.getElementById('server-form');
const address = document.getElementById('server-address');
const key = document.getElementById('server-key');
const save = document.getElementById('save-server');

function showStatus(result) {
  if (!result) {
    status.textContent = 'Start SYSAD and sync the rules.';
  } else if (result.connected) {
    status.textContent = `${result.count} active rules · Synced at ${new Date(result.syncedAt).toLocaleTimeString()}`;
  } else if (result.paused) {
    status.textContent = result.error?.startsWith('SYSAD rejected')
      ? `Website blocking is paused. ${result.error}`
      : 'SYSAD is unavailable. Website blocking is paused.';
  } else {
    const reason = result.error || 'Sync unavailable.';
    status.textContent = result.count ? `${reason} ${result.count} previously synced rules remain active.` : reason;
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.status) showStatus(changes.status.newValue);
});

async function syncNow(message = { type: 'sync' }) {
  sync.disabled = true;
  save.disabled = true;
  status.textContent = 'Syncing rules…';
  try {
    showStatus(await chrome.runtime.sendMessage(message));
  } catch {
    status.textContent = 'Could not sync rules.';
  } finally {
    sync.disabled = false;
    save.disabled = false;
  }
}

sync.addEventListener('click', () => syncNow());
form.addEventListener('submit', async event => {
  event.preventDefault();
  await syncNow({ type: 'configure-server', address: address.value, key: key.value });
  key.value = '';
});
chrome.storage.local.get('serverOrigin').then(({ serverOrigin }) => {
  address.value = serverOrigin || 'http://127.0.0.1:8000';
  return syncNow();
}).catch(() => showStatus({ error: 'Could not read the saved server address.' }));
