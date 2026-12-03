const status = document.getElementById('status');
const sync = document.getElementById('sync');

function showStatus(result) {
  if (!result) {
    status.textContent = 'Start SYSAD and sync the rules.';
  } else if (result.connected) {
    status.textContent = `${result.count} active rules · Synced at ${new Date(result.syncedAt).toLocaleTimeString()}`;
  } else if (result.paused) {
    status.textContent = 'SYSAD is unavailable. Website blocking is paused.';
  } else {
    const reason = result.error || 'Sync unavailable.';
    status.textContent = `${reason} ${result.count ?? 0} previously synced rules remain active.`;
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.status) showStatus(changes.status.newValue);
});

async function syncNow() {
  sync.disabled = true;
  status.textContent = 'Syncing rules…';
  try {
    showStatus(await chrome.runtime.sendMessage({ type: 'sync' }));
  } catch {
    status.textContent = 'Could not sync rules.';
  } finally {
    sync.disabled = false;
  }
}

sync.addEventListener('click', syncNow);
syncNow();
