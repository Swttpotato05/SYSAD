const portalOrigin = 'http://127.0.0.1:8000';
const apiBase = portalOrigin + '/api/browser-extension';
const syncAlarm = 'sysad-sync';
const syncIntervalMinutes = 0.5;
let currentSync;

async function callSysad(path, payload) {
  const options = {
    credentials: 'include',
    cache: 'no-store',
    headers: { 'X-SYSAD-Extension': chrome.runtime.id },
    signal: AbortSignal.timeout(4000)
  };
  if (payload) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }

  const response = await fetch(apiBase + path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'SYSAD could not serve the request.');
  return data;
}

function browserRule(entry, priority) {
  const literal = entry.pattern.replace(/[.]/g, '\\.');
  const host = entry.pattern.includes('.')
    ? `(?:[a-z0-9-]+\\.)*${literal}\\.?`
    : `[a-z0-9.-]*${literal}[a-z0-9.-]*`;
  return {
    id: entry.id,
    priority,
    action: {
      type: 'redirect',
      redirect: { regexSubstitution: chrome.runtime.getURL('blocked.html') + `?rule=${entry.id}&host=\\1` }
    },
    condition: {
      regexFilter: `^https?://(${host})(?::[0-9]+)?(?:[/?#].*)?$`,
      excludedRequestDomains: ['127.0.0.1', 'localhost'],
      resourceTypes: ['main_frame']
    }
  };
}

async function applyRules(rules, existing) {
  if (rules.length > chrome.declarativeNetRequest.MAX_NUMBER_OF_REGEX_RULES) {
    throw new Error('This browser cannot load that many filter rules.');
  }
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map(rule => rule.id),
    addRules: rules.map((entry, index) => browserRule(entry, rules.length - index))
  });
}

async function refreshRules(existing) {
  let rules;
  try {
    ({ rules } = await callSysad('/rules'));
  } catch {
    try {
      if (existing.length) await applyRules([], existing);
      return { connected: false, paused: true, count: 0, error: 'SYSAD is unavailable. Website blocking is paused.' };
    } catch {
      return { connected: false, count: existing.length, error: 'Could not pause website blocking.' };
    }
  }

  try {
    await applyRules(rules, existing);
    return { connected: true, count: rules.length, syncedAt: Date.now() };
  } catch (error) {
    return { connected: false, count: existing.length, error: error.message };
  }
}

async function updateRules() {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const status = await refreshRules(existing);
  await chrome.storage.local.set({ status });
  return status;
}

function syncRules(forceFresh = false) {
  if (currentSync && forceFresh) {
    return currentSync.then(() => syncRules(), () => syncRules());
  }
  if (!currentSync) {
    currentSync = updateRules().finally(() => { currentSync = undefined; });
  }
  return currentSync;
}

async function ensureSyncAlarm() {
  const alarm = await chrome.alarms.get(syncAlarm);
  if (alarm?.periodInMinutes !== syncIntervalMinutes) {
    await chrome.alarms.create(syncAlarm, { periodInMinutes: syncIntervalMinutes });
  }
}

async function startSync() {
  await ensureSyncAlarm();
  await syncRules();
}

chrome.runtime.onInstalled.addListener(startSync);
chrome.runtime.onStartup.addListener(startSync);
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === syncAlarm) syncRules();
});

ensureSyncAlarm().catch(console.error);

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  const page = sender.url?.split('?')[0];
  if (message.type === 'sync-website-rules' && sender.frameId === 0 &&
      (sender.url?.startsWith(portalOrigin + '/') || sender.url?.startsWith('http://localhost:8000/'))) {
    syncRules(true).then(
      status => respond({ connected: status.connected, error: status.error }),
      () => respond({ connected: false, error: 'The extension could not apply the latest rules.' })
    );
    return true;
  }
  if (message.type === 'sync' && page === chrome.runtime.getURL('popup.html')) {
    syncRules(true).then(respond, () => respond({ connected: false, error: 'Could not update rules.' }));
    return true;
  }
  if (message.type === 'blocked' && sender.frameId === 0 && page === chrome.runtime.getURL('blocked.html')) {
    callSysad('/blocked', { rule_id: message.rule, hostname: message.hostname }).then(
      respond, error => respond({ error: error.message })
    );
    return true;
  }
});
