const portalOrigin = 'http://127.0.0.1:8000';
const syncAlarm = 'sysad-sync';
const syncIntervalMinutes = 0.5;
let currentSync;

async function serverSettings() {
  const { serverOrigin = portalOrigin, extensionKey = '' } = await chrome.storage.local.get(['serverOrigin', 'extensionKey']);
  return { serverOrigin, extensionKey };
}

async function callSysad(settings, path, payload) {
  const options = {
    credentials: 'include',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'X-SYSAD-Extension': chrome.runtime.id },
    signal: AbortSignal.timeout(4000)
  };
  if (settings.extensionKey) options.headers['X-SYSAD-Extension-Key'] = settings.extensionKey;
  if (payload) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }

  const response = await fetch(settings.serverOrigin + '/api/browser-extension' + path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'SYSAD could not serve the request.');
  return data;
}

function browserRule(entry, priority, excludedDomains) {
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
      excludedRequestDomains: excludedDomains,
      resourceTypes: ['main_frame']
    }
  };
}

async function applyRules(rules, existing, serverOrigin) {
  if (rules.length > chrome.declarativeNetRequest.MAX_NUMBER_OF_REGEX_RULES) {
    throw new Error('This browser cannot load that many filter rules.');
  }
  const excludedDomains = [...new Set(['127.0.0.1', 'localhost', new URL(serverOrigin).hostname])];
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: existing.map(rule => rule.id),
    addRules: rules.map((entry, index) => browserRule(entry, rules.length - index, excludedDomains))
  });
}

async function refreshRules(existing, settings) {
  let rules;
  try {
    ({ rules } = await callSysad(settings, '/rules'));
  } catch (error) {
    try {
      if (existing.length) await applyRules([], existing, settings.serverOrigin);
      return { connected: false, paused: true, count: 0, error: error.message };
    } catch {
      return { connected: false, count: existing.length, error: 'Could not pause website blocking.' };
    }
  }

  try {
    await applyRules(rules, existing, settings.serverOrigin);
    return { connected: true, count: rules.length, syncedAt: Date.now() };
  } catch (error) {
    return { connected: false, count: existing.length, error: error.message };
  }
}

async function updateRules() {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const status = await refreshRules(existing, await serverSettings());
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

async function configureServer(address, key) {
  let url;
  try {
    url = new URL(address.trim() || portalOrigin);
  } catch {
    throw new Error('Enter the full SYSAD server URL, including http:// or https://.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash || url.hostname.includes(':')) {
    throw new Error('Enter the SYSAD server URL with just the protocol, host, and port.');
  }
  const serverOrigin = url.origin === 'http://localhost:8000' ? portalOrigin : url.origin;
  const previous = await serverSettings();
  const extensionKey = serverOrigin === portalOrigin ? '' : key.trim() ||
    (previous.serverOrigin === serverOrigin ? previous.extensionKey : '');
  if (serverOrigin !== portalOrigin && !/^[!-~]{1,256}$/.test(extensionKey)) {
    throw new Error('Enter the matching web filter key from the SYSAD server.');
  }
  await chrome.storage.local.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });
  await chrome.storage.local.set({ serverOrigin, extensionKey });
  return syncRules(true);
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
  if (message.type === 'configure-server' && page === chrome.runtime.getURL('popup.html')) {
    configureServer(message.address, message.key).then(respond, error => respond({ error: error.message }));
    return true;
  }
  if (message.type === 'blocked' && sender.frameId === 0 && page === chrome.runtime.getURL('blocked.html')) {
    serverSettings().then(async settings => {
      try {
        const incident = await callSysad(settings, '/blocked', { rule_id: message.rule, hostname: message.hostname });
        return { ...incident, serverOrigin: settings.serverOrigin };
      } catch (error) {
        return { error: error.message, serverOrigin: settings.serverOrigin };
      }
    }).then(respond, () => respond({ error: 'SYSAD could not record this block.' }));
    return true;
  }
});
