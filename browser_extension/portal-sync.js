const portalOrigins = ['http://127.0.0.1:8000', 'http://localhost:8000'];

if (portalOrigins.includes(location.origin)) {
  window.addEventListener('message', async event => {
    if (event.source !== window || event.origin !== location.origin ||
        event.data?.type !== 'sysad:sync-website-rules') return;

    let status;
    try {
      status = await chrome.runtime.sendMessage({ type: 'sync-website-rules' });
    } catch {
      status = { connected: false, error: 'Reload SYSAD Web Filter and refresh the portal.' };
    }
    window.postMessage({
      type: 'sysad:website-rules-synced',
      requestId: event.data.requestId,
      status
    }, location.origin);
  });
}
