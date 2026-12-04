const params = new URLSearchParams(location.search);
const hostname = params.get('host');
const rule = Number(params.get('rule'));
const incident = document.getElementById('incident');
const category = document.getElementById('category');
const incidentId = document.getElementById('incident-id');
const matchedRule = document.getElementById('rule');

async function reportBlock() {
  if (!hostname || !Number.isInteger(rule) || rule < 1 || rule > 2147483647) {
    category.textContent = 'Unavailable';
    incidentId.textContent = 'Unavailable';
    incident.textContent = 'No block information is available.';
    return;
  }
  document.getElementById('hostname').textContent = hostname;
  matchedRule.textContent = `Website rule #${rule}`;
  try {
    const result = await chrome.runtime.sendMessage({ type: 'blocked', hostname, rule });
    if (result?.serverOrigin) document.getElementById('return-to-portal').href = result.serverOrigin + '/';
    category.textContent = result?.category || 'Unavailable';
    incidentId.textContent = result?.incident || 'Unavailable';
    if (result?.policy_rule) {
      document.getElementById('rule-status').textContent = `${result.policy_rule} active`;
      matchedRule.textContent = `${result.policy_rule} (Website rule #${rule})`;
    }
    if (result?.client_ip) document.getElementById('client-ip').textContent = result.client_ip;
    if (result?.account) {
      const { full_name: fullName, username } = result.account;
      document.getElementById('account').textContent = fullName ? `${fullName} (${username})` : username;
    } else if (result?.account === null) {
      document.getElementById('account').textContent = 'Guest';
    }
    incident.textContent = result?.incident
      ? 'This incident was recorded in the SYSAD audit log for authorized staff to review.'
      : result?.error || 'SYSAD could not record this block.';
  } catch {
    category.textContent = 'Unavailable';
    incidentId.textContent = 'Unavailable';
    incident.textContent = 'SYSAD could not record this block.';
  }
}

reportBlock();
