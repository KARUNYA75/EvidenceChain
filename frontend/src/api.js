const API_BASE = '/api';

async function parseError(response) {
  try {
    const data = await response.json();
    if (data && data.error) {
      return data.error;
    }
  } catch {
    // Ignore non-JSON error body.
  }
  return `Request failed with HTTP ${response.status}.`;
}

async function requestJson(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  if (!response.ok) {
    throw new Error(await parseError(response));
  }
  return response.json();
}

export async function downloadFile(path, fallbackFilename) {
  const response = await fetch(`${API_BASE}${path}`);
  if (!response.ok) {
    throw new Error(await parseError(response));
  }
  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const filename = match ? match[1] : fallbackFilename;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);

  return {
    filename,
    bundleSha256: response.headers.get('X-Bundle-SHA256'),
    reportId: response.headers.get('X-Report-ID'),
  };
}

export const api = {
  getDashboard: () => requestJson('/dashboard'),
  verifyGlobalLedger: () => requestJson('/custody/verify'),

  listEvidence: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set('q', params.q);
    if (params.status) qs.set('status', params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson(`/evidence${suffix}`);
  },
  getEvidenceDetail: (id) => requestJson(`/evidence/${encodeURIComponent(id)}`),
  uploadEvidence: (formData) =>
    requestJson('/evidence', {
      method: 'POST',
      body: formData,
    }),
  verifyEvidence: (id, actor) =>
    requestJson(`/evidence/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor }),
    }),
  requestTimestamp: (id, payload) =>
    requestJson(`/evidence/${encodeURIComponent(id)}/timestamp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  verifyTimestamp: (evidenceId, tsId, formDataOrJson) => {
    if (formDataOrJson instanceof FormData) {
      return requestJson(
        `/evidence/${encodeURIComponent(evidenceId)}/timestamps/${encodeURIComponent(tsId)}/verify`,
        { method: 'POST', body: formDataOrJson }
      );
    }
    return requestJson(
      `/evidence/${encodeURIComponent(evidenceId)}/timestamps/${encodeURIComponent(tsId)}/verify`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(formDataOrJson || {}),
      }
    );
  },
  signEvidence: (id, payload) =>
    requestJson(`/evidence/${encodeURIComponent(id)}/sign`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {}),
    }),
  verifySignature: (evidenceId, sigId, payload) =>
    requestJson(
      `/evidence/${encodeURIComponent(evidenceId)}/signatures/${encodeURIComponent(sigId)}/verify`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {}),
      }
    ),

  getKeys: () => requestJson('/keys'),
  generateKey: (label) =>
    requestJson('/keys/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label }),
    }),

  verifyAllTampering: (actor) =>
    requestJson('/tampering/verify-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor }),
    }),
  compareSuspectFile: (formData) =>
    requestJson('/tampering/compare', {
      method: 'POST',
      body: formData,
    }),

  verifyBundle: (formData) =>
    requestJson('/verify/bundle', {
      method: 'POST',
      body: formData,
    }),

  downloadEvidence: (id, filename) =>
    downloadFile(`/evidence/${encodeURIComponent(id)}/download`, filename),
  downloadBundle: (id, actor) =>
    downloadFile(
      `/evidence/${encodeURIComponent(id)}/bundle${actor ? `?actor=${encodeURIComponent(actor)}` : ''}`,
      `evidence-bundle-${id.slice(0, 8)}.zip`
    ),
  downloadReportPdf: (id, actor) =>
    downloadFile(
      `/evidence/${encodeURIComponent(id)}/report.pdf${actor ? `?actor=${encodeURIComponent(actor)}` : ''}`,
      `forensic-report-${id.slice(0, 8)}.pdf`
    ),
  downloadReportJson: (id, actor) =>
    downloadFile(
      `/evidence/${encodeURIComponent(id)}/report.json${actor ? `?actor=${encodeURIComponent(actor)}` : ''}`,
      `forensic-report-${id.slice(0, 8)}.json`
    ),
  downloadActivePublicKey: () =>
    downloadFile('/keys/active/public', 'evidence-chain-public-key.pem'),
  downloadTimestampTsr: (evidenceId, tsId) =>
    downloadFile(
      `/evidence/${encodeURIComponent(evidenceId)}/timestamps/${encodeURIComponent(tsId)}/download`,
      `timestamp-${tsId.slice(0, 8)}.tsr`
    ),
};
