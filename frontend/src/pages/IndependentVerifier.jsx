import { useState } from 'react';
import { FileCheck2 } from 'lucide-react';
import { api } from '../api.js';
import { formatUtc } from '../utils/format.js';
import CopyField from '../components/CopyField.jsx';
import ErrorBanner from '../components/ErrorBanner.jsx';
import StatusBadge from '../components/StatusBadge.jsx';

export default function IndependentVerifier() {
  const [bundleFile, setBundleFile] = useState(null);
  const [trustedPubKeyPem, setTrustedPubKeyPem] = useState('');
  const [trustedPubKeyFile, setTrustedPubKeyFile] = useState(null);
  const [tsaCaFile, setTsaCaFile] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  async function handleVerify(e) {
    e.preventDefault();
    setError('');
    setResult(null);

    if (!bundleFile) {
      setError('Please select an Evidence Bundle (.zip) file to verify.');
      return;
    }

    const formData = new FormData();
    formData.append('bundle', bundleFile);
    if (trustedPubKeyFile) {
      formData.append('trusted_public_key', trustedPubKeyFile);
    } else if (trustedPubKeyPem.trim()) {
      formData.append('trusted_public_key_pem', trustedPubKeyPem.trim());
    }
    if (tsaCaFile) {
      formData.append('tsa_ca_cert', tsaCaFile);
    }

    setVerifying(true);
    try {
      const res = await api.verifyBundle(formData);
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Independent Verifier</h1>
          <p className="page-subtitle">
            Statelessly verify any exported Evidence Bundle (.zip) without relying on the server
            database. Checks manifest hashes, evidence SHA-256, custody hash chain, RFC 3161
            timestamp tokens, and Ed25519 signatures.
          </p>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />

      <div className="card">
        <div className="card-header">
          <h2>
            <FileCheck2 size={16} />
            <span>Upload Evidence Bundle for Independent Verification</span>
          </h2>
        </div>
        <div className="card-body">
          <form onSubmit={handleVerify}>
            <div className="form-group">
              <label className="form-label" htmlFor="bundle-zip">
                Evidence Bundle Archive (.zip) *
              </label>
              <div className="file-drop">
                <FileCheck2 size={24} color="#2563a8" />
                <div className="text-small mt-2" style={{ color: 'var(--text-secondary)' }}>
                  {bundleFile
                    ? bundleFile.name
                    : 'Select an evidence-bundle-*.zip archive'}
                </div>
                <input
                  id="bundle-zip"
                  type="file"
                  accept=".zip,application/zip"
                  onChange={(e) => setBundleFile(e.target.files?.[0] || null)}
                  required
                />
              </div>
            </div>

            <div className="form-row">
              <div className="form-group">
                <label className="form-label" htmlFor="verifier-pubkey-file">
                  Trusted Ed25519 Public Key PEM (Optional)
                </label>
                <input
                  id="verifier-pubkey-file"
                  type="file"
                  accept=".pem,.pub"
                  className="form-control"
                  onChange={(e) => setTrustedPubKeyFile(e.target.files?.[0] || null)}
                />
                <span className="form-hint">
                  Upload a known-good public key file, or paste it below to verify signer identity.
                </span>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="verifier-ca-file">
                  Trusted TSA Root / Intermediate CA PEM (Optional)
                </label>
                <input
                  id="verifier-ca-file"
                  type="file"
                  accept=".pem,.crt,.cer"
                  className="form-control"
                  onChange={(e) => setTsaCaFile(e.target.files?.[0] || null)}
                />
                <span className="form-hint">
                  If omitted, TSA certificate chains are checked against the default certifi Mozilla
                  trust store.
                </span>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="verifier-pubkey-text">
                Or Paste Trusted Public Key PEM (Optional)
              </label>
              <textarea
                id="verifier-pubkey-text"
                className="form-textarea"
                placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
                value={trustedPubKeyPem}
                onChange={(e) => setTrustedPubKeyPem(e.target.value)}
                disabled={Boolean(trustedPubKeyFile)}
              />
            </div>

            <button type="submit" className="btn btn-primary" disabled={verifying || !bundleFile}>
              <FileCheck2 size={15} />
              <span>{verifying ? 'Verifying Bundle…' : 'Verify Evidence Bundle'}</span>
            </button>
          </form>

          <p className="muted mt-3">
            Prefer fully offline verification? Run{' '}
            <code>python verify_bundle.py &lt;bundle.zip&gt;</code> directly from the project
            folder without starting the web server.
          </p>
        </div>
      </div>

      {result && (
        <div>
          <div className="card">
            <div className="card-header">
              <h2>Verification Verdict</h2>
              <div className="inline-actions">
                <StatusBadge status={result.verdict} />
                <StatusBadge status="PASS" label={`Passed: ${result.summary.passed}`} />
                <StatusBadge
                  status={result.summary.warnings > 0 ? 'WARN' : 'neutral'}
                  label={`Warnings: ${result.summary.warnings}`}
                />
                <StatusBadge
                  status={result.summary.failed > 0 ? 'FAIL' : 'neutral'}
                  label={`Failed: ${result.summary.failed}`}
                />
              </div>
            </div>
            <div className="card-body">
              {result.evidence && (
                <table className="kv-table mb-4">
                  <tbody>
                    <tr>
                      <th>Evidence ID</th>
                      <td className="mono">{result.evidence.id}</td>
                    </tr>
                    <tr>
                      <th>Original Filename</th>
                      <td>{result.evidence.original_filename}</td>
                    </tr>
                    <tr>
                      <th>Recorded SHA-256</th>
                      <td>
                        <CopyField value={result.evidence.sha256} />
                      </td>
                    </tr>
                    <tr>
                      <th>Bundle SHA-256</th>
                      <td>
                        <CopyField value={result.manifest?.bundle_sha256} />
                      </td>
                    </tr>
                    <tr>
                      <th>Verified At (UTC)</th>
                      <td>{formatUtc(result.verified_at)}</td>
                    </tr>
                  </tbody>
                </table>
              )}

              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Check</th>
                      <th>Status</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.checks.map((chk, idx) => (
                      <tr key={`${chk.name}-${idx}`}>
                        <td style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{chk.name}</td>
                        <td>
                          <StatusBadge status={chk.status} />
                        </td>
                        <td style={{ wordBreak: 'break-word' }}>{chk.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
