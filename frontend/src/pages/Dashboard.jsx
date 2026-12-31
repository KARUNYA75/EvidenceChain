import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, KeyRound, RefreshCw, ShieldCheck, Upload } from 'lucide-react';
import { api } from '../api.js';
import { formatUtc, shortHash } from '../utils/format.js';
import StatusBadge from '../components/StatusBadge.jsx';
import ErrorBanner from '../components/ErrorBanner.jsx';

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busyKey, setBusyKey] = useState(false);
  const [busyLedger, setBusyLedger] = useState(false);

  async function loadDashboard() {
    setLoading(true);
    setError('');
    try {
      const result = await api.getDashboard();
      setData(result);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDashboard();
  }, []);

  async function handleGenerateKey() {
    setBusyKey(true);
    setError('');
    setNotice('');
    try {
      const key = await api.generateKey('Evidence Chain Local Signing Key');
      setNotice(`Generated Ed25519 signing key (${key.fingerprint.slice(0, 16)}…).`);
      await loadDashboard();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyKey(false);
    }
  }

  async function handleExportPublicKey() {
    setError('');
    try {
      await api.downloadActivePublicKey();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleVerifyLedger() {
    setBusyLedger(true);
    setError('');
    setNotice('');
    try {
      const res = await api.verifyGlobalLedger();
      setData((prev) =>
        prev ? { ...prev, system: { ...prev.system, custody_ledger: res } } : prev
      );
      setNotice(
        res.valid
          ? `Global custody ledger verified: ${res.total_events} event(s) intact.`
          : `Custody ledger verification detected ${res.errors.length} issue(s).`
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyLedger(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Dashboard</h1>
          <p className="page-subtitle">
            Overview of digital evidence records, cryptographic protections, and ledger integrity.
          </p>
        </div>
        <div className="header-actions">
          <button type="button" className="btn btn-outline" onClick={loadDashboard} disabled={loading}>
            <RefreshCw size={15} />
            <span>Refresh</span>
          </button>
          <Link to="/upload" className="btn btn-primary">
            <Upload size={15} />
            <span>Upload Evidence</span>
          </Link>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />
      <ErrorBanner type="success" message={notice} onClose={() => setNotice('')} />

      {loading && !data ? (
        <div className="loading-box">Loading dashboard data…</div>
      ) : data ? (
        <>
          <div className="stats-grid">
            <div className="stat-card">
              <div className="stat-label">Evidence Files</div>
              <div className="stat-value">{data.metrics.total_evidence}</div>
              <div className="stat-note">{data.metrics.total_size_human} stored</div>
            </div>
            <div className="stat-card ok">
              <div className="stat-label">Intact</div>
              <div className="stat-value">{data.metrics.intact_count}</div>
              <div className="stat-note">Verified SHA-256 baseline</div>
            </div>
            <div className={`stat-card ${data.metrics.tampered_count + data.metrics.missing_count > 0 ? 'err' : 'accent'}`}>
              <div className="stat-label">Tampered / Missing</div>
              <div className="stat-value">
                {data.metrics.tampered_count + data.metrics.missing_count}
              </div>
              <div className="stat-note">
                {data.metrics.tampered_count} tampered &middot; {data.metrics.missing_count} missing
              </div>
            </div>
            <div className="stat-card accent">
              <div className="stat-label">Timestamped</div>
              <div className="stat-value">{data.metrics.timestamped_evidence_count}</div>
              <div className="stat-note">{data.metrics.total_timestamps} RFC 3161 token(s)</div>
            </div>
            <div className="stat-card accent">
              <div className="stat-label">Digitally Signed</div>
              <div className="stat-value">{data.metrics.signed_evidence_count}</div>
              <div className="stat-note">{data.metrics.total_signatures} Ed25519 signature(s)</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Custody Events</div>
              <div className="stat-value">{data.metrics.total_custody_events}</div>
              <div className="stat-note">Append-only hash ledger</div>
            </div>
          </div>

          <div className="two-col-grid">
            <div className="card" style={{ marginBottom: 0 }}>
              <div className="card-header">
                <h2>
                  <ShieldCheck size={16} />
                  <span>Chain of Custody &amp; TSA Configuration</span>
                </h2>
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  onClick={handleVerifyLedger}
                  disabled={busyLedger}
                >
                  {busyLedger ? 'Verifying…' : 'Verify Ledger'}
                </button>
              </div>
              <div className="card-body compact">
                <table className="kv-table">
                  <tbody>
                    <tr>
                      <th>Ledger Integrity</th>
                      <td>
                        <StatusBadge
                          status={data.system.custody_ledger.valid ? 'VALID' : 'BROKEN'}
                        />{' '}
                        <span className="muted">
                          {data.system.custody_ledger.total_events} event(s) checked
                        </span>
                      </td>
                    </tr>
                    <tr>
                      <th>TSA Endpoint</th>
                      <td>
                        <span className="mono">{data.system.tsa_url || 'Not configured'}</span>
                      </td>
                    </tr>
                    <tr>
                      <th>Custom TSA CA File</th>
                      <td>
                        {data.system.tsa_ca_file_configured ? (
                          <span className="mono">{data.system.tsa_ca_file}</span>
                        ) : (
                          <span className="muted">
                            Not set (uses certifi Mozilla root bundle)
                          </span>
                        )}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card" style={{ marginBottom: 0 }}>
              <div className="card-header">
                <h2>
                  <KeyRound size={16} />
                  <span>Active Signing Key</span>
                </h2>
                <div className="inline-actions">
                  {data.system.signing_key.configured && (
                    <button
                      type="button"
                      className="btn btn-outline btn-sm"
                      onClick={handleExportPublicKey}
                    >
                      <Download size={13} />
                      <span>Public Key</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleGenerateKey}
                    disabled={busyKey}
                  >
                    {busyKey
                      ? 'Generating…'
                      : data.system.signing_key.configured
                        ? 'Rotate Key'
                        : 'Generate Key'}
                  </button>
                </div>
              </div>
              <div className="card-body compact">
                {data.system.signing_key.configured ? (
                  <table className="kv-table">
                    <tbody>
                      <tr>
                        <th>Algorithm</th>
                        <td>{data.system.signing_key.algorithm}</td>
                      </tr>
                      <tr>
                        <th>Label</th>
                        <td>{data.system.signing_key.label}</td>
                      </tr>
                      <tr>
                        <th>Fingerprint</th>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          {data.system.signing_key.fingerprint}
                        </td>
                      </tr>
                      <tr>
                        <th>Protection</th>
                        <td>
                          {data.system.signing_key.is_encrypted
                            ? 'Encrypted PEM (passphrase via env)'
                            : 'Local PEM (unencrypted; restrictive permissions)'}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                ) : (
                  <p className="text-small" style={{ color: 'var(--text-secondary)' }}>
                    No Ed25519 signing key has been generated yet. Click <strong>Generate Key</strong>{' '}
                    above, or one will be created automatically the first time you sign an evidence item.
                  </p>
                )}
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2>Recent Evidence</h2>
              <Link to="/evidence" className="btn btn-outline btn-sm">
                View All Evidence
              </Link>
            </div>
            {data.recent_evidence.length === 0 ? (
              <div className="empty-state">
                <h3>No evidence uploaded yet</h3>
                <p>
                  Upload a digital evidence file to compute its SHA-256 hash, extract metadata,
                  and initialize its append-only Chain of Custody log.
                </p>
                <Link to="/upload" className="btn btn-primary">
                  <Upload size={15} />
                  <span>Upload First Evidence File</span>
                </Link>
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>SHA-256</th>
                      <th>Size</th>
                      <th>Integrity</th>
                      <th>Protections</th>
                      <th>Uploaded</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_evidence.map((item) => (
                      <tr key={item.id}>
                        <td>
                          <Link to={`/evidence/${item.id}`} style={{ fontWeight: 600 }}>
                            {item.original_filename}
                          </Link>
                          {item.case_reference && (
                            <div className="muted">Case: {item.case_reference}</div>
                          )}
                        </td>
                        <td className="mono">{shortHash(item.sha256_hash, 16)}</td>
                        <td style={{ whiteSpace: 'nowrap' }}>{item.file_size_human}</td>
                        <td>
                          <StatusBadge status={item.integrity_status} />
                        </td>
                        <td>
                          <div className="inline-actions" style={{ gap: 5 }}>
                            <StatusBadge
                              status={item.timestamp_count > 0 ? 'GRANTED' : 'neutral'}
                              label={`TSA: ${item.timestamp_count}`}
                            />
                            <StatusBadge
                              status={item.signature_count > 0 ? 'VALID' : 'neutral'}
                              label={`Sig: ${item.signature_count}`}
                            />
                          </div>
                        </td>
                        <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                          {formatUtc(item.uploaded_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}
