import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileSearch, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api.js';
import { formatUtc } from '../utils/format.js';
import CopyField from '../components/CopyField.jsx';
import ErrorBanner from '../components/ErrorBanner.jsx';
import StatusBadge from '../components/StatusBadge.jsx';

export default function TamperingDetection() {
  const [evidenceList, setEvidenceList] = useState([]);
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);

  const [mode, setMode] = useState('record');
  const [selectedId, setSelectedId] = useState('');
  const [expectedHash, setExpectedHash] = useState('');
  const [suspectFile, setSuspectFile] = useState(null);
  const [logEvent, setLogEvent] = useState(true);
  const [actor, setActor] = useState('');
  const [comparing, setComparing] = useState(false);
  const [compareResult, setCompareResult] = useState(null);

  const [error, setError] = useState('');

  useEffect(() => {
    api
      .listEvidence()
      .then((res) => setEvidenceList(res.items || []))
      .catch((err) => setError(err.message));
  }, []);

  async function handleVerifyAll() {
    setScanning(true);
    setError('');
    try {
      const res = await api.verifyAllTampering(actor.trim() || 'System');
      setScanResult(res);
      const updated = await api.listEvidence();
      setEvidenceList(updated.items || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  }

  async function handleCompare(e) {
    e.preventDefault();
    setError('');
    setCompareResult(null);

    if (!suspectFile) {
      setError('Please select a file to compare.');
      return;
    }
    if (mode === 'record' && !selectedId) {
      setError('Please select an evidence record to compare against.');
      return;
    }
    if (mode === 'hash' && expectedHash.trim().length !== 64) {
      setError('Please enter a valid 64-character hexadecimal SHA-256 hash.');
      return;
    }

    const formData = new FormData();
    formData.append('file', suspectFile);
    if (mode === 'record') {
      formData.append('evidence_id', selectedId);
      formData.append('log_event', logEvent ? 'true' : 'false');
    } else {
      formData.append('expected_sha256', expectedHash.trim());
      formData.append('log_event', 'false');
    }
    formData.append('actor', actor.trim() || 'Unspecified Examiner');

    setComparing(true);
    try {
      const res = await api.compareSuspectFile(formData);
      setCompareResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setComparing(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Tampering Detection</h1>
          <p className="page-subtitle">
            Re-hash stored evidence files on disk or compare a suspect copy against a recorded
            SHA-256 baseline to detect byte-level changes.
          </p>
        </div>
        <div className="header-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleVerifyAll}
            disabled={scanning}
          >
            <ShieldCheck size={15} />
            <span>{scanning ? 'Scanning Files…' : 'Verify All Stored Evidence'}</span>
          </button>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />

      {scanResult && (
        <div className="card">
          <div className="card-header">
            <h2>System-Wide Integrity Scan Results</h2>
            <div className="inline-actions">
              <StatusBadge status="INTACT" label={`Intact: ${scanResult.intact_count}`} />
              <StatusBadge
                status={scanResult.tampered_count > 0 ? 'TAMPERED' : 'neutral'}
                label={`Tampered: ${scanResult.tampered_count}`}
              />
              <StatusBadge
                status={scanResult.missing_count > 0 ? 'MISSING' : 'neutral'}
                label={`Missing: ${scanResult.missing_count}`}
              />
            </div>
          </div>
          {scanResult.results.length === 0 ? (
            <div className="card-body">
              <p className="muted">No evidence records are stored to scan.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Evidence</th>
                    <th>Status</th>
                    <th>Recorded SHA-256</th>
                    <th>Live SHA-256</th>
                    <th>Checked (UTC)</th>
                  </tr>
                </thead>
                <tbody>
                  {scanResult.results.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <Link to={`/evidence/${r.id}`} style={{ fontWeight: 600 }}>
                          {r.original_filename}
                        </Link>
                      </td>
                      <td>
                        <StatusBadge status={r.status} />
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                        {r.recorded_sha256}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                        {r.live_sha256 || 'File missing'}
                      </td>
                      <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                        {formatUtc(r.checked_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <h2>
            <FileSearch size={16} />
            <span>Compare a Suspect Copy</span>
          </h2>
        </div>
        <div className="card-body">
          <form onSubmit={handleCompare}>
            <div className="inline-actions mb-4">
              <button
                type="button"
                className={`btn btn-sm ${mode === 'record' ? 'btn-primary' : 'btn-outline'}`}
                onClick={() => setMode('record')}
              >
                Compare Against Evidence Record
              </button>
              <button
                type="button"
                className={`btn btn-sm ${mode === 'hash' ? 'btn-primary' : 'btn-outline'}`}
                onClick={() => setMode('hash')}
              >
                Compare Against Expected SHA-256
              </button>
            </div>

            {mode === 'record' ? (
              <div className="form-group">
                <label className="form-label" htmlFor="cmp-evidence">
                  Original Evidence Record *
                </label>
                <select
                  id="cmp-evidence"
                  className="form-select"
                  value={selectedId}
                  onChange={(e) => setSelectedId(e.target.value)}
                  required
                >
                  <option value="">Select an evidence record…</option>
                  {evidenceList.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.original_filename} ({item.sha256_hash.slice(0, 12)}…)
                    </option>
                  ))}
                </select>
                {evidenceList.length === 0 && (
                  <span className="form-hint">
                    No evidence records stored yet. Switch to &ldquo;Compare Against Expected
                    SHA-256&rdquo; or upload evidence first.
                  </span>
                )}
              </div>
            ) : (
              <div className="form-group">
                <label className="form-label" htmlFor="cmp-hash">
                  Expected SHA-256 Hash (64 hex chars) *
                </label>
                <input
                  id="cmp-hash"
                  type="text"
                  className="form-control mono"
                  value={expectedHash}
                  onChange={(e) => setExpectedHash(e.target.value)}
                  placeholder="e.g. e3b0c44298fc1c149afbf4c8996fb924..."
                  required
                />
              </div>
            )}

            <div className="form-row">
              <div className="form-group">
                <label className="form-label" htmlFor="cmp-file">
                  Suspect File to Verify *
                </label>
                <input
                  id="cmp-file"
                  type="file"
                  className="form-control"
                  onChange={(e) => setSuspectFile(e.target.files?.[0] || null)}
                  required
                />
                <span className="form-hint">
                  Stream-hashed only; the original stored evidence file is never overwritten.
                </span>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="cmp-actor">
                  Examiner / Actor Name (Optional)
                </label>
                <input
                  id="cmp-actor"
                  type="text"
                  className="form-control"
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  placeholder="Recorded if logged to Chain of Custody"
                />
              </div>
            </div>

            {mode === 'record' && (
              <div className="form-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={logEvent}
                    onChange={(e) => setLogEvent(e.target.checked)}
                  />
                  <span>Record this verification result in the evidence&rsquo;s Chain of Custody</span>
                </label>
              </div>
            )}

            <button type="submit" className="btn btn-primary" disabled={comparing}>
              <ShieldAlert size={15} />
              <span>{comparing ? 'Computing SHA-256…' : 'Check for Tampering'}</span>
            </button>
          </form>

          {compareResult && (
            <div className="mt-4">
              <ErrorBanner
                type={compareResult.result === 'INTACT' ? 'success' : 'error'}
                message={
                  compareResult.result === 'INTACT'
                    ? `NO TAMPERING DETECTED: '${compareResult.compared_filename}' matches the expected SHA-256 digest.`
                    : `TAMPERING DETECTED: '${compareResult.compared_filename}' does NOT match the expected SHA-256 digest.`
                }
              />
              <table className="kv-table">
                <tbody>
                  <tr>
                    <th>Result</th>
                    <td>
                      <StatusBadge status={compareResult.result} />
                    </td>
                  </tr>
                  <tr>
                    <th>Expected SHA-256</th>
                    <td>
                      <CopyField value={compareResult.expected_sha256} />
                    </td>
                  </tr>
                  <tr>
                    <th>Actual SHA-256</th>
                    <td>
                      <CopyField value={compareResult.actual_sha256} />
                    </td>
                  </tr>
                  <tr>
                    <th>File Size Comparison</th>
                    <td>
                      {compareResult.expected_size !== null
                        ? `Expected ${compareResult.expected_size} bytes · Actual ${compareResult.actual_size} bytes (delta: ${compareResult.size_delta_bytes >= 0 ? '+' : ''}${compareResult.size_delta_bytes} bytes)`
                        : `Actual ${compareResult.actual_size} bytes (${compareResult.actual_size_human})`}
                    </td>
                  </tr>
                  <tr>
                    <th>Checked (UTC)</th>
                    <td>
                      {formatUtc(compareResult.checked_at)}
                      {compareResult.logged_to_custody && ' · Logged to Chain of Custody'}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
