import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  Clock,
  Download,
  FileArchive,
  FileJson,
  FileText,
  KeyRound,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api.js';
import { flattenObject, formatUtc, shortHash } from '../utils/format.js';
import CopyField from '../components/CopyField.jsx';
import ErrorBanner from '../components/ErrorBanner.jsx';
import StatusBadge from '../components/StatusBadge.jsx';

export default function EvidenceDetail() {
  const { id } = useParams();
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busyAction, setBusyAction] = useState('');

  // Timestamp form state
  const [tsaUrl, setTsaUrl] = useState('');
  const [actorName, setActorName] = useState('');
  const [caFiles, setCaFiles] = useState({});

  // Signing form state
  const [signerLabel, setSignerLabel] = useState('');
  const [trustedPubKeys, setTrustedPubKeys] = useState({});
  const [sigVerifyResults, setSigVerifyResults] = useState({});
  const [tsVerifyResults, setTsVerifyResults] = useState({});

  async function loadDetail() {
    setLoading(true);
    setError('');
    try {
      const data = await api.getEvidenceDetail(id);
      setDetail(data);
      setTsaUrl((prev) => prev || data.default_tsa_url || '');
      setActorName((prev) => prev || data.evidence.custodian || '');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDetail();
  }, [id]);

  async function handleVerifyIntegrity() {
    setBusyAction('verify');
    setError('');
    setNotice('');
    try {
      const res = await api.verifyEvidence(id, actorName || undefined);
      setNotice(
        res.status === 'INTACT'
          ? 'Integrity check passed: stored file SHA-256 and byte size match the original record.'
          : `Integrity check alert: status is ${res.status}.`
      );
      await loadDetail();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction('');
    }
  }

  async function handleRequestTimestamp(e) {
    e.preventDefault();
    setBusyAction('timestamp');
    setError('');
    setNotice('');
    try {
      const ts = await api.requestTimestamp(id, {
        tsa_url: tsaUrl.trim(),
        actor: actorName.trim() || undefined,
      });
      setNotice(
        `RFC 3161 timestamp granted (${formatUtc(ts.gen_time)}). CA trust status: ${ts.ca_trust_status}.`
      );
      await loadDetail();
    } catch (err) {
      setError(err.message);
      await loadDetail();
    } finally {
      setBusyAction('');
    }
  }

  async function handleVerifyTimestamp(tsId) {
    setBusyAction(`verify-ts-${tsId}`);
    setError('');
    setNotice('');
    try {
      const caFile = caFiles[tsId];
      let payload;
      if (caFile) {
        payload = new FormData();
        payload.append('ca_file', caFile);
      } else {
        payload = { actor: actorName.trim() || 'System' };
      }
      const res = await api.verifyTimestamp(id, tsId, payload);
      setTsVerifyResults((prev) => ({ ...prev, [tsId]: res.verification }));
      setNotice(
        `Timestamp ${tsId.slice(0, 8)} verified: crypto=${res.verification.crypto_valid ? 'VALID' : 'INVALID'}, CA trust=${res.verification.ca_trust_status}.`
      );
      await loadDetail();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction('');
    }
  }

  async function handleSignEvidence(e) {
    e.preventDefault();
    setBusyAction('sign');
    setError('');
    setNotice('');
    try {
      const sig = await api.signEvidence(id, {
        signer_label: signerLabel.trim() || undefined,
        actor: actorName.trim() || undefined,
      });
      setNotice(
        `Evidence signed with Ed25519 key ${sig.key_fingerprint.slice(0, 16)}….`
      );
      await loadDetail();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction('');
    }
  }

  async function handleVerifySignature(sigId) {
    setBusyAction(`verify-sig-${sigId}`);
    setError('');
    setNotice('');
    try {
      const trustedPem = (trustedPubKeys[sigId] || '').trim();
      const res = await api.verifySignature(id, sigId, {
        trusted_public_key_pem: trustedPem || undefined,
        actor: actorName.trim() || 'System',
      });
      setSigVerifyResults((prev) => ({ ...prev, [sigId]: res.verification }));
      setNotice(
        `Signature ${sigId.slice(0, 8)} verification result: ${res.verification.valid ? 'VALID' : 'INVALID'}.`
      );
      await loadDetail();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction('');
    }
  }

  async function handleDownload(actionKey, fn, successLabel) {
    setBusyAction(actionKey);
    setError('');
    setNotice('');
    try {
      const info = await fn();
      if (info?.bundleSha256) {
        setNotice(`${successLabel} (${info.filename}) — Bundle SHA-256: ${info.bundleSha256}`);
      } else {
        setNotice(`${successLabel} (${info?.filename || ''}).`);
      }
      await loadDetail();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction('');
    }
  }

  if (loading && !detail) {
    return <div className="loading-box">Loading evidence record…</div>;
  }

  if (!detail) {
    return (
      <div>
        <ErrorBanner type="error" message={error || 'Evidence record not found.'} />
        <Link to="/evidence" className="btn btn-outline">
          <ArrowLeft size={15} />
          <span>Back to Evidence</span>
        </Link>
      </div>
    );
  }

  const { evidence, metadata, timestamps, signatures, custody } = detail;
  const coreMetaRows = flattenObject(metadata?.file || {});
  const clientMetaRows = flattenObject(metadata?.client_reported || {});
  const formatSpecificSections = Object.entries(metadata?.format_specific || {});

  return (
    <div>
      <div className="page-header">
        <div style={{ minWidth: 0 }}>
          <Link to="/evidence" className="text-small" style={{ display: 'inline-flex', alignItems: 'center', gap: 5, marginBottom: 6 }}>
            <ArrowLeft size={14} />
            <span>Back to Evidence</span>
          </Link>
          <h1 style={{ wordBreak: 'break-word' }}>{evidence.original_filename}</h1>
          <div className="inline-actions mt-2">
            <StatusBadge status={evidence.integrity_status} />
            <StatusBadge
              status={custody.verification.valid ? 'VALID' : 'BROKEN'}
              label={`Custody: ${custody.verification.valid ? 'Valid' : 'Broken'} (${custody.verification.event_count})`}
            />
            <span className="muted">ID: {evidence.id}</span>
          </div>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleVerifyIntegrity}
            disabled={busyAction === 'verify'}
          >
            <ShieldCheck size={15} />
            <span>{busyAction === 'verify' ? 'Verifying…' : 'Verify Integrity'}</span>
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() =>
              handleDownload(
                'bundle',
                () => api.downloadBundle(evidence.id, actorName || undefined),
                'Downloaded Evidence Bundle'
              )
            }
            disabled={busyAction === 'bundle'}
          >
            <FileArchive size={15} />
            <span>{busyAction === 'bundle' ? 'Building…' : 'Evidence Bundle (.zip)'}</span>
          </button>
          <button
            type="button"
            className="btn btn-outline"
            onClick={() =>
              handleDownload(
                'pdf',
                () => api.downloadReportPdf(evidence.id, actorName || undefined),
                'Downloaded Forensic PDF Report'
              )
            }
            disabled={busyAction === 'pdf'}
          >
            <FileText size={15} />
            <span>Report (.pdf)</span>
          </button>
          <button
            type="button"
            className="btn btn-outline"
            onClick={() =>
              handleDownload(
                'json',
                () => api.downloadReportJson(evidence.id, actorName || undefined),
                'Downloaded Forensic JSON Report'
              )
            }
            disabled={busyAction === 'json'}
          >
            <FileJson size={15} />
            <span>Report (.json)</span>
          </button>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />
      <ErrorBanner type="success" message={notice} onClose={() => setNotice('')} />

      <div className="tabs-bar" role="tablist">
        {[
          { key: 'overview', label: 'Overview & Hash' },
          { key: 'metadata', label: 'Metadata' },
          { key: 'timestamps', label: `RFC 3161 Timestamps (${timestamps.length})` },
          { key: 'signatures', label: `Digital Signatures (${signatures.length})` },
          { key: 'custody', label: `Chain of Custody (${custody.events.length})` },
        ].map((tab) => (
          <button
            key={tab.key}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.key}
            className={`tab-btn${activeTab === tab.key ? ' active' : ''}`}
            onClick={() => setActiveTab(tab.key)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'overview' && (
        <div className="card">
          <div className="card-header">
            <h2>Evidence Summary</h2>
            <button
              type="button"
              className="btn btn-outline btn-sm"
              onClick={() =>
                api
                  .downloadEvidence(evidence.id, evidence.original_filename)
                  .catch((err) => setError(err.message))
              }
            >
              <Download size={14} />
              <span>Download Original File</span>
            </button>
          </div>
          <div className="card-body">
            <table className="kv-table">
              <tbody>
                <tr>
                  <th>SHA-256 Digest</th>
                  <td>
                    <CopyField value={evidence.sha256_hash} />
                  </td>
                </tr>
                <tr>
                  <th>File Size</th>
                  <td>
                    {evidence.file_size} bytes ({evidence.file_size_human})
                  </td>
                </tr>
                <tr>
                  <th>Detected MIME Type</th>
                  <td>{evidence.mime_type}</td>
                </tr>
                <tr>
                  <th>Uploaded (UTC)</th>
                  <td>{formatUtc(evidence.uploaded_at)}</td>
                </tr>
                <tr>
                  <th>Last Verified (UTC)</th>
                  <td>
                    {formatUtc(evidence.last_verified_at)}{' '}
                    {evidence.last_verified_hash && (
                      <span className="mono muted">
                        ({shortHash(evidence.last_verified_hash, 16)})
                      </span>
                    )}
                  </td>
                </tr>
                <tr>
                  <th>Case Reference</th>
                  <td>{evidence.case_reference || '—'}</td>
                </tr>
                <tr>
                  <th>Custodian</th>
                  <td>{evidence.custodian || '—'}</td>
                </tr>
                <tr>
                  <th>Description</th>
                  <td>{evidence.description || '—'}</td>
                </tr>
                <tr>
                  <th>Acting Examiner (for new events)</th>
                  <td>
                    <input
                      type="text"
                      className="form-control"
                      style={{ maxWidth: 320 }}
                      value={actorName}
                      onChange={(e) => setActorName(e.target.value)}
                      placeholder="Recorded in Chain of Custody actions"
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'metadata' && (
        <div>
          {(metadata?.extraction_warnings || []).length > 0 && (
            <ErrorBanner
              type="warn"
              message={`Extraction warnings: ${metadata.extraction_warnings.join(' | ')}`}
            />
          )}

          <div className="card">
            <div className="card-header">
              <h2>Core File Metadata</h2>
            </div>
            <div className="card-body compact">
              <table className="kv-table">
                <tbody>
                  {coreMetaRows.map(([k, v]) => (
                    <tr key={k}>
                      <th>{k}</th>
                      <td>{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2>Client-Reported Metadata</h2>
            </div>
            <div className="card-body compact">
              <table className="kv-table">
                <tbody>
                  {clientMetaRows.map(([k, v]) => (
                    <tr key={k}>
                      <th>{k}</th>
                      <td>{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {formatSpecificSections.length === 0 ? (
            <div className="card">
              <div className="card-body">
                <p className="muted">
                  No additional format-specific metadata was extracted for this file type (
                  {evidence.mime_type}).
                </p>
              </div>
            </div>
          ) : (
            formatSpecificSections.map(([sectionName, sectionData]) => (
              <div className="card" key={sectionName}>
                <div className="card-header">
                  <h2 style={{ textTransform: 'capitalize' }}>{sectionName} Metadata</h2>
                </div>
                <div className="card-body compact">
                  <table className="kv-table">
                    <tbody>
                      {flattenObject(sectionData).map(([k, v]) => (
                        <tr key={k}>
                          <th>{k}</th>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {v}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {activeTab === 'timestamps' && (
        <div>
          <div className="card">
            <div className="card-header">
              <h2>
                <Clock size={16} />
                <span>Request RFC 3161 Timestamp</span>
              </h2>
            </div>
            <div className="card-body">
              <form onSubmit={handleRequestTimestamp}>
                <div className="form-row">
                  <div className="form-group">
                    <label className="form-label" htmlFor="tsa-url">
                      RFC 3161 TSA Endpoint URL
                    </label>
                    <input
                      id="tsa-url"
                      type="url"
                      className="form-control mono"
                      value={tsaUrl}
                      onChange={(e) => setTsaUrl(e.target.value)}
                      placeholder="http://timestamp.digicert.com"
                      required
                    />
                    <span className="form-hint">
                      Sends an ASN.1 DER TimeStampReq containing the SHA-256 hash and a random
                      63-bit nonce over HTTP(S). Requires outbound network reachability to the TSA.
                    </span>
                  </div>
                  <div className="form-group">
                    <label className="form-label" htmlFor="ts-actor">
                      Examiner / Actor Name (Optional)
                    </label>
                    <input
                      id="ts-actor"
                      type="text"
                      className="form-control"
                      value={actorName}
                      onChange={(e) => setActorName(e.target.value)}
                      placeholder="Recorded in Chain of Custody"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busyAction === 'timestamp'}
                >
                  <Clock size={15} />
                  <span>
                    {busyAction === 'timestamp'
                      ? 'Contacting TSA…'
                      : 'Request RFC 3161 Timestamp'}
                  </span>
                </button>
              </form>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2>Stored Timestamp Tokens ({timestamps.length})</h2>
            </div>
            <div className="card-body">
              {timestamps.length === 0 ? (
                <p className="muted">
                  No RFC 3161 timestamp tokens exist for this evidence yet.
                </p>
              ) : (
                timestamps.map((ts) => {
                  const ver = tsVerifyResults[ts.id] || ts.verification_details || {};
                  return (
                    <div className="record-box" key={ts.id}>
                      <div className="record-box-header">
                        <div className="inline-actions">
                          <strong>Token {ts.id.slice(0, 8)}</strong>
                          <StatusBadge
                            status={ts.crypto_valid ? 'VALID' : 'INVALID'}
                            label={`CMS: ${ts.crypto_valid ? 'Valid' : 'Invalid'}`}
                          />
                          <StatusBadge
                            status={ts.ca_trust_status}
                            label={`CA Trust: ${ts.ca_trust_status}`}
                          />
                        </div>
                        <button
                          type="button"
                          className="btn btn-outline btn-sm"
                          onClick={() =>
                            api
                              .downloadTimestampTsr(evidence.id, ts.id)
                              .catch((err) => setError(err.message))
                          }
                        >
                          <Download size={13} />
                          <span>Download .tsr</span>
                        </button>
                      </div>

                      <table className="kv-table">
                        <tbody>
                          <tr>
                            <th>TSA URL</th>
                            <td className="mono">{ts.tsa_url}</td>
                          </tr>
                          <tr>
                            <th>Generation Time (UTC)</th>
                            <td>{formatUtc(ts.gen_time)}</td>
                          </tr>
                          <tr>
                            <th>Serial Number (hex)</th>
                            <td className="mono">{ts.serial_number || '—'}</td>
                          </tr>
                          <tr>
                            <th>Policy OID</th>
                            <td className="mono">{ts.policy_oid || '—'}</td>
                          </tr>
                          <tr>
                            <th>Signer Subject</th>
                            <td>{ts.signer_subject || '—'}</td>
                          </tr>
                          <tr>
                            <th>Signer Issuer</th>
                            <td>{ts.signer_issuer || '—'}</td>
                          </tr>
                          <tr>
                            <th>Signer Cert SHA-256</th>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              {ts.signer_cert_fingerprint || '—'}
                            </td>
                          </tr>
                          <tr>
                            <th>CA Trust Detail</th>
                            <td>{ver.ca_trust_detail || '—'}</td>
                          </tr>
                        </tbody>
                      </table>

                      <div className="inline-actions mt-3">
                        <input
                          type="file"
                          accept=".pem,.crt,.cer"
                          aria-label="Optional TSA CA PEM file"
                          onChange={(e) =>
                            setCaFiles((prev) => ({
                              ...prev,
                              [ts.id]: e.target.files?.[0] || null,
                            }))
                          }
                          style={{ fontSize: 12 }}
                        />
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleVerifyTimestamp(ts.id)}
                          disabled={busyAction === `verify-ts-${ts.id}`}
                        >
                          {busyAction === `verify-ts-${ts.id}`
                            ? 'Verifying…'
                            : 'Re-Verify Token'}
                        </button>
                        <span className="muted">
                          Optional: attach TSA root/intermediate CA PEM to validate chain trust.
                        </span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'signatures' && (
        <div>
          <div className="card">
            <div className="card-header">
              <h2>
                <KeyRound size={16} />
                <span>Sign Evidence (Ed25519)</span>
              </h2>
              <button
                type="button"
                className="btn btn-outline btn-sm"
                onClick={() =>
                  api.downloadActivePublicKey().catch((err) => setError(err.message))
                }
              >
                <Download size={13} />
                <span>Export Active Public Key</span>
              </button>
            </div>
            <div className="card-body">
              <form onSubmit={handleSignEvidence}>
                <div className="form-row">
                  <div className="form-group">
                    <label className="form-label" htmlFor="signer-label">
                      Signer Label (Optional)
                    </label>
                    <input
                      id="signer-label"
                      type="text"
                      className="form-control"
                      value={signerLabel}
                      onChange={(e) => setSignerLabel(e.target.value)}
                      placeholder="Defaults to active signing key label"
                    />
                    <span className="form-hint">
                      Signs a canonical JSON payload binding the evidence ID, SHA-256 hash, file
                      size, timestamp, key fingerprint, and current Chain of Custody head hash.
                    </span>
                  </div>
                  <div className="form-group">
                    <label className="form-label" htmlFor="sig-actor">
                      Examiner / Actor Name (Optional)
                    </label>
                    <input
                      id="sig-actor"
                      type="text"
                      className="form-control"
                      value={actorName}
                      onChange={(e) => setActorName(e.target.value)}
                    />
                  </div>
                </div>
                <button type="submit" className="btn btn-primary" disabled={busyAction === 'sign'}>
                  <KeyRound size={15} />
                  <span>{busyAction === 'sign' ? 'Signing…' : 'Create Digital Signature'}</span>
                </button>
              </form>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2>Applied Signatures ({signatures.length})</h2>
            </div>
            <div className="card-body">
              {signatures.length === 0 ? (
                <p className="muted">No digital signatures have been applied yet.</p>
              ) : (
                signatures.map((sig) => {
                  const ver = sigVerifyResults[sig.id];
                  return (
                    <div className="record-box" key={sig.id}>
                      <div className="record-box-header">
                        <div className="inline-actions">
                          <strong>Signature {sig.id.slice(0, 8)}</strong>
                          <StatusBadge status="info" label={sig.algorithm} />
                          <StatusBadge
                            status={
                              ver
                                ? ver.valid
                                  ? 'VALID'
                                  : 'INVALID'
                                : sig.last_verified_valid === true
                                  ? 'VALID'
                                  : sig.last_verified_valid === false
                                    ? 'INVALID'
                                    : 'neutral'
                            }
                          />
                        </div>
                        <span className="muted">{formatUtc(sig.signed_at)}</span>
                      </div>

                      <table className="kv-table">
                        <tbody>
                          <tr>
                            <th>Signer Label</th>
                            <td>{sig.signer_label}</td>
                          </tr>
                          <tr>
                            <th>Public Key Fingerprint</th>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              {sig.key_fingerprint}
                            </td>
                          </tr>
                          <tr>
                            <th>Bound Custody Head</th>
                            <td className="mono" style={{ fontSize: 11.5 }}>
                              {sig.custody_head_hash || '—'}
                            </td>
                          </tr>
                          <tr>
                            <th>Signature (Base64)</th>
                            <td>
                              <CopyField value={sig.signature_b64} />
                            </td>
                          </tr>
                        </tbody>
                      </table>

                      <div className="form-group mt-3 mb-3">
                        <label className="form-label" htmlFor={`trusted-pk-${sig.id}`}>
                          Optional Trusted Public Key PEM (to check key identity)
                        </label>
                        <textarea
                          id={`trusted-pk-${sig.id}`}
                          className="form-textarea"
                          placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
                          value={trustedPubKeys[sig.id] || ''}
                          onChange={(e) =>
                            setTrustedPubKeys((prev) => ({
                              ...prev,
                              [sig.id]: e.target.value,
                            }))
                          }
                        />
                      </div>

                      <div className="inline-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleVerifySignature(sig.id)}
                          disabled={busyAction === `verify-sig-${sig.id}`}
                        >
                          {busyAction === `verify-sig-${sig.id}`
                            ? 'Verifying…'
                            : 'Verify Signature'}
                        </button>
                      </div>

                      {ver && (
                        <div className="mt-3">
                          <ErrorBanner
                            type={ver.valid ? (ver.warnings?.length ? 'warn' : 'success') : 'error'}
                            message={
                              ver.valid
                                ? ver.trusted_key_match === true
                                  ? 'Signature verified and matched the supplied trusted public key.'
                                  : `Signature verified against embedded public key. ${ver.warnings?.join(' ')}`
                                : `Verification failed: ${ver.errors?.join(' | ')}`
                            }
                          />
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'custody' && (
        <div className="card">
          <div className="card-header">
            <h2>Append-Only Chain of Custody</h2>
            <StatusBadge
              status={custody.verification.valid ? 'VALID' : 'BROKEN'}
              label={
                custody.verification.valid
                  ? `Chain Intact (${custody.verification.event_count} events)`
                  : 'Chain Integrity Error'
              }
            />
          </div>
          {!custody.verification.valid && (
            <div className="card-body compact">
              <ErrorBanner
                type="error"
                message={custody.verification.errors.join(' | ')}
              />
            </div>
          )}
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp (UTC)</th>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Description</th>
                  <th>Previous / Event Hash</th>
                </tr>
              </thead>
              <tbody>
                {custody.events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono">{ev.seq}</td>
                    <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                      {formatUtc(ev.occurred_at)}
                    </td>
                    <td>
                      <StatusBadge
                        status={
                          ev.event_type === 'TAMPERING_DETECTED' ||
                          ev.event_type === 'FILE_MISSING' ||
                          ev.event_type === 'TIMESTAMP_FAILED'
                            ? 'FAIL'
                            : 'info'
                        }
                        label={ev.event_type}
                      />
                    </td>
                    <td>{ev.actor}</td>
                    <td>{ev.description}</td>
                    <td className="mono" style={{ fontSize: 11 }}>
                      <div className="muted">prev: {shortHash(ev.prev_event_hash, 12)}</div>
                      <div>hash: {shortHash(ev.event_hash, 12)}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
