import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Upload } from 'lucide-react';
import { api } from '../api.js';
import { formatBytes } from '../utils/format.js';
import ErrorBanner from '../components/ErrorBanner.jsx';

export default function UploadEvidence() {
  const navigate = useNavigate();
  const [file, setFile] = useState(null);
  const [caseReference, setCaseReference] = useState('');
  const [custodian, setCustodian] = useState('');
  const [description, setDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(event) {
    event.preventDefault();
    setError('');
    if (!file) {
      setError('Please select a digital evidence file to upload.');
      return;
    }

    const formData = new FormData();
    formData.append('file', file);
    formData.append('case_reference', caseReference.trim());
    formData.append('custodian', custodian.trim());
    formData.append('description', description.trim());
    if (file.lastModified) {
      formData.append('client_last_modified', new Date(file.lastModified).toISOString());
    }

    setSubmitting(true);
    try {
      const created = await api.uploadEvidence(formData);
      navigate(`/evidence/${created.id}`);
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Upload Evidence</h1>
          <p className="page-subtitle">
            Store an original evidence file, compute its SHA-256 digest, extract metadata, and
            open its append-only Chain of Custody record.
          </p>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />

      <div className="card">
        <div className="card-header">
          <h2>Evidence Intake Form</h2>
        </div>
        <div className="card-body">
          <form onSubmit={handleSubmit}>
            <div className="form-group">
              <label className="form-label" htmlFor="evidence-file">
                Evidence File *
              </label>
              <div className="file-drop">
                <Upload size={24} color="#2563a8" />
                <div className="text-small mt-2" style={{ color: 'var(--text-secondary)' }}>
                  {file
                    ? `${file.name} (${formatBytes(file.size)})`
                    : 'Choose any digital file (image, PDF, document, archive, audio, log, binary)'}
                </div>
                <input
                  id="evidence-file"
                  type="file"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                  required
                />
              </div>
              <span className="form-hint">
                The uploaded file bytes are preserved verbatim on disk. Maximum server upload size
                defaults to 100 MB (configurable via MAX_CONTENT_LENGTH).
              </span>
            </div>

            <div className="form-row">
              <div className="form-group">
                <label className="form-label" htmlFor="case-ref">
                  Case Reference (Optional)
                </label>
                <input
                  id="case-ref"
                  type="text"
                  className="form-control"
                  value={caseReference}
                  onChange={(e) => setCaseReference(e.target.value)}
                  placeholder="e.g. CASE-2026-041"
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="custodian">
                  Custodian / Examiner (Optional)
                </label>
                <input
                  id="custodian"
                  type="text"
                  className="form-control"
                  value={custodian}
                  onChange={(e) => setCustodian(e.target.value)}
                  placeholder="Recorded in the Chain of Custody log"
                />
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="description">
                Description / Acquisition Notes (Optional)
              </label>
              <textarea
                id="description"
                className="form-textarea"
                style={{ fontFamily: 'var(--font-sans)', minHeight: 80 }}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Source device, acquisition context, or evidence notes."
              />
            </div>

            <div className="inline-actions mt-3">
              <button type="submit" className="btn btn-primary" disabled={submitting || !file}>
                <Upload size={15} />
                <span>{submitting ? 'Hashing & Saving…' : 'Upload & Hash Evidence'}</span>
              </button>
              <span className="muted">
                RFC 3161 timestamping and Ed25519 signing are available immediately on the evidence
                detail page after upload.
              </span>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
