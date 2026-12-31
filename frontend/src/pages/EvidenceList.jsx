import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw, Search, Upload } from 'lucide-react';
import { api } from '../api.js';
import { formatUtc, shortHash } from '../utils/format.js';
import StatusBadge from '../components/StatusBadge.jsx';
import ErrorBanner from '../components/ErrorBanner.jsx';

export default function EvidenceList() {
  const [items, setItems] = useState([]);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  async function loadEvidence(q = query, status = statusFilter) {
    setLoading(true);
    setError('');
    try {
      const res = await api.listEvidence({ q, status });
      setItems(res.items || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadEvidence('', '');
  }, []);

  function handleSearch(e) {
    e.preventDefault();
    loadEvidence(query, statusFilter);
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Evidence Repository</h1>
          <p className="page-subtitle">
            Browse stored digital evidence records, hashes, timestamps, signatures, and custody logs.
          </p>
        </div>
        <div className="header-actions">
          <Link to="/upload" className="btn btn-primary">
            <Upload size={15} />
            <span>Upload Evidence</span>
          </Link>
        </div>
      </div>

      <ErrorBanner type="error" message={error} onClose={() => setError('')} />

      <div className="card">
        <div className="card-body compact">
          <form onSubmit={handleSearch} className="filter-bar" style={{ marginBottom: 0 }}>
            <input
              type="text"
              className="form-control search-input"
              placeholder="Search by filename, SHA-256 hash, case reference, custodian, or ID…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              className="form-select status-select"
              value={statusFilter}
              onChange={(e) => {
                const next = e.target.value;
                setStatusFilter(next);
                loadEvidence(query, next);
              }}
            >
              <option value="">All Statuses</option>
              <option value="INTACT">Intact</option>
              <option value="TAMPERED">Tampered</option>
              <option value="MISSING">Missing</option>
            </select>
            <button type="submit" className="btn btn-secondary">
              <Search size={15} />
              <span>Filter</span>
            </button>
            <button
              type="button"
              className="btn btn-outline"
              onClick={() => {
                setQuery('');
                setStatusFilter('');
                loadEvidence('', '');
              }}
            >
              <RefreshCw size={15} />
              <span>Reset</span>
            </button>
          </form>
        </div>

        {loading ? (
          <div className="loading-box">Loading evidence records…</div>
        ) : items.length === 0 ? (
          <div className="empty-state">
            <h3>No matching evidence records</h3>
            <p>
              {query || statusFilter
                ? 'Try clearing your search or status filter.'
                : 'Upload an evidence file to begin tracking its integrity.'}
            </p>
            {!query && !statusFilter && (
              <Link to="/upload" className="btn btn-primary">
                <Upload size={15} />
                <span>Upload Evidence</span>
              </Link>
            )}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>MIME Type</th>
                  <th>SHA-256 Hash</th>
                  <th>Size</th>
                  <th>Integrity</th>
                  <th>TSA</th>
                  <th>Signatures</th>
                  <th>Custody</th>
                  <th>Uploaded</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <Link to={`/evidence/${item.id}`} style={{ fontWeight: 600 }}>
                        {item.original_filename}
                      </Link>
                      {item.case_reference && (
                        <div className="muted">Case: {item.case_reference}</div>
                      )}
                      {item.custodian && <div className="muted">Custodian: {item.custodian}</div>}
                    </td>
                    <td className="muted">{item.mime_type}</td>
                    <td className="mono">{shortHash(item.sha256_hash, 18)}</td>
                    <td style={{ whiteSpace: 'nowrap' }}>{item.file_size_human}</td>
                    <td>
                      <StatusBadge status={item.integrity_status} />
                    </td>
                    <td>{item.timestamp_count}</td>
                    <td>{item.signature_count}</td>
                    <td>{item.custody_count}</td>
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
    </div>
  );
}
