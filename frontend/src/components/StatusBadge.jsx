const STATUS_MAP = {
  INTACT: 'badge-ok',
  VALID: 'badge-ok',
  PASS: 'badge-ok',
  VERIFIED: 'badge-ok',
  TRUSTED: 'badge-ok',
  GRANTED: 'badge-ok',

  WARN: 'badge-warn',
  VERIFIED_WITH_WARNINGS: 'badge-warn',
  UNTRUSTED: 'badge-warn',
  NOT_CONFIGURED: 'badge-warn',
  GRANTED_WITH_MODS: 'badge-warn',

  TAMPERED: 'badge-err',
  MISSING: 'badge-err',
  MISSING_FILE: 'badge-err',
  INVALID: 'badge-err',
  FAILED: 'badge-err',
  FAIL: 'badge-err',
  EXPIRED: 'badge-err',
  BROKEN: 'badge-err',
};

export default function StatusBadge({ status, label }) {
  const key = String(status || '').toUpperCase();
  const cls = STATUS_MAP[key] || 'badge-neutral';
  const text = label || key.replace(/_/g, ' ') || 'UNKNOWN';
  return <span className={`badge ${cls}`}>{text}</span>;
}
