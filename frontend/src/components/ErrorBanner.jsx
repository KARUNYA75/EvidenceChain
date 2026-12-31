import { AlertCircle, CheckCircle2, Info, AlertTriangle } from 'lucide-react';

export default function ErrorBanner({ type = 'error', message, onClose }) {
  if (!message) return null;
  const Icon =
    type === 'success'
      ? CheckCircle2
      : type === 'warn'
        ? AlertTriangle
        : type === 'info'
          ? Info
          : AlertCircle;

  return (
    <div className={`banner banner-${type}`} role="alert">
      <Icon size={17} style={{ flexShrink: 0, marginTop: 1 }} />
      <div style={{ flex: 1, wordBreak: 'break-word' }}>{message}</div>
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          style={{
            background: 'transparent',
            border: 'none',
            cursor: 'pointer',
            color: 'inherit',
            fontWeight: 600,
            padding: '0 4px',
          }}
          aria-label="Dismiss"
        >
          &times;
        </button>
      )}
    </div>
  );
}
