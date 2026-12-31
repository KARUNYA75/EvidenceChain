export function formatUtc(isoString) {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return `${date.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export function shortHash(hash, length = 16) {
  if (!hash) return '—';
  if (hash.length <= length + 4) return hash;
  return `${hash.slice(0, length)}…`;
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return '—';
  let value = Number(bytes);
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${value} B` : `${value.toFixed(2)} ${units[idx]}`;
}

export function flattenObject(obj, prefix = '') {
  const out = [];
  if (!obj || typeof obj !== 'object') return out;
  for (const [key, val] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
      out.push(...flattenObject(val, path));
    } else if (Array.isArray(val)) {
      out.push([path, val.join(', ')]);
    } else {
      out.push([path, val === null || val === undefined ? '—' : String(val)]);
    }
  }
  return out;
}
