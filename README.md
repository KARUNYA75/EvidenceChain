# Evidence Chain — Digital Evidence Integrity Toolkit

A web-based digital evidence management and cryptographic integrity toolkit built with **React**, **Python (Flask)**, and **SQLite**.

## Features

1. **Dashboard** — Live metrics from SQLite (evidence count, intact/tampered/missing counts, timestamped and signed counts, custody event count), active signing key management, TSA configuration status, and global Chain of Custody ledger verification.
2. **Evidence Upload** — Multipart file intake preserving exact original bytes on disk with UUID-based storage names, optional case reference, custodian, and description fields.
3. **SHA-256 Hashing** — Streamed chunked SHA-256 digest calculation (`hashlib.sha256`) and byte-size recording.
4. **Metadata Extraction** — Magic-byte MIME detection plus format-specific extraction for images (Pillow EXIF & GPS coordinates), PDFs (`pypdf` document info & page count), ZIP/OOXML archives (entry summary & `docProps/core.xml` without extracting to disk), WAV audio headers, and plain text/JSON statistics. Client-reported browser `lastModified` values are labeled as unverified client metadata.
5. **RFC 3161 Timestamping** — Real ASN.1 DER `TimeStampReq` construction (`asn1crypto.tsp`) with SHA-256 `MessageImprint`, 63-bit random nonce, HTTP(S) submission to any RFC 3161-compatible TSA, raw `.tsq`/`.tsr` storage, full CMS `SignedData` cryptographic verification (`messageDigest`, `signedAttrs`, signature, `TSTInfo` imprint, nonce, certificate validity window, EKU), and honest X.509 CA chain validation against either a configured CA PEM or the `certifi` Mozilla root bundle.
6. **Chain of Custody** — Append-only SQLite ledger protected by `BEFORE UPDATE` and `BEFORE DELETE` triggers that abort modifications, maintaining both per-evidence and global SHA-256 hash chains.
7. **Digital Signatures** — Genuine **Ed25519** keypair generation, exportable public key PEM files, canonical JSON payload signing (binding evidence ID, filename, SHA-256 digest, byte size, signer label, key fingerprint, timestamp, and current Chain of Custody head hash), and signature verification with optional trusted public key matching.
8. **Evidence Bundle** — Downloadable self-contained `.zip` archive containing verbatim evidence bytes, `metadata.json`, `chain_of_custody.json`, raw `.tsq`/`.tsr` timestamp tokens and details, Ed25519 signature records and public key PEMs, `README.txt`, and `manifest.json` listing SHA-256 digests and sizes for every file in the archive.
9. **Independent Verifier** — Stateless `POST /api/verify/bundle` web page and standalone offline CLI script (`verify_bundle.py`) that verify exported bundles without accessing the server database, with archive safety checks (path traversal, symlink, duplicate entry, and size/ratio guards).
10. **Forensic Reports** — Live re-verification and downloadable **PDF** (ReportLab) and **JSON** forensic reports covering identification, live hash verification, timestamps, signatures, extracted metadata, and the full Chain of Custody log.
11. **Tampering Detection** — Single-item and system-wide stored file integrity scanning plus suspect-copy upload comparison against either a stored evidence record or a supplied 64-character SHA-256 hash using constant-time comparison (`hmac.compare_digest`).

## Project Structure

```text
EviChain/
├── backend/
│   ├── app/
│   │   ├── __init__.py          # Flask app factory
│   │   ├── config.py            # Environment & path configuration
│   │   ├── db.py                # SQLite schema & append-only triggers
│   │   ├── routes/              # REST API blueprints (/api/*)
│   │   └── services/            # Hashing, metadata, custody, RFC 3161, Ed25519, bundle, verifier, reporting
│   ├── tests/
│   │   └── test_toolkit.py      # End-to-end pytest suite (including local RFC 3161 TSA server)
│   ├── requirements.txt
│   ├── .env.example
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── components/          # Layout, StatusBadge, CopyField, ErrorBanner
│   │   ├── pages/               # Dashboard, UploadEvidence, EvidenceList, EvidenceDetail, TamperingDetection, IndependentVerifier
│   │   ├── utils/format.js
│   │   ├── api.js
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
└── verify_bundle.py             # Standalone offline CLI verifier
```

## Setup & Running Locally

### Prerequisites
- Python 3.10+ (tested on Python 3.14)
- Node.js 18+ and npm (tested on Node 24)

### 1. Backend (Flask + SQLite)

From the project root (`EviChain/`):

```powershell
# Create virtual environment and install dependencies (if not already done)
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# Optional: copy .env.example to .env and customize TSA URL / CA file / key passphrase
Copy-Item backend\.env.example backend\.env

# Start the Flask backend on http://127.0.0.1:5000
backend\.venv\Scripts\python.exe backend\run.py
```

### 2. Frontend (React + Vite)

In a second terminal:

```powershell
# On Windows PowerShell where npm.ps1 may be blocked by execution policy, use npm.cmd
npm.cmd --prefix frontend install
npm.cmd --prefix frontend run dev
```

Open `http://127.0.0.1:5173` in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:5000`.

To build the production frontend bundle:

```powershell
npm.cmd --prefix frontend run build
```

## External Services & Configuration (RFC 3161 Timestamping)

Genuine RFC 3161 timestamping requires outbound network access to an RFC 3161-compatible Time Stamping Authority (TSA). Configure via `backend/.env` (see [backend/.env.example](backend/.env.example)):

- `EVIDENCE_CHAIN_TSA_URL` (default: `http://timestamp.digicert.com`)
  - **DigiCert** (`http://timestamp.digicert.com`) — verified live; RSA-4096 CMS signature and full X.509 chain validate as `TRUSTED` against the `certifi` Mozilla root bundle (`DigiCert Trusted Root G4`).
  - **FreeTSA** (`https://freetsa.org/tsr`) — verified live; ECDSA/SHA-512 CMS signature validates cleanly. Because FreeTSA uses its own private root CA not included in Mozilla's bundle, its CA trust status reports `UNTRUSTED` unless you download FreeTSA's CA certificate (`https://freetsa.org/files/cacert.pem`) and set `EVIDENCE_CHAIN_TSA_CA_FILE` (or attach it during verification).
- `EVIDENCE_CHAIN_TSA_CA_FILE` (optional) — path to a PEM bundle of trusted TSA root/intermediate CA certificates.
- `EVIDENCE_CHAIN_KEY_PASSPHRASE` (optional) — passphrase used to encrypt newly generated Ed25519 private keys in `backend/data/keys/`.

No simulated timestamps are generated when a TSA is unreachable or returns an invalid response; errors are reported clearly and recorded as `TIMESTAMP_FAILED` in the Chain of Custody.

## Standalone Offline Bundle Verification

You can verify an exported `evidence-bundle-*.zip` completely independently without starting Flask or touching SQLite:

```powershell
backend\.venv\Scripts\python.exe verify_bundle.py path\to\evidence-bundle.zip
```

Optional trust anchors:

```powershell
backend\.venv\Scripts\python.exe verify_bundle.py path\to\evidence-bundle.zip `
  --trusted-pubkey path\to\evidence-chain-pubkey.pem `
  --tsa-ca path\to\tsa-root-ca.pem `
  --json
```

Exit code is `0` for `VERIFIED` or `VERIFIED_WITH_WARNINGS`, and `1` for `FAILED`.

## Running Tests

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests\test_toolkit.py -v
```

The automated test suite exercises all 11 features end-to-end: empty dashboard state, upload & SHA-256 hashing, image EXIF & PDF metadata extraction, append-only SQLite trigger enforcement, custody chain tampering detection, real ASN.1 DER RFC 3161 timestamping (using a local in-process test CA & TSA), Ed25519 key generation/signing/trusted-key mismatch rejection, Evidence Bundle ZIP generation, stateless independent verification (API + `verify_bundle.py` CLI + tampered/extra/path-traversal ZIP attacks), Forensic PDF & JSON report generation, suspect-copy tampering detection, stored-file modification detection (and signing/timestamping refusal), and missing-file detection.
