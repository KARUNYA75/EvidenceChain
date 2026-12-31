import { Navigate, Route, Routes } from 'react-router-dom';
import Layout from './components/Layout.jsx';
import Dashboard from './pages/Dashboard.jsx';
import UploadEvidence from './pages/UploadEvidence.jsx';
import EvidenceList from './pages/EvidenceList.jsx';
import EvidenceDetail from './pages/EvidenceDetail.jsx';
import TamperingDetection from './pages/TamperingDetection.jsx';
import IndependentVerifier from './pages/IndependentVerifier.jsx';

export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/upload" element={<UploadEvidence />} />
        <Route path="/evidence" element={<EvidenceList />} />
        <Route path="/evidence/:id" element={<EvidenceDetail />} />
        <Route path="/tampering" element={<TamperingDetection />} />
        <Route path="/verifier" element={<IndependentVerifier />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}
