import { Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { AppShell } from './components/AppShell';
import { LoginPage } from './pages/LoginPage';
import { CreateAccountPage } from './pages/CreateAccountPage';
import { DashboardPage } from './pages/DashboardPage';
import { DemoAgentPage } from './pages/DemoAgentPage';
import { RequestsPage } from './pages/RequestsPage';
import { ReviewQueuePage } from './pages/ReviewQueuePage';
import { ThreatsPage } from './pages/ThreatsPage';

function ProtectedApp() {
  const { user, isAdmin } = useAuth();

  if (!user) {
    return (
      <Routes>
        <Route path="/register" element={<CreateAccountPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<LoginPage />} />
      </Routes>
    );
  }

  return (
    <AppShell>
      <Routes>
        <Route path="/dashboard" element={isAdmin ? <DashboardPage /> : <Navigate to="/requests" replace />} />
        <Route path="/demo-agent" element={<DemoAgentPage />} />
        <Route path="/reviews" element={<ReviewQueuePage />} />
        <Route path="/requests" element={<RequestsPage />} />
        <Route path="/threats" element={isAdmin ? <ThreatsPage /> : <Navigate to="/requests" replace />} />
        <Route path="*" element={<Navigate to={isAdmin ? '/dashboard' : '/requests'} replace />} />
      </Routes>
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <ProtectedApp />
    </AuthProvider>
  );
}