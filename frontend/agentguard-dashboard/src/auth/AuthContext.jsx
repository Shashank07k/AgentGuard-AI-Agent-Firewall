import { createContext, useContext, useMemo, useState } from 'react';
import { apiRequest, clearCredentials, setCredentials } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [status, setStatus] = useState('ready');
  const [error, setError] = useState('');

  const login = async (username, password) => {
    setStatus('loading');
    setError('');
    setCredentials(username, password);
    try {
      const data = await apiRequest('/auth/status');
      if (!data.authenticated) throw new Error('Authentication was not accepted.');
      setUser({ username: data.username, roles: data.roles || [] });
      setStatus('ready');
      return data;
    } catch (loginError) {
      clearCredentials();
      setUser(null);
      setStatus('ready');
      setError(loginError.status === 401 ? 'Invalid username or password.' : 'Unable to authenticate with the backend.');
      throw loginError;
    }
  };

  const logout = () => {
    clearCredentials();
    setUser(null);
    setError('');
  };

  const value = useMemo(() => ({ user, status, error, login, logout, isAdmin: user?.roles?.includes('ROLE_ADMIN') }), [user, status, error]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error('useAuth must be used within AuthProvider.');
  return value;
}