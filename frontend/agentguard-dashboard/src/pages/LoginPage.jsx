import { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ShieldAlert, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';

export function LoginPage() {
  const { login, status, error } = useAuth();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const successMessage = location.state?.message;

  const submit = async (event) => {
    event.preventDefault();
    try {
      await login(username, password);
    } catch {
      /* error is displayed from auth context */
    }
  };

  return (
    <main className="grid min-h-screen place-items-center bg-canvas p-5 text-ink">
      <section className="w-full max-w-md border border-line bg-panel p-7 shadow-2xl">
        <div className="flex items-center gap-3">
          <span className="grid h-10 w-10 place-items-center bg-signal text-canvas">
            <ShieldAlert size={22} />
          </span>
          <div>
            <p className="text-sm font-bold tracking-wide">AGENTGUARD</p>
            <p className="text-xs uppercase tracking-[.14em] text-muted">Security operations</p>
          </div>
        </div>

        <h1 className="mt-8 text-2xl font-semibold">Sign in</h1>
        <p className="mt-2 text-sm text-muted">Authenticate to access the local AgentGuard control plane.</p>

        {successMessage ? (
          <div className="mt-4 flex items-center gap-2 border border-signal/40 bg-signal/10 p-3 text-sm text-signal">
            <CheckCircle2 size={16} />
            <span>{successMessage}</span>
          </div>
        ) : null}

        <form className="mt-6 space-y-4" onSubmit={submit}>
          <label className="block text-sm text-muted">
            Username
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
            />
          </label>

          <label className="block text-sm text-muted">
            Password
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </label>

          {error && <p className="border border-danger/40 bg-danger/10 p-3 text-sm text-danger">{error}</p>}

          <button
            className="h-11 w-full bg-signal px-4 text-sm font-semibold text-canvas disabled:opacity-60 transition-opacity hover:opacity-90"
            disabled={status === 'loading'}
          >
            {status === 'loading' ? 'Authenticating...' : 'Sign in'}
          </button>
        </form>

        <div className="mt-6 border-t border-line pt-4 text-center text-sm text-muted">
          Need an account?{' '}
          <Link to="/register" className="font-medium text-signal hover:underline">
            Create Account
          </Link>
        </div>
      </section>
    </main>
  );
}