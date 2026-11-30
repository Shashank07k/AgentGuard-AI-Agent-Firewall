import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ShieldAlert, CheckCircle2 } from 'lucide-react';
import { agentguardApi } from '../api/agentguardApi';

const STRONG_PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?`~]).{8,}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{3,50}$/;

export function CreateAccountPage() {
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const validate = () => {
    if (!fullName.trim()) return 'Full name is required.';
    if (!username.trim()) return 'Username is required.';
    if (!USERNAME_REGEX.test(username.trim())) {
      return 'Username must be 3-50 characters and contain only letters, numbers, dots, hyphens, or underscores.';
    }
    if (!email.trim()) return 'Email is required.';
    if (!EMAIL_REGEX.test(email.trim())) return 'Please enter a valid email address.';
    if (!password) return 'Password is required.';
    if (password.length < 8) return 'Password must be at least 8 characters long.';
    if (!STRONG_PASSWORD_REGEX.test(password)) {
      return 'Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character.';
    }
    if (password !== confirmPassword) return 'Passwords do not match.';
    return null;
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setSuccess('');

    const validationError = validate();
    if (validationError) {
      setError(validationError);
      return;
    }

    setLoading(true);
    try {
      await agentguardApi.register({
        fullName: fullName.trim(),
        username: username.trim(),
        email: email.trim().toLowerCase(),
        password,
        confirmPassword,
      });

      setSuccess('Account created successfully. Please log in.');
      setTimeout(() => {
        navigate('/login', {
          state: { message: 'Account created successfully. Please log in.' },
        });
      }, 1500);
    } catch (apiError) {
      if (apiError.status === 409) {
        setError('An account with this username or email already exists.');
      } else if (apiError.status === 400) {
        setError(apiError.message || 'Please check your inputs and try again.');
      } else {
        setError('An unexpected error occurred while creating your account. Please try again.');
      }
    } finally {
      setLoading(false);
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

        <h1 className="mt-8 text-2xl font-semibold">Create account</h1>
        <p className="mt-2 text-sm text-muted">
          Register for an analyst account to access the AgentGuard security portal.
        </p>

        {success ? (
          <div className="mt-6 border border-signal/40 bg-signal/10 p-4 text-sm text-signal flex items-center gap-2">
            <CheckCircle2 size={18} />
            <span>{success}</span>
          </div>
        ) : null}

        {error ? (
          <p className="mt-6 border border-danger/40 bg-danger/10 p-3 text-sm text-danger">
            {error}
          </p>
        ) : null}

        <form className="mt-6 space-y-4" onSubmit={handleSubmit}>
          <label className="block text-sm text-muted">
            Full Name
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="e.g. Jane Doe"
              required
            />
          </label>

          <label className="block text-sm text-muted">
            Username
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. jane_analyst"
              autoComplete="username"
              required
            />
          </label>

          <label className="block text-sm text-muted">
            Email
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="e.g. jane@company.com"
              autoComplete="email"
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
              placeholder="Min 8 chars, mixed case, number & symbol"
              autoComplete="new-password"
              required
            />
          </label>

          <label className="block text-sm text-muted">
            Confirm Password
            <input
              className="mt-2 h-11 w-full border border-line bg-canvas px-3 text-ink outline-none focus:border-signal"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat password"
              autoComplete="new-password"
              required
            />
          </label>

          <button
            type="submit"
            className="h-11 w-full bg-signal px-4 text-sm font-semibold text-canvas transition-opacity hover:opacity-90 disabled:opacity-60"
            disabled={loading || Boolean(success)}
          >
            {loading ? 'Creating account...' : 'Create Account'}
          </button>
        </form>

        <div className="mt-6 border-t border-line pt-4 text-center text-sm text-muted">
          Already have an account?{' '}
          <Link to="/login" className="font-medium text-signal hover:underline">
            Login
          </Link>
        </div>
      </section>
    </main>
  );
}
