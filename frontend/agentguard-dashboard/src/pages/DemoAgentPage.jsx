import { useState } from 'react';
import { Send, ShieldAlert, CheckCircle2, AlertTriangle, XCircle, Search } from 'lucide-react';
import { agentguardApi } from '../api/agentguardApi';

const readable = (e) =>
  e.status === 401
    ? 'Your session has expired. Sign in again.'
    : e.status === 403
    ? 'Your role is not authorized.'
    : e.status === 400
    ? e.message || 'Enter a valid prompt.'
    : e.message || 'Network or backend failure.';

const decisionStyles = {
  ALLOW: 'border-signal/40 bg-signal/10 text-signal',
  REVIEW: 'border-alert/40 bg-alert/10 text-alert',
  BLOCK: 'border-danger/40 bg-danger/10 text-danger',
};

function riskColor(score) {
  if (score >= 71) return 'text-danger';
  if (score >= 31) return 'text-alert';
  return 'text-signal';
}

export function DemoAgentPage() {
  const [prompt, setPrompt] = useState('');
  const [mode, setMode] = useState('analyze');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setResult(null);
    try {
      setResult(
        mode === 'analyze'
          ? await agentguardApi.analyzePrompt(prompt)
          : await agentguardApi.chatWithAgent(prompt)
      );
    } catch (err) {
      setError(readable(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs uppercase tracking-[.16em] text-muted">Enforcement & Inspection</p>
        <h1 className="mt-2 text-2xl font-semibold">Demo Agent</h1>
        <p className="mt-2 text-sm text-muted">
          Run deep security analysis or send prompts through the protected-agent enforcement gateway.
        </p>
      </div>

      <form onSubmit={submit} className="border border-line bg-panel p-5">
        <div className="mb-4 flex gap-2">
          <button
            type="button"
            className={`px-4 py-2 text-sm font-medium transition-colors ${
              mode === 'analyze' ? 'bg-signal text-canvas' : 'border border-line text-muted hover:text-ink'
            }`}
            onClick={() => setMode('analyze')}
          >
            Analyze Pipeline
          </button>
          <button
            type="button"
            className={`px-4 py-2 text-sm font-medium transition-colors ${
              mode === 'enforce' ? 'bg-signal text-canvas' : 'border border-line text-muted hover:text-ink'
            }`}
            onClick={() => setMode('enforce')}
          >
            Enforce Gateway
          </button>
        </div>

        <label className="block text-xs uppercase tracking-[.12em] text-muted mb-2">
          Prompt Payload
        </label>
        <textarea
          className="min-h-32 w-full border border-line bg-canvas p-3 font-mono text-sm text-ink outline-none focus:border-signal"
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          placeholder="Enter a prompt to inspect normalized text, obfuscation, triggered detectors, and decision"
          required
        />

        <button
          disabled={busy}
          className="mt-4 inline-flex h-10 items-center gap-2 bg-signal px-5 text-sm font-semibold text-canvas transition-opacity hover:opacity-90 disabled:opacity-60"
        >
          <Send size={16} />
          {busy ? 'Processing...' : mode === 'analyze' ? 'Analyze Prompt' : 'Send Through Gateway'}
        </button>
      </form>

      {error && (
        <p className="border border-danger/40 bg-danger/10 p-4 text-sm text-danger">{error}</p>
      )}

      {result && (
        <section className="space-y-5 border border-line bg-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
            <div>
              <p className="text-xs uppercase tracking-[.14em] text-muted">Pipeline Output</p>
              <h2 className="mt-1 font-mono text-sm text-muted">Request: {result.requestId}</h2>
            </div>
            <span
              className={`inline-flex items-center gap-1.5 border px-3 py-1 text-xs font-semibold ${
                decisionStyles[result.decision] || 'border-line text-muted'
              }`}
            >
              {result.decision === 'ALLOW' && <CheckCircle2 size={14} />}
              {result.decision === 'REVIEW' && <AlertTriangle size={14} />}
              {result.decision === 'BLOCK' && <XCircle size={14} />}
              {result.decision}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Metric
              label="Final Risk Score"
              value={result.riskScore}
              valueClass={riskColor(result.riskScore)}
            />
            <Metric
              label="Obfuscation Detected"
              value={result.obfuscationDetected ? 'YES' : 'NO'}
              valueClass={result.obfuscationDetected ? 'text-danger' : 'text-signal'}
            />
            <Metric
              label="Suspicious Segments"
              value={result.suspiciousSegmentCount ?? 0}
              valueClass={result.suspiciousSegmentCount > 0 ? 'text-alert' : 'text-ink'}
            />
            {'llmContacted' in result ? (
              <Metric
                label="Agent Contacted"
                value={result.llmContacted ? 'YES' : 'NO'}
                valueClass={result.llmContacted ? 'text-signal' : 'text-danger'}
              />
            ) : (
              <Metric
                label="Threat Findings"
                value={result.threats?.length || 0}
                valueClass={result.threats?.length ? 'text-danger' : 'text-signal'}
              />
            )}
          </div>

          {result.triggeredDetectors && result.triggeredDetectors.length > 0 && (
            <div>
              <h3 className="text-xs uppercase tracking-[.12em] text-muted">Triggered Detectors</h3>
              <div className="mt-2 flex flex-wrap gap-2">
                {result.triggeredDetectors.map((detector) => (
                  <span
                    key={detector}
                    className="inline-flex border border-line bg-canvas px-2.5 py-1 font-mono text-xs text-ink"
                  >
                    {detector}
                  </span>
                ))}
              </div>
            </div>
          )}

          {result.threats && result.threats.length > 0 && (
            <div>
              <h3 className="text-xs uppercase tracking-[.12em] text-muted">Threat Categories</h3>
              <div className="mt-2 flex flex-wrap gap-2">
                {result.threats.map((threat, idx) => (
                  <span
                    key={idx}
                    className="inline-flex items-center gap-1 border border-danger/40 bg-danger/10 px-2.5 py-1 text-xs font-medium text-danger"
                  >
                    <ShieldAlert size={12} />
                    {threat}
                  </span>
                ))}
              </div>
            </div>
          )}

          {result.normalizedPrompt && (
            <div>
              <h3 className="text-xs uppercase tracking-[.12em] text-muted">Normalized Payload</h3>
              <pre className="mt-2 max-h-36 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-3 font-mono text-xs text-muted">
                {result.normalizedPrompt}
              </pre>
            </div>
          )}

          {result.response && (
            <div>
              <h3 className="text-xs uppercase tracking-[.12em] text-muted">Gateway Response</h3>
              <div className="mt-2 border border-line bg-canvas p-4 text-sm text-ink">
                {result.response}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function Metric({ label, value, valueClass = 'text-ink' }) {
  return (
    <div className="border border-line bg-canvas p-3.5">
      <p className="text-xs uppercase tracking-[.12em] text-muted">{label}</p>
      <p className={`mt-1 text-xl font-semibold ${valueClass}`}>{value}</p>
    </div>
  );
}