import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, LockKeyhole } from 'lucide-react';
import { ApiError, mutate, signInLabel } from '../api';
import { useSession } from '../session';
import { ErrorNotice, Loading } from './UI';

export function AuthGate({ children }: { children: ReactNode }) {
  const { session, loading, error, originMismatch, refresh } = useSession();
  const [loginError, setLoginError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  async function login() {
    setBusy(true); setLoginError(null);
    try { await mutate('/api/auth/demo', 'POST'); await refresh(); }
    catch (err) { setLoginError(err instanceof Error ? err : new Error('Sign-in failed.')); }
    finally { setBusy(false); }
  }
  const result = new URLSearchParams(window.location.search).get('sign_in');
  const signInProblem = !result ? null : result === 'unavailable' ? 'GitHub did not answer. Try again in a moment.'
    : result === 'cancelled' ? 'The sign-in with GitHub was cancelled.' : 'The sign-in with GitHub did not work. Start it again.';
  if (!session && loading) return <Loading>Loading your session…</Loading>;
  if (error) return <ErrorNotice error={error} retry={() => { void refresh(); }} />;
  if (originMismatch) return <section className="auth-card panel">
    <h2>Workspace unavailable at this address</h2>
    <ErrorNotice error={new ApiError(403, 'invalid_origin', null)} retry={() => { void refresh(); }} />
    <p>Configured origin: <code>{session?.auth.public_url}</code></p>
    <p>Current origin: <code>{window.location.origin}</code></p>
    <Link to="/demo" className="text-link">Try the public demo<ArrowRight size={16} aria-hidden="true" /></Link>
  </section>;
  if (session?.authenticated) return children;
  const sharedResult = Boolean(new URLSearchParams(window.location.search).get('analysis'));
  return <section className="auth-card panel"><LockKeyhole size={32} aria-hidden="true" /><h2>{sharedResult ? 'Sign in to view this result' : 'Sign in to your workspace'}</h2>
    <p>{sharedResult ? 'You opened a link to a saved result. Sign in with an account in this workspace to view it.' : 'Check your own Terraform and keep every result.'}</p>
    {session?.auth.mode === 'oidc' && session.auth.enabled && <a className="button primary" href="/api/auth/login">{signInLabel(session.auth)}<ArrowRight size={16} aria-hidden="true" /></a>}
    {session?.auth.mode === 'oidc' && session.auth.enabled && session.auth.github_login_url && <><a className="button secondary" href={session.auth.github_login_url}>Sign in with GitHub<ArrowRight size={16} aria-hidden="true" /></a>
      <p className="muted">Each sign-in has its own workspace. Use the one you used before.</p></>}
    {signInProblem && <div className="notice" role="alert">{signInProblem}</div>}
    {session?.auth.mode === 'demo' && <><button className="button primary" disabled={busy} onClick={() => { void login(); }}>{busy ? 'Creating workspace…' : 'Create local demo workspace'}<ArrowRight size={16} aria-hidden="true" /></button>
      <p className="muted">Development mode. Each login creates a new isolated workspace; logging out loses access to this demo identity. Do not use sensitive data.</p></>}
    {session?.auth.mode === 'disabled' && <div className="notice">Workspace sign-in is not configured on this server. Public demos remain available. The operator can configure OIDC or enable local demo mode.</div>}
    <ErrorNotice error={loginError} />
    <Link to="/demo" className="text-link">Try the demo without signing in<ArrowRight size={16} aria-hidden="true" /></Link>
    <Link to="/guide#first" className="text-link">Use the command line without an account<ArrowRight size={16} aria-hidden="true" /></Link>
  </section>;
}
