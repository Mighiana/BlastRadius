import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ApiError, request, sessionSchema, setCsrf, type Session } from './api';

const Context = createContext<{
  session: Session | null; error: Error | null; loading: boolean; originMismatch: boolean; refresh: () => Promise<void>; signedOut: () => Promise<void>;
  organizationId: string; selectOrganization: (id: string) => void;
} | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [loading, setLoading] = useState(true);
  const [organizationId, selectOrganization] = useState('');
  const pending = useRef<Promise<void> | null>(null);
  const refresh = useCallback(() => {
    if (pending.current) return pending.current;
    setLoading(true);
    pending.current = request('/api/me', sessionSchema).then(next => {
      setCsrf(next.csrf_token);
      setSession(next);
      setError(null);
    }).catch((err: unknown) => {
      // An answer such as "try later" says nothing about who is signed in, so the page stays as it is.
      if (err instanceof ApiError && err.status < 500) { setSession(null); setCsrf(''); }
      setError(err instanceof Error ? err : new Error('Session could not be loaded.'));
    }).finally(() => {
      pending.current = null;
      setLoading(false);
    });
    return pending.current;
  }, []);
  // After a sign-out nothing private stays on the page, even when the service cannot answer now.
  const signedOut = useCallback(() => { setSession(null); setCsrf(''); return refresh(); }, [refresh]);
  useEffect(() => {
    void refresh();
    const listener = (event: Event) => { void ((event as CustomEvent<boolean>).detail ? signedOut() : refresh()); };
    window.addEventListener('br:session-refresh', listener);
    return () => window.removeEventListener('br:session-refresh', listener);
  }, [refresh, signedOut]);
  const originMismatch = !!session && new URL(session.auth.public_url).origin !== window.location.origin;
  return <Context value={{ session, error, loading, originMismatch, refresh, signedOut, organizationId, selectOrganization }}>{children}</Context>;
}
export function useSession() {
  const context = useContext(Context);
  if (!context) throw new Error('Session provider missing.');
  return context;
}
export function useOrganization() {
  const { session, organizationId, selectOrganization } = useSession();
  const [params] = useSearchParams();
  const requested = params.get('organization');
  const organization = requested
    ? session?.organizations.find(org => org.id === requested)
    : session?.organizations.find(org => org.id === organizationId) ?? session?.organizations[0];
  return { organization, selectOrganization };
}
