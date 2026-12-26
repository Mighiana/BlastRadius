import { Component, useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, NavLink, Route, Routes, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowUpRight, GitBranch, Menu, Moon, Sun, X } from 'lucide-react';
import Landing from './pages/Landing';
import Demo from './pages/Demo';
import Overview from './pages/Overview';
import Workspace from './pages/Workspace';
import Billing, { Pricing } from './pages/Billing';
import Guide from './pages/Guide';
import Account from './pages/Account';
import Settings from './pages/Settings';
import Team from './pages/Team';
import Invitation from './pages/Invitation';
import Integrations from './pages/Integrations';
import Trust from './pages/Trust';
import BetaInterest from './pages/BetaInterest';
import Operator from './pages/Operator';
import { brand } from './brand';
import pageTitles from './pageTitles.json';
import { BrandLink } from './components/BrandLink';
import { mutate } from './api';
import { useOrganization, useSession } from './session';
import { ErrorNotice } from './components/UI';

class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (this.state.failed) return <div className="container page"><div className="panel"><h1>This page could not be displayed.</h1><p>Please reload the app. Your saved analyses remain in the workspace.</p><a className="button primary" href="/">Reload app</a></div></div>;
    return this.props.children;
  }
}
function decodeFragment(fragment: string): string {
  try {
    return decodeURIComponent(fragment);
  } catch {
    return fragment;
  }
}
function RouteFocus() {
  const { pathname, hash } = useLocation();
  const previous = useRef<string | null>(null);
  useEffect(() => {
    const current = `${pathname}${hash}`;
    const title = (pageTitles as Record<string, string>)[pathname.replace(/^\/|\/$/g, '')] ?? 'Page not found';
    document.title = pathname === '/' ? `${brand.name} — ${brand.headline}` : `${title} — ${brand.name}`;
    const target = hash ? document.getElementById(decodeFragment(hash.slice(1))) : null;
    if (target) {
      target.scrollIntoView({ behavior: 'instant', block: 'start' });
    } else {
      window.scrollTo({ top: 0, behavior: 'instant' });
    }
    if ((previous.current !== null && previous.current !== current) || hash === '#main') {
      const destination = target ?? document.getElementById('main');
      if (destination && !destination.hasAttribute('tabindex')) destination.tabIndex = -1;
      const focusDestination = () => { destination?.focus({ preventScroll: true }); };
      focusDestination();
      // Browser Back to a URL with #fragment resets focus after popstate; re-apply on the next frame without scrolling.
      if (hash && hash !== '#main') requestAnimationFrame(focusDestination);
    }
    previous.current = current;
  }, [pathname, hash]);
  return null;
}
function savedTheme(): string | null {
  try {
    return localStorage.getItem('br-theme');
  } catch {
    return null;
  }
}
function ThemeToggle() {
  const [explicit, setExplicit] = useState(() => savedTheme() !== null);
  const [dark, setDark] = useState(() => {
    const saved = savedTheme();
    return saved ? saved === 'dark' : window.matchMedia?.('(prefers-color-scheme: light)').matches !== true;
  });
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', dark ? '#0a0e1a' : '#f6f8fd');
  }, [dark]);
  useEffect(() => {
    if (explicit) return;
    const mq = window.matchMedia?.('(prefers-color-scheme: light)');
    if (!mq || !mq.addEventListener) return;
    const onChange = (e: MediaQueryListEvent) => setDark(!e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [explicit]);
  return <button type="button" className="icon-button" aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'} aria-pressed={!dark} title={dark ? 'Light theme' : 'Dark theme'} onClick={() => {
    const next = !dark;
    setExplicit(true);
    setDark(next);
    try {
      localStorage.setItem('br-theme', next ? 'dark' : 'light');
    } catch { /* persistence is optional; the in-memory theme still applies */ }
  }}>{dark ? <Sun size={16} aria-hidden="true" /> : <Moon size={16} aria-hidden="true" />}</button>;
}
function Header() {
  const { session, originMismatch, signedOut } = useSession();
  const { organization } = useOrganization();
  const [params] = useSearchParams();
  const context = new URLSearchParams();
  if (organization) context.set('organization', organization.id);
  const project = params.get('project');
  if (organization && project) context.set('project', project);
  const search = context.size ? `?${context}` : '';
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();
  const { pathname } = useLocation();
  useEffect(() => { setOpen(false); }, [pathname]);
  useEffect(() => {
    if (!open) {
      document.body.classList.remove('nav-open');
      document.body.style.top = '';
      return;
    }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); toggle.current?.focus(); } };
    window.addEventListener('keydown', onKey);
    const y = window.scrollY;
    document.body.classList.add('nav-open');
    document.body.style.top = `-${y}px`;
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.classList.remove('nav-open');
      document.body.style.top = '';
      window.scrollTo({ top: y, behavior: 'instant' });
    };
  }, [open]);
  async function logout() {
    setBusy(true); setError(null);
    try { await mutate('/api/auth/logout', 'POST'); await signedOut(); navigate('/'); }
    catch (err) { setError(err instanceof Error ? err : new Error('Sign-out failed.')); }
    finally { setBusy(false); }
  }
  return <header className="site-header"><div className="container header-inner"><BrandLink label={`${brand.name} home`}><span className="tag">{brand.stage}</span></BrandLink>
    <button ref={toggle} className="icon-button mobile-menu" aria-label={open ? 'Close navigation' : 'Open navigation'} aria-expanded={open} aria-controls="main-navigation" onClick={() => setOpen(!open)}>{open ? <X /> : <Menu />}</button>
    <nav className={open ? 'main-nav is-open' : 'main-nav'} id="main-navigation" aria-label="Main navigation"
      onClick={e => { if ((e.target as HTMLElement).closest('a')) setOpen(false); }}>
      <NavLink to="/demo">Product demo</NavLink><NavLink to="/guide">Documentation</NavLink><NavLink to="/pricing">Pricing</NavLink><NavLink to="/security">Security</NavLink>
      {session?.authenticated && session.capabilities?.platform_admin === true && <NavLink to="/operator">Operator</NavLink>}
      {!session?.authenticated && <NavLink to="/account">Sign in</NavLink>}
      <ThemeToggle />
      <NavLink className="nav-cta" to={`/dashboard${search}`}>{session?.authenticated ? 'Workspace' : session?.auth.mode === 'demo' ? 'Open demo workspace' : 'Get started'}<ArrowUpRight size={15} aria-hidden="true" /></NavLink>
      {session?.authenticated && <button className="text-button" disabled={busy || originMismatch} title={originMismatch ? 'Sign-out requires the configured application origin.' : undefined} onClick={() => { void logout(); }}>{busy ? 'Signing out…' : 'Sign out'}</button>}
    </nav>
  </div><UpdateNotice /><div className="container"><ErrorNotice error={error} /></div></header>;
}
function UpdateNotice() {
  const [updating, setUpdating] = useState(false);
  useEffect(() => {
    const listener = (event: Event) => setUpdating((event as CustomEvent<boolean>).detail);
    window.addEventListener('br:updating', listener);
    return () => window.removeEventListener('br:updating', listener);
  }, []);
  return <div aria-live="polite" className="container">{updating && <p className="notice">We are updating the service. Please wait a moment and keep this page open.</p>}</div>;
}
export default function App() {
  return <><a className="skip-link" href="#main" onClick={() => { document.getElementById('main')?.focus(); }}>Skip to content</a><Header /><RouteFocus /><main id="main" tabIndex={-1}>
    <ErrorBoundary><Routes><Route path="/" element={<Landing />} /><Route path="/demo" element={<Demo />} />
      <Route path="/overview" element={<Overview />} /><Route path="/dashboard" element={<Workspace />} /><Route path="/history" element={<Workspace />} />
      <Route path="/pricing" element={<Pricing />} /><Route path="/billing" element={<Billing />} /><Route path="/guide" element={<Guide />} />
      <Route path="/beta" element={<BetaInterest />} />
      <Route path="/operator" element={<Operator />} />
      <Route path="/account" element={<Account />} /><Route path="/settings" element={<Settings />} /><Route path="/team" element={<Team />} />
      <Route path="/invitations/accept" element={<Invitation />} /><Route path="/integrations" element={<Integrations />} />
      <Route path="/security" element={<Trust kind="security" />} /><Route path="/privacy" element={<Trust kind="privacy" />} /><Route path="/terms" element={<Trust kind="terms" />} />
      <Route path="*" element={<div className="container page"><h1>Page not found</h1><p>This route does not exist.</p><Link to="/" className="button primary">Back to home</Link></div>} />
    </Routes></ErrorBoundary>
  </main><footer className="site-footer"><div className="container footer-grid"><div><BrandLink /><p>{brand.tagline}</p></div><nav aria-label="Footer navigation"><Link to="/demo">Product demo</Link><Link to="/guide">Documentation</Link><Link to="/pricing">Plans</Link><Link to="/security">Security</Link><Link to="/privacy">Privacy</Link><Link to="/terms">Terms</Link><a href="https://github.com/Mighiana/BlastRadius" target="_blank" rel="noreferrer"><GitBranch size={15} aria-hidden="true" />GitHub<ArrowUpRight size={14} aria-hidden="true" /></a></nav></div><div className="container footer-bottom"><span>{brand.stage} · Payments disabled</span></div></footer></>;
}
