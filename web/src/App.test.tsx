import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import App from './App';
import { SessionProvider } from './session';
import { safe, session } from './test/fixtures';

describe('mobile navigation', () => {
  it('locks body scrolling while the navigation menu is open', async () => {
    const scrollTo = vi.fn();
    vi.stubGlobal('scrollTo', scrollTo);
    Object.defineProperty(window, 'scrollY', { value: 400, configurable: true });
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/me') return new Response(JSON.stringify(session));
      if (url === '/api/demo/scenarios') {
        return new Response(JSON.stringify({ scenarios: [] }));
      }
      return new Response(JSON.stringify(safe));
    }));
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={['/demo']}>
        <SessionProvider><App /></SessionProvider>
      </MemoryRouter>,
    );

    await user.click(await screen.findByRole('button', { name: 'Open navigation' }));
    expect(document.body.classList.contains('nav-open')).toBe(true);
    expect(document.body.style.top).toBe('-400px');
    scrollTo.mockClear();
    await user.click(screen.getByRole('button', { name: 'Close navigation' }));
    expect(document.body.classList.contains('nav-open')).toBe(false);
    expect(document.body.style.top).toBe('');
    expect(scrollTo).toHaveBeenCalledWith({ top: 400, behavior: 'instant' });
  });

  it('closes when clicking the current route in the navigation menu', async () => {
    vi.stubGlobal('scrollTo', vi.fn());
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/me') return new Response(JSON.stringify(session));
      if (url === '/api/demo/scenarios') {
        return new Response(JSON.stringify({ scenarios: [] }));
      }
      return new Response(JSON.stringify(safe));
    }));
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={['/demo']}>
        <SessionProvider><App /></SessionProvider>
      </MemoryRouter>,
    );

    await user.click(await screen.findByRole('button', { name: 'Open navigation' }));
    await user.click(within(screen.getByRole('navigation', { name: 'Main navigation' })).getByRole('link', { name: 'Product demo' }));
    expect(document.body.classList.contains('nav-open')).toBe(false);

    await user.click(screen.getByRole('button', { name: 'Open navigation' }));
    within(screen.getByRole('navigation', { name: 'Main navigation' })).getByRole('link', { name: 'Pricing' }).focus();
    await user.keyboard('{Escape}');
    expect(screen.getByRole('button', { name: 'Open navigation' })).toHaveFocus();
  });
});

it('shows in the header, which stays visible, that the service is being updated', async () => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? session : url === '/api/demo/scenarios' ? { scenarios: [] } : safe))));
  render(<MemoryRouter initialEntries={['/demo']}><SessionProvider><App /></SessionProvider></MemoryRouter>);
  const header = await screen.findByRole('banner');
  const notice = /We are updating the service\. Please wait/;
  expect(within(header).queryByText(notice)).not.toBeInTheDocument();
  act(() => { window.dispatchEvent(new CustomEvent('br:updating', { detail: true })); });
  expect(within(header).getByText(notice)).toBeVisible();
  act(() => { window.dispatchEvent(new CustomEvent('br:updating', { detail: false })); });
  expect(within(header).queryByText(notice)).not.toBeInTheDocument();
});

it('keeps first Tab on Skip to content and header on initial load, then focuses main on route changes', async () => {
  vi.stubGlobal('scrollTo', vi.fn());
  vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? session : url === '/api/demo/scenarios' ? { scenarios: [] } : safe))));
  const user = userEvent.setup();
  render(<MemoryRouter initialEntries={['/guide']}><SessionProvider><App /></SessionProvider></MemoryRouter>);
  const main = screen.getByRole('main');
  expect(main).not.toHaveFocus();
  await user.tab();
  expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveFocus();
  await user.click(screen.getByRole('link', { name: 'Skip to content' }));
  expect(main).toHaveFocus();
  await user.click(within(screen.getByRole('navigation', { name: 'Main navigation' })).getByRole('link', { name: 'Security' }));
  expect(await screen.findByRole('heading', { name: 'Security' })).toBeInTheDocument();
  expect(main).toHaveFocus();
});
