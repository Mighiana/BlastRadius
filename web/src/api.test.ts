import { describe, expect, it, vi } from 'vitest';
import { ApiError, exportReport, mutate, projectSchema, reportSchema, request, safeGitHubUrl, setCsrf, exportApprovals } from './api';
import { project, risky } from './test/fixtures';

describe('API security and contract', () => {
  it('accepts new projects before an update timestamp exists', () => {
    expect(projectSchema.parse({ ...project, updated_at: null }).updated_at).toBeNull();
  });
  it.each([
    ['invalid_origin', 'BR_PUBLIC_URL', 0],
    ['insufficient_role', 'workspace role', 0],
    ['csrf_required', 'session changed', 1],
  ])('distinguishes %s without replaying workspace creation', async (code, message, refreshes) => {
    const listener = vi.fn();
    window.addEventListener('br:session-refresh', listener);
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: code }), { status: 403 }));
    vi.stubGlobal('fetch', fetcher);
    try {
      await expect(mutate('/api/organizations', 'POST', { name: 'Example' })).rejects.toThrow(message);
      expect(fetcher).toHaveBeenCalledTimes(1);
      expect(listener).toHaveBeenCalledTimes(refreshes);
    } finally { window.removeEventListener('br:session-refresh', listener); }
  });
  it('uses same-origin cookies and memory-only CSRF for every mutation', async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetcher);
    setCsrf('rotated-token');
    await mutate('/api/analyses/test', 'DELETE');
    const options = fetcher.mock.calls[0]?.[1] as RequestInit;
    expect(options.credentials).toBe('same-origin');
    expect(new Headers(options.headers).get('X-CSRF-Token')).toBe('rotated-token');
  });
  it('does not leak server errors, untrusted HTML or host paths', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: '/private/secret Traceback <script>alert(1)</script>' }), { status: 500, headers: { 'X-Request-ID': 'request-123' } })));
    await expect(request('/api/demo/public_ssh', reportSchema)).rejects.toMatchObject({
      message: 'The service could not complete this request.', requestId: 'request-123',
    });
  });
  it('rejects malformed or unsupported reports instead of presenting success', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ ...risky, schema_version: 2 }))));
    await expect(request('/api/demo/public_ssh', reportSchema)).rejects.toThrow('incompatible');
  });
  it('requests session refresh on expiry without replaying a mutation', async () => {
    const event = vi.fn();
    window.addEventListener('br:session-refresh', event);
    const fetcher = vi.fn().mockResolvedValue(new Response('{"detail":"authentication_required"}', { status: 401 }));
    vi.stubGlobal('fetch', fetcher);
    await expect(mutate('/api/projects', 'POST', {})).rejects.toBeInstanceOf(ApiError);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(event).toHaveBeenCalledTimes(1);
    window.removeEventListener('br:session-refresh', event);
  });
  it.each(['javascript:alert(1)', 'https://github.com.evil.test/x', 'https://evil.test', 'https://user:secret@github.com/x', 'http://github.com', 'https://github.com:8443'])('rejects unsafe GitHub link %s', value => {
    expect(() => safeGitHubUrl(value)).toThrow();
  });
  it('accepts only exact HTTPS GitHub links', () => {
    expect(safeGitHubUrl('https://github.com/apps/blastradius/installations/new')).toBe('https://github.com/apps/blastradius/installations/new');
  });
});

describe('while a new version takes over', () => {
  const answer = (status: number, detail: string) => new Response(detail && JSON.stringify({ detail }), { status });
  const run = async (answers: Response[], options?: RequestInit) => {
    vi.useFakeTimers();
    const notices: boolean[] = [];
    const listener = (event: Event) => { notices.push((event as CustomEvent<boolean>).detail); };
    window.addEventListener('br:updating', listener);
    const fetcher = vi.fn(async () => answers.shift()!);
    vi.stubGlobal('fetch', fetcher);
    try {
      const result = request('/api/projects/project', projectSchema, options).then(value => value.id, (error: Error) => error.message);
      await vi.advanceTimersByTimeAsync(10_000);
      return { result: await result, calls: fetcher.mock.calls.length, notices };
    } finally { window.removeEventListener('br:updating', listener); vi.useRealTimers(); }
  };
  it.each([
    ['service_starting', 503, undefined], ['service_starting', 503, { method: 'POST', body: '{}' }],
    ['service_lease_lost', 503, undefined], ['', 502, undefined],
  ] as const)('waits and asks again after %s %d', async (code, status, options) => {
    const { result, calls, notices } = await run([answer(status, code), answer(status, code), new Response(JSON.stringify(project))], options);
    expect(result).toBe(project.id);
    expect(calls).toBe(3);
    expect(notices).toEqual([true, false]);
  });
  it.each([
    ['service_lease_lost', 503, { method: 'POST', body: '{}' }], ['', 502, { method: 'DELETE' }],
    ['analysis_persistence_failed', 503, undefined], ['github_unavailable', 502, undefined],
  ] as const)('does not repeat what could happen twice or is another problem: %s %d', async (code, status, options) => {
    const { calls, notices } = await run([answer(status, code)], options);
    expect(calls).toBe(1);
    expect(notices).toEqual([]);
  });
  it('does not send a change in the name of another person', async () => {
    vi.useFakeTimers();
    setCsrf('first');
    const fetcher = vi.fn(async () => answer(503, 'service_starting'));
    vi.stubGlobal('fetch', fetcher);
    try {
      const result = mutate('/api/projects', 'POST', { name: 'x' }).then(() => 'sent', (error: Error) => error.message);
      await vi.advanceTimersByTimeAsync(100);
      setCsrf('second');
      await vi.advanceTimersByTimeAsync(10_000);
      expect(await result).toContain('Try again in a minute');
      expect(fetcher).toHaveBeenCalledTimes(1);
    } finally { setCsrf(''); vi.useRealTimers(); }
  });
  it('does not count a download twice', async () => {
    const fetcher = vi.fn(async () => answer(502, ''));
    vi.stubGlobal('fetch', fetcher);
    await expect(exportReport('job', 'json', 'report')).rejects.toThrow();
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('gives up after a while', async () => {
    vi.useFakeTimers();
    vi.stubGlobal('fetch', vi.fn(async () => answer(503, 'service_starting')));
    try {
      const result = request('/api/me', projectSchema).catch((error: Error) => error.message);
      await vi.advanceTimersByTimeAsync(95_000);
      expect(await result).toContain('We are updating the service');
    } finally { vi.useRealTimers(); }
  });
  it('stops waiting when the page is left', async () => {
    const fetcher = vi.fn(async () => answer(503, 'service_starting'));
    vi.stubGlobal('fetch', fetcher);
    const controller = new AbortController();
    const result = request('/api/me', projectSchema, { signal: controller.signal }).catch((error: Error) => error.name);
    await vi.waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
    controller.abort();
    expect(await result).toBe('AbortError');
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});

describe('approvals export', () => {
  const names = (from: number, to: number) => Array.from({ length: to - from }, (_, n) => `person ${from + n}`);
  async function exported(total: number, format: 'csv' | 'json') {
    const files: { name: string; blob: Blob }[] = [];
    let blob = new Blob();
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (b: Blob) => { blob = b; return 'blob:x'; }, revokeObjectURL: () => undefined }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { files.push({ name: this.download, blob }); });
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const offset = Number(new URL(url, 'http://x').searchParams.get('after'));
      const end = Math.min(total, offset + 1000);
      const page = names(offset, end);
      const headers: Record<string, string> = { 'X-Total-Count': String(total), ...(end < total && { 'X-Next-After': String(end) }) };
      return format === 'json'
        ? new Response(JSON.stringify({ approvals: page.map(name => ({ name })), total, limit: 1000, offset }), { headers })
        : new Response('\uFEFF"time","person"\r\n' + page.map(name => `"1","${name}"\r\n`).join(''), { headers });
    }));
    try { await exportApprovals('org', format); } finally { click.mockRestore(); }
    expect(files).toHaveLength(1);
    const text = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result)); reader.onerror = () => reject(new Error('unreadable'));
      reader.readAsText(files[0]!.blob);
    });
    return { name: files[0]!.name, text };
  }
  it.each([0, 3, 1000, 1001, 2500])('writes all %i approvals to one CSV file', async total => {
    const { name, text } = await exported(total, 'csv');
    expect(name).toBe('approvals.csv');
    expect(text.replace(/^\uFEFF/, '').split('\r\n')).toEqual(['"time","person"', ...names(0, total).map(n => `"1","${n}"`), '']);
  });
  it.each([0, 3, 2500])('writes all %i approvals to one JSON file', async total => {
    const { name, text } = await exported(total, 'json');
    expect(name).toBe('approvals.json');
    expect(JSON.parse(text)).toEqual({ approvals: names(0, total).map(n => ({ name: n })), total });
  });
  it('gives no file when a part fails', async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    vi.stubGlobal('fetch', vi.fn(async (url: string) => !url.includes('after=')
      ? new Response('"time"\r\n', { headers: { 'X-Next-After': 'x' } })
      : new Response(JSON.stringify({ detail: 'no' }), { status: 403 })));
    await expect(exportApprovals('org', 'csv')).rejects.toThrow();
    expect(click).not.toHaveBeenCalled();
    click.mockRestore();
  });
});
