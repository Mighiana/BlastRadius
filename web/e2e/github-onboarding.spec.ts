import { test, expect, type Page } from '@playwright/test';

// GitHub itself is faked at the API boundary: the test server has no GitHub App credentials.
// The server side of the same flow is covered against fake GitHub responses in tests/test_github_onboarding.py.
const names = Array.from({ length: 45 }, (_, index) => `service-${String(index + 1).padStart(2, '0')}`).concat('terraform-infra');

async function fakeGitHub(page: Page) {
  const state = { connection: null as null | Record<string, unknown>, puts: [] as unknown[], limited: false, health: 'healthy' };
  await page.route('**/api/github/config', route => route.fulfill({ json: {
    configured: true, available: true, mode: 'operator_registration', self_service: false, app_slug: 'blastradius',
    installation_url: 'https://github.com/apps/blastradius/installations/new', reason: 'operator_registration_required',
    permissions: { contents: 'read', metadata: 'read', checks: 'write', pull_requests: 'write' },
  } }));
  await page.route('**/api/organizations/*/github/installations', route => route.fulfill({ json: { installations: [
    { id: 987654321, account_id: 123456789, account_login: 'acme', status: 'active', verified_at: 1 }] } }));
  await page.route('**/api/organizations/*/github/installations/*/repositories?*', route => {
    if (state.limited) return route.fulfill({ status: 429, json: { detail: 'github_rate_limited' } });
    const url = new URL(route.request().url());
    const words = (url.searchParams.get('q') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
    const size = Number(url.searchParams.get('per_page')), current = Number(url.searchParams.get('page'));
    const matches = names.filter(name => words.every(word => `acme/${name}`.includes(word)));
    return route.fulfill({ json: {
      repositories: matches.slice((current - 1) * size, current * size).map(name => ({ id: 555000 + names.indexOf(name), full_name: `acme/${name}`, owner: 'acme', name, private: name !== 'service-02', connected_project: null, in_use: false })),
      total: matches.length, available: names.length, page: current, per_page: size, truncated: false, fetched_at: 1,
    } });
  });
  await page.route('**/api/projects/*/github/health', route => route.fulfill({ json: { state: state.health, checked_at: 1 } }));
  await page.route('**/api/projects/*/github', route => {
    const method = route.request().method();
    if (method === 'PUT') {
      const body = route.request().postDataJSON() as { installation_id: number; repository_id: number };
      state.puts.push(body);
      state.connection = { id: 'connection', ...body, full_name: `acme/${names[body.repository_id - 555000]}`, status: 'active', created_at: 1 };
      return route.fulfill({ json: state.connection });
    }
    if (method === 'DELETE') { state.connection = { ...state.connection, status: 'disconnected' }; return route.fulfill({ status: 204, body: '' }); }
    return route.fulfill({ json: { connection: state.connection, latest_run: null } });
  });
  return state;
}
async function contained(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const controls = await page.locator('button,input:not([type="hidden"]),select,.button,.repository-option').evaluateAll(elements =>
    elements.filter(element => element.getClientRects().length).map(element => ({ name: element.textContent, width: element.getBoundingClientRect().width, height: element.getBoundingClientRect().height })));
  for (const control of controls) {
    // A control at a fractional position can measure 43.99997 pixels.
    expect(Math.round(control.width * 100) / 100, control.name ?? '').toBeGreaterThanOrEqual(44);
    expect(Math.round(control.height * 100) / 100, control.name ?? '').toBeGreaterThanOrEqual(44);
  }
}
async function open(page: Page, width: number) {
  await page.setViewportSize({ width, height: 900 });
  const state = await fakeGitHub(page);
  await page.goto('/dashboard');
  await page.getByRole('button', { name: 'Create local demo workspace' }).click();
  await page.getByLabel('Project name').fill(`Picker ${width}`);
  await page.getByRole('button', { name: 'Create project', exact: true }).click();
  await expect(page.getByLabel('Before (current files) Terraform files')).toBeVisible();
  await page.goto('/integrations');
  await expect(page.getByRole('heading', { name: 'Setup progress' })).toBeVisible();
  return state;
}

for (const width of [320, 375, 768, 1024, 1440]) {
  test(`choose, connect, inspect and disconnect a repository by name at ${width}px`, async ({ page }) => {
    const state = await open(page, width);
    await expect(page.getByRole('radio')).toHaveCount(20);
    await expect(page.getByText('46 repositories')).toBeVisible();
    await expect(page.getByText('Page 1 of 3')).toBeVisible();
    await contained(page);
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(page.getByText('Page 2 of 3')).toBeVisible();
    await page.getByRole('searchbox', { name: 'Search repositories' }).fill('TERRAFORM inf');
    await expect(page.getByRole('radio')).toHaveCount(1);
    await expect(page.getByText('1 of 46 repositories match')).toBeVisible();
    await page.getByRole('radio', { name: /acme\/terraform-infra/ }).check();
    await page.getByRole('button', { name: 'Connect acme/terraform-infra' }).click();
    await expect(page.getByRole('group', { name: 'Confirm connection' })).toContainText('acme/terraform-infra');
    await contained(page);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/picker-${width}.png`, fullPage: true });
    expect(state.puts).toEqual([]);
    await page.getByRole('button', { name: 'Confirm connection' }).click();
    await expect(page.getByText(/acme\/terraform-infra is connected\. Open a pull request/)).toBeVisible();
    await expect(page.getByText('Health: Healthy.')).toBeVisible();
    expect(state.puts).toEqual([{ installation_id: 987654321, repository_id: 555045 }]);
    // No GitHub number is ever shown to the customer.
    await expect(page.locator('main')).not.toContainText(/987654321|123456789|5550\d\d/);
    await expect(page.locator('.setup-steps li.done')).toHaveCount(2);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/connected-${width}.png`, fullPage: true });
    await expect(page.getByText(/Open a pull request that changes a Terraform file/)).toBeVisible();
    await contained(page);
    await page.getByRole('button', { name: 'Disconnect project' }).click();
    await page.getByRole('button', { name: 'Confirm disconnect' }).click();
    await expect(page.getByText('Project disconnected.')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Connect again' })).toBeVisible();
    await expect(page.getByRole('radio')).toHaveCount(20);
    await contained(page);
  });
}

test('the whole flow works with the keyboard only', async ({ page }) => {
  const state = await open(page, 1024);
  const search = page.getByRole('searchbox', { name: 'Search repositories' });
  await search.focus();
  await page.keyboard.type('service-0');
  await expect(page.getByRole('radio')).toHaveCount(9);
  await page.keyboard.press('Tab'); // Refresh list
  await expect(page.getByRole('button', { name: 'Refresh list' })).toBeFocused();
  await page.keyboard.press('Tab'); // first repository
  await expect(page.getByRole('radio', { name: /service-01/ })).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(page.getByRole('radio', { name: /service-02.*Public/ })).toBeChecked();
  const outline = await page.locator('.repository-option.selected').evaluate(element => getComputedStyle(element).outlineStyle);
  expect(outline).not.toBe('none');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Connect acme/service-02' })).toBeFocused();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Confirm connection' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByText(/acme\/service-02 is connected\. Open a pull request/)).toBeVisible();
  expect(state.puts).toHaveLength(1);
});

test('pages can be turned with the keyboard without losing focus', async ({ page }) => {
  await open(page, 1024);
  const next = page.getByRole('button', { name: 'Next' });
  await next.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByText('Page 2 of 3')).toBeVisible();
  await expect(next).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByText('Page 3 of 3')).toBeVisible();
  await expect(next).toBeFocused();
  await expect(next).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Shift+Tab');
  await expect(page.getByRole('button', { name: 'Previous' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByText('Page 2 of 3')).toBeVisible();
});

test('empty search, rate limit and an unhealthy connection each say what to do', async ({ page }) => {
  const state = await open(page, 375);
  await page.getByRole('searchbox', { name: 'Search repositories' }).fill('does-not-exist');
  await expect(page.getByText(/No repository matches “does-not-exist”/)).toBeVisible();
  state.limited = true;
  await page.getByRole('button', { name: 'Refresh list' }).click();
  await expect(page.getByRole('alert')).toContainText('GitHub is limiting requests right now');
  state.limited = false;
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.getByRole('searchbox', { name: 'Search repositories' }).fill('service-01');
  await page.getByRole('radio', { name: /service-01/ }).check();
  await page.getByRole('button', { name: 'Connect acme/service-01' }).click();
  state.health = 'repository_unavailable';
  await page.getByRole('button', { name: 'Confirm connection' }).click();
  await expect(page.getByText('Health: Repository not reachable.')).toBeVisible();
  await expect(page.getByText(/Add it again on GitHub, or disconnect and choose another repository/)).toBeVisible();
  await contained(page);
});

for (const width of [375, 768, 1440]) {
  test(`connect a GitHub account without the operator at ${width}px`, async ({ page }) => {
    await open(page, width);
    let connected = false;
    await page.route('**/api/github/config', route => route.fulfill({ json: {
      configured: true, available: true, mode: 'self_service', self_service: true, app_slug: 'blastradius',
      installation_url: 'https://github.com/apps/blastradius/installations/new', reason: 'ready',
      permissions: { contents: 'read', metadata: 'read', checks: 'write', pull_requests: 'write' },
    } }));
    await page.route('**/api/organizations/*/github/installations', route => route.fulfill({ json: { installations: connected ? [
      { id: 987654321, account_id: 123456789, account_login: 'acme', status: 'active', verified_at: 1 }] : [] } }));
    await page.route('**/api/organizations/*/github/connect/start', route => route.fulfill({ json: { authorize_url: 'https://github.com/login/oauth/authorize?state=x' } }));
    await page.route('https://github.com/login/oauth/authorize?*', route => route.fulfill({ status: 303, headers: { location: `${new URL(page.url()).origin}/integrations?github=choose` } }));
    await page.route('**/api/organizations/*/github/connect', route => {
      if (route.request().method() === 'POST') { connected = true; return route.fulfill({ json: { installation_id: 987654321, account_login: 'acme' } }); }
      return route.fulfill({ json: { verified: true, github_login: 'mina', refused: ['globex'], accounts: [
        { installation_id: 987654321, account_login: 'acme', state: connected ? 'connected' : 'ready' }, { installation_id: 987654322, account_login: 'initech', state: 'other_workspace' }] } });
    });
    await page.reload();
    await expect(page.getByText('uses your GitHub sign-in once')).toBeVisible();
    await contained(page);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/account-${width}.png`, fullPage: true });
    await page.getByRole('button', { name: 'Connect GitHub' }).click();
    await expect(page.getByText('You are not an admin of globex')).toBeVisible();
    await contained(page);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/choose-${width}.png`, fullPage: true });
    await page.getByRole('button', { name: 'Connect acme' }).click();
    await expect(page.getByText('acme is connected. Now choose a repository below.')).toBeVisible();
    await expect(page.locator('.setup-steps li.done')).toHaveCount(1);
    await expect(page.getByRole('radio')).toHaveCount(20);
    await expect(page.locator('main')).not.toContainText(/98765432|operator/i);
  });
}
