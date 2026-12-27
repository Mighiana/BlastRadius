import { test, expect } from '@playwright/test';

for (const width of [375, 1440]) test(`overview: first steps, real results and a comparison at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.goto('/dashboard');
  await page.getByRole('button', { name: 'Create local demo workspace' }).click();
  await expect(page.getByLabel('Project name')).toBeVisible();
  await page.goto('/overview');
  await expect(page.getByRole('heading', { name: 'Get to your first result' })).toBeVisible();
  const contained = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  expect(await contained()).toBe(true);

  // Two real checks: the risky example and the same files without the change.
  const ids = await page.evaluate(async () => {
    const me = await (await fetch('/api/me')).json();
    const headers = { 'X-CSRF-Token': me.csrf_token, 'Content-Type': 'application/json' };
    const post = async (url: string, body: unknown) => {
      const response = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
      if (!response.ok) throw new Error(await response.text());
      return response.json();
    };
    const project = await post('/api/projects', { organization_id: me.organizations[0].id, name: 'payments' });
    const files = await (await fetch('/api/demo/public_ssh/files')).json();
    const checks: string[] = [];
    for (const [label, after] of [['open-ssh', files.after_files], ['closed-again', files.before_files]]) {
      const job = await post('/api/analyses', { project_id: project.id, base_label: 'main', candidate_label: label, before_files: files.before_files, after_files: after });
      let status = job.status;
      while (['queued', 'running'].includes(status)) {
        await new Promise(resolve => setTimeout(resolve, 200));
        status = (await (await fetch(`/api/analyses/${job.id}`)).json()).status;
      }
      checks.push(status);
    }
    return checks;
  });
  expect(ids).toEqual(['succeeded', 'succeeded']);
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('heading', { name: '2 checks in the last 30 days: 1 blocked' })).toBeVisible();
  await expect(page.getByRole('row', { name: /payments/ })).toContainText('SAFE TO MERGE');
  expect(await contained()).toBe(true);

  const newest = page.getByRole('table').getByRole('link', { name: 'main → closed-again' });
  await newest.focus();
  await page.keyboard.press('Enter');
  await page.getByText('Compare with another check').click();
  const other = page.getByLabel('Other check');
  await expect(other.locator('option')).toHaveCount(2);
  await other.selectOption({ index: 1 });
  const comparison = page.getByRole('region', { name: 'Comparison of two checks' });
  await expect(comparison).toContainText('No longer reported (1)');
  await expect(comparison.getByText('BLOCK CHANGE')).toBeVisible();
  expect(await contained()).toBe(true);
});
