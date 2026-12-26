import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { sessionSchema } from '../src/api';

async function assignPlan(organizationId: string, plan: 'pro' | 'free') {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const database = await readFile(new URL('../.e2e/current-database', import.meta.url), 'utf8');
  if (!database.startsWith(`sqlite:///${root}web/.e2e/run-`) || !database.endsWith('/test.db')) throw new Error('Refusing to grant a plan outside the isolated E2E database');
  execFileSync(`${root}.venv/bin/python`, ['-m', 'blastradius.server.admin', 'assign-plan', organizationId, plan], {
    cwd: root, env: { ...process.env, BR_ENV: 'test', BR_ADMIN_ENABLED: 'true', BR_DATABASE_URL: database, BR_PUBLIC_URL: 'http://127.0.0.1:5173' },
  });
}
test.use({ viewport: { width: 375, height: 940 } });
test('usage page shows what is left, the reset date and the plan history on a phone', async ({ page }) => {
  await page.goto('/dashboard');
  await page.getByRole('button', { name: 'Create local demo workspace' }).click();
  await page.getByLabel('Project name').fill('Usage');
  await page.getByRole('button', { name: 'Create project', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Analyze change' })).toBeVisible();
  const org = sessionSchema.parse(await (await page.request.get('/api/me')).json()).organizations[0];
  if (!org) throw new Error('Demo onboarding did not return a workspace');
  await assignPlan(org.id, 'pro');
  await assignPlan(org.id, 'free');
  await page.goto('/billing');
  await expect(page.getByText(/75 checks left this month\. Resets 1 \w+ \d{4} \(UTC\)\. You have reached your free plan limits \(1 project, 1 member\)/)).toBeVisible();
  const plans = page.getByRole('table', { name: 'Plan changes' });
  await expect(plans.getByRole('row')).toHaveCount(3);
  await expect(plans.getByRole('row').nth(1)).toContainText('pro');
  await expect(plans.getByRole('row').nth(1)).toContainText('free');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  await page.screenshot({ path: test.info().outputPath('usage-phone.png'), fullPage: true });
});
