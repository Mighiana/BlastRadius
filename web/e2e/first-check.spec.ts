import { test, expect } from '@playwright/test';

for (const width of [375, 1440]) test(`first check: sign in, load the example, read and delete the result at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.goto('/dashboard');
  await page.getByRole('button', { name: 'Create local demo workspace' }).click();
  // The upload comes first, also on a phone, and no project has to be made before.
  const form = page.getByRole('heading', { name: 'New check' });
  await expect(form).toBeVisible();
  if (width < 900) {
    const [upload, projects] = [await form.boundingBox(), await page.getByRole('heading', { name: 'Projects', exact: true }).boundingBox()];
    expect(upload!.y).toBeLessThan(projects!.y);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole('button', { name: 'Load an example' }).click();
  await page.getByRole('button', { name: 'Analyze change' }).click();
  await expect(page.getByLabel('Analysis decision')).toContainText('BLOCK CHANGE', { timeout: 30_000 });
  await expect(page.getByRole('button', { name: 'My first project' })).toBeVisible();
  // The sentence with a link in it reads as one text, not as three narrow columns.
  const note = page.getByText('Your Free plan allows 1 project.');
  const [sentence, link] = [await note.boundingBox(), await note.getByRole('link', { name: 'request early access' }).boundingBox()];
  expect(link!.y).toBeGreaterThan(sentence!.y + 20);
  await page.getByRole('button', { name: 'Delete this result' }).click();
  await page.getByRole('button', { name: 'Yes, delete it' }).click();
  await expect(page.getByText('The result was deleted.')).toBeVisible();
  await expect(page.getByLabel('Analysis decision')).toHaveCount(0);
  await expect(page.getByText(/No analyses on this page/)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
