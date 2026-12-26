import { expect, test } from '@playwright/test';

for (const scheme of ['light', 'dark'] as const) {
  for (const width of [320, 375, 1440]) {
    test(`owner deletes a workspace with keyboard only at ${width}px (${scheme})`, async ({ page }) => {
      const consoleErrors: string[] = [];
      page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });
      page.on('pageerror', err => consoleErrors.push(String(err)));

      await page.emulateMedia({ colorScheme: scheme });
      await page.setViewportSize({ width, height: 900 });
      await page.goto('/dashboard');
      await page.getByRole('button', { name: 'Create local demo workspace' }).click();
      await expect(page.getByRole('navigation', { name: 'Workspace navigation' })).toBeVisible();

      // Create a second workspace so we test both remaining-workspace and last-workspace flows
      await page.getByText('Create another workspace').click();
      await page.getByLabel('Workspace name').fill('Second Workspace');
      await page.getByRole('button', { name: 'Create workspace' }).click();
      await expect(page.getByText(/Workspace “Second Workspace” created/)).toBeVisible();

      // Navigate to Settings for "Second Workspace"
      await page.getByRole('navigation', { name: 'Workspace navigation' }).getByRole('link', { name: 'Settings' }).click();
      const deleteSection = page.locator('section', { has: page.getByRole('heading', { name: 'Delete workspace' }) });
      await expect(deleteSection).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      const confirmInput = deleteSection.getByLabel(/Type Second Workspace to confirm/);
      const deleteButton = deleteSection.getByRole('button', { name: 'Delete workspace' });
      await expect(deleteButton).toBeDisabled();

      // Keyboard-only confirmation and submission
      await confirmInput.focus();
      await page.keyboard.type('Second Workspace');
      await expect(deleteButton).toBeEnabled();
      await page.keyboard.press('Tab');
      await expect(deleteButton).toBeFocused();
      await page.keyboard.press('Enter');

      // Should open the remaining workspace on /dashboard without error
      await expect(page).toHaveURL(/\/dashboard\?organization=/);
      await expect(page.getByRole('combobox', { name: 'Workspace' })).not.toHaveValue('');

      // Now delete the last remaining workspace with keyboard only
      await page.getByRole('navigation', { name: 'Workspace navigation' }).getByRole('link', { name: 'Settings' }).click();
      const lastSection = page.locator('section', { has: page.getByRole('heading', { name: 'Delete workspace' }) });
      const lastName = (await lastSection.locator('label strong').textContent())?.trim() ?? '';
      expect(lastName.length).toBeGreaterThan(0);
      await lastSection.getByLabel(new RegExp(`Type ${lastName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} to confirm`)).focus();
      await page.keyboard.type(lastName);
      await page.keyboard.press('Enter');

      // Should open the create-workspace page on /dashboard with no dead link and no console errors
      await expect(page.getByRole('heading', { name: 'No workspace yet' })).toBeVisible();
      await expect(page.getByLabel('Workspace name')).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      expect(consoleErrors).toEqual([]);
    });
  }
}
