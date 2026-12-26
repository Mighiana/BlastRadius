import { expect, test } from '@playwright/test';

const WIDTHS = [320, 375, 768, 1440, 1920] as const;

for (const width of WIDTHS) {
  for (const theme of ['dark', 'light'] as const) {
    test(`visitor findings layout and controls at ${width}px (${theme})`, async ({ page }) => {
      const errors: string[] = [];
      page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript(mode => { localStorage.setItem('br-theme', mode); }, theme);

      await page.goto('/');
      await expect(page.getByText(/reads your AWS Terraform and flags new paths/)).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      // Proposal 3: first Tab reaches Skip to content (main does not steal initial focus)
      expect(await page.evaluate(() => document.activeElement?.id)).not.toBe('main');
      await page.keyboard.press('Tab');
      await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused();

      // Proposal 10 + single tab stop on path diagram
      const diagram = page.getByRole('group', { name: 'Attack path' });
      await expect(diagram.getByText('Sensitive tag')).toBeVisible();
      expect(await diagram.locator('button[tabindex="0"]').count()).toBe(1);

      // (d)3: inline-link touch target height >= 40px on phones
      if (width <= 767) {
        const box = await page.getByRole('link', { name: 'See what is covered' }).boundingBox();
        expect(box?.height ?? 0).toBeGreaterThanOrEqual(40);
      }

      // Proposal 4 & 6: signed-out /billing shows plans first, sign-in below
      await page.goto('/billing');
      await expect(page.getByRole('heading', { name: 'Plans and pricing' })).toBeVisible();
      await expect(page.getByText('Same analysis engine and default checks as every other plan.')).toBeVisible();
      const freeY = (await page.getByRole('heading', { name: 'free' }).boundingBox())!.y;
      const signInY = (await page.getByRole('heading', { name: 'Sign in to your workspace' }).boundingBox())!.y;
      expect(freeY).toBeLessThan(signInY);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      // (d)2: /guide Back to top links visible on narrow screens, hidden on desktop
      await page.goto('/guide');
      const backLinks = page.getByRole('link', { name: 'Back to top' });
      if (width <= 900) {
        await expect(backLinks.first()).toBeVisible();
      } else {
        await expect(backLinks.first()).toBeHidden();
      }
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      expect(errors).toEqual([]);
    });
  }
}
