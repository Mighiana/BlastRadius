/* global document, console */
/* Draws the picture that chats and social networks show for a link, from blastradius/brand.json.
   Run `npm run social-card` after the name, headline, tagline or logo changed. */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { Buffer } from 'node:buffer';
import process from 'node:process';
import { chromium } from '@playwright/test';

const root = resolve(import.meta.dirname, '..');
const brand = JSON.parse(readFileSync(resolve(root, '../blastradius/brand.json'), 'utf8'));
const drawn = brand.logo.startsWith('data:') ? brand.logo : readFileSync(resolve(root, `public${brand.logo}`), 'utf8').replace(/\r\n/g, '\n');
const file = `social-${createHash('sha256').update([brand.name, brand.headline, brand.tagline, drawn].join('\n')).digest('hex').slice(0, 8)}.png`;
const font = name => `url(data:font/woff2;base64,${readFileSync(resolve(root, `node_modules/@fontsource-variable/${name}/files/${name}-latin-wght-normal.woff2`)).toString('base64')})`;
const logo = brand.logo.startsWith('data:') ? brand.logo : `data:image/svg+xml;base64,${Buffer.from(drawn).toString('base64')}`;
const text = value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;');

const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
await page.setContent(`<style>
@font-face{font-family:Head;src:${font('space-grotesk')};font-weight:300 700}
@font-face{font-family:Body;src:${font('dm-sans')};font-weight:100 1000}
body{margin:0;width:1200px;height:630px;box-sizing:border-box;padding:72px 80px;background:#0a0e1a;color:#eef1f8;font-family:Body;display:flex;flex-direction:column}
.name{display:flex;align-items:center;gap:22px;font:500 44px Head}.name img{width:68px}
h1{margin:auto 0;max-width:960px;font:500 76px/1.12 Head;letter-spacing:-.04em}
p{margin:0;font-size:32px;color:#a6b1c7}
</style><div class="name"><img src="${logo}">${text(brand.name)}</div><h1>${text(brand.headline)}</h1><p>${text(brand.tagline)}</p>`);
await page.evaluate(() => document.fonts.ready);
for (const old of readdirSync(resolve(root, 'public')).filter(name => /^social-[0-9a-f]{8}\.png$/.test(name))) rmSync(resolve(root, 'public', old));
await page.screenshot({ path: resolve(root, 'public', file) });
await browser.close();
console.log(`web/public/${file}`);
