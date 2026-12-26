import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import type { Brand } from './src/brand';

const proxy = { '/api': 'http://127.0.0.1:8000', '/health': 'http://127.0.0.1:8000' };

function readBrand(): Brand {
  const read = (file: string) => JSON.parse(readFileSync(resolve(import.meta.dirname, file), 'utf8')) as Partial<Brand>;
  const preview = process.env.BRAND_PREVIEW;
  if (preview && !/^[a-z]+$/.test(preview)) throw new Error('BRAND_PREVIEW must be the name of a file in web/brand-previews.');
  const brand = { ...read('../blastradius/brand.json'), ...(preview ? read(`brand-previews/${preview}.json`) : {}) } as Brand;
  return { ...brand, description: brand.description.replace('{name}', brand.name) };
}

const brand = readBrand();
// The picture for shared links; scripts/social-card.mjs draws it under the same name.
const drawn = brand.logo.startsWith('data:') ? brand.logo
  : readFileSync(resolve(import.meta.dirname, `public${brand.logo}`), 'utf8').replace(/\r\n/g, '\n');
const card = `social-${createHash('sha256').update([brand.name, brand.headline, brand.tagline, drawn].join('\n')).digest('hex').slice(0, 8)}.png`;
const escapeHtml = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

export default defineConfig({
  plugins: [react(), {
    name: 'brand',
    transformIndexHtml: {
      order: 'pre',
      handler: html => html.replace(/%BRAND_([A-Z]+)%/g, (_, key: string) => escapeHtml({ ...brand, card }[key.toLowerCase() as keyof Brand | 'card'])),
    },
  }],
  define: { __BRAND__: JSON.stringify(brand) },
  server: { port: 5173, strictPort: true, proxy },
  preview: { port: 5173, strictPort: true, proxy },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    restoreMocks: true,
    clearMocks: true,
  },
});
