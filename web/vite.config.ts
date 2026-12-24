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
const escapeHtml = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

export default defineConfig({
  plugins: [react(), {
    name: 'brand',
    transformIndexHtml: {
      order: 'pre',
      handler: html => html.replace(/%BRAND_([A-Z]+)%/g, (_, key: string) => escapeHtml(brand[key.toLowerCase() as keyof Brand])),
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
