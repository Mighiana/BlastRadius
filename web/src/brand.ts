export type Brand = { name: string; stage: string; tagline: string; headline: string; description: string; site: string; logo: string };

declare const __BRAND__: Brand;

/** Set at build time from blastradius/brand.json (see vite.config.ts and docs/branding.md). */
export const brand: Brand = __BRAND__;
/** Start of the name of a downloaded file. */
export const filePrefix = brand.name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
