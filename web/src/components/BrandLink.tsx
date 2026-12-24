import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { brand } from '../brand';

export function BrandLink({ label, children }: { label?: string; children?: ReactNode }) {
  return <Link to="/" className="brand" aria-label={label}><img src={brand.logo} width={32} height={32} alt="" />{brand.name}{children && <> {children}</>}</Link>;
}
