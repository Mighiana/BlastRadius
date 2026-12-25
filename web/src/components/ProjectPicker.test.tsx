import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Organization } from '../api';
import { ProjectPicker, useProjectSelection } from './ProjectPicker';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
function Picker({ role }: { role: string }) {
  return <ProjectPicker selection={useProjectSelection({ id: 'org 1', name: 'Platform', role } as Organization)} />;
}
function mount(role: string) {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ projects: [] }))));
  render(<MemoryRouter><Picker role={role} /></MemoryRouter>);
}

describe('a workspace without a project', () => {
  it('leads an owner to the place where a project is created', async () => {
    mount('owner');
    expect(await screen.findByRole('heading', { name: 'Next step: create a project' })).toBeVisible();
    expect(screen.getByRole('link', { name: 'Create a project' })).toHaveAttribute('href', '/dashboard?organization=org%201');
  });
  it('tells other members whom to ask', async () => {
    mount('viewer');
    expect(await screen.findByText(/Ask an owner or admin/)).toBeVisible();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });
});
