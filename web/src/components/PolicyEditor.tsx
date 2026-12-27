import { useState, type FormEvent } from 'react';
import { canManage, mutate, policyResponseSchema, type Organization, type Policy } from '../api';
import { useAction, useResource } from '../hooks';
import { ErrorNotice, Loading } from './UI';

export const defaultNetwork: NonNullable<Policy['network']> = {
  block_public_ipv4_prefix: 8, review_public_ipv4_prefix: 23, block_public_ipv6_prefix: 16, review_public_ipv6_prefix: 47, trusted_cidrs: [],
};
const prefixFields = [
  ['block_public_ipv4_prefix', 'Block new public IPv4 ranges of this prefix or wider (8 to 32)', 8, 32, false],
  ['review_public_ipv4_prefix', 'Review new public IPv4 ranges of this prefix or wider (blank for no review)', 8, 32, true],
  ['block_public_ipv6_prefix', 'Block new public IPv6 ranges of this prefix or wider (16 to 128)', 16, 128, false],
  ['review_public_ipv6_prefix', 'Review new public IPv6 ranges of this prefix or wider (blank for no review)', 16, 128, true],
] as const;
/** The lines of a text field. The last one may be empty while someone types. */
const lines = (text: string) => text.split('\n').map(line => line.trim()).filter((line, index, all) => line || index === all.length - 1);
const explicitPolicy: Policy = {
  version: 1, gate: { block_new_critical_paths: true, block_new_sensitive_exposure: true, block_public_admin_ports: true },
  allowed: { public_https: true }, thresholds: { minimum_security_score: null },
};
function PolicyForm({ url, initial, editable, reload }: { url: string; initial: Policy; editable: boolean; reload: () => void }) {
  const [policy, setPolicy] = useState(initial);
  const network = policy.network ?? defaultNetwork;
  const setNetwork = (change: Partial<typeof network>) => setPolicy({ ...policy, network: { ...network, ...change } });
  const [confirmClear, setConfirmClear] = useState(false);
  const action = useAction();
  function save(event: FormEvent) {
    event.preventDefault();
    const body = { ...policy };
    if (policy.network) body.network = { ...policy.network, trusted_cidrs: policy.network.trusted_cidrs.filter(Boolean) };
    const services = policy.reviewed_elsewhere?.services.filter(Boolean);
    if (services?.length) body.reviewed_elsewhere = { services }; else delete body.reviewed_elsewhere;
    void action.run(async () => { await mutate(url, 'PUT', body); reload(); }, 'Policy saved.');
  }
  return <form className="settings-form" onSubmit={save}>
    <fieldset disabled={!editable || action.busy}><legend>{editable ? 'Rules' : 'Rules (read only)'}</legend>
      {([
        ['block_new_critical_paths', 'Block new critical paths'],
        ['block_new_sensitive_exposure', 'Block new sensitive exposure'],
        ['block_public_admin_ports', 'Block public admin ports'],
        ['strict_coverage', 'Require review when parts that were already there could not be checked'],
        ['review_passes_check', 'Let a REVIEW pass the check on GitHub (a BLOCK always fails it)'],
      ] as const).map(([key, label]) => <label className="check-field" key={key}><input type="checkbox" checked={policy.gate[key] ?? false} onChange={e => setPolicy({ ...policy, gate: { ...policy.gate, [key]: e.target.checked } })} />{label}</label>)}
      <label className="check-field"><input type="checkbox" checked={policy.allowed.public_https} onChange={e => setPolicy({ ...policy, allowed: { public_https: e.target.checked } })} />Allow public HTTPS (never exempts critical paths)</label>
      <label>Minimum security score (blank for no threshold)<input type="number" min={0} max={100} step={1} value={policy.thresholds.minimum_security_score ?? ''} onChange={e => setPolicy({ ...policy, thresholds: { minimum_security_score: e.target.value === '' ? null : Number(e.target.value) } })} /></label>
      {prefixFields.map(([key, label, min, max, optional]) => <label key={key}>{label}<input type="number" inputMode="numeric" min={min} max={max} step={1} required={!optional} value={network[key] === null || Number.isNaN(network[key]) ? '' : network[key]} onChange={e => setNetwork({ [key]: e.target.value === '' ? (optional ? null : Number.NaN) : Number(e.target.value) })} /></label>)}
      <label>Trusted CIDR ranges, one per line (not counted towards review; never lowers a block)<textarea rows={3} spellCheck={false} value={network.trusted_cidrs.join('\n')} onChange={e => setNetwork({ trusted_cidrs: lines(e.target.value) })} /></label>
      <label>Services that you review elsewhere, one per line, such as fastly or datadog (their own changes then need no review here; not for AWS)<textarea rows={3} spellCheck={false} autoCapitalize="none" value={policy.reviewed_elsewhere?.services.join('\n') ?? ''} onChange={e => setPolicy({ ...policy, reviewed_elsewhere: { services: lines(e.target.value) } })} /></label>
      {editable && <button className="button primary">Save policy</button>}
    </fieldset>
    <ErrorNotice error={action.error} />{action.notice && <p role="status">{action.notice}</p>}
    {editable && (confirmClear ? <div className="notice confirm-delete"><span>Remove this override for future analyses? Existing analysis snapshots remain unchanged.</span><button type="button" className="button danger" disabled={action.busy} onClick={() => { void action.run(async () => { await mutate(url, 'DELETE'); setConfirmClear(false); reload(); }); }}>Confirm remove override</button><button type="button" className="button secondary" onClick={() => setConfirmClear(false)}>Cancel</button></div> : <button type="button" className="button secondary" onClick={() => setConfirmClear(true)}>Remove policy override</button>)}
  </form>;
}
export function PolicyEditor({ organization, projectId, onChange }: { organization: Organization; projectId?: string; onChange?: () => void }) {
  const url = projectId ? `/api/projects/${encodeURIComponent(projectId)}/policy` : `/api/organizations/${encodeURIComponent(organization.id)}/policy`;
  const policy = useResource(url, policyResponseSchema);
  const entitled = projectId ? organization.usage.features.advanced_policy : organization.usage.features.organization_policy;
  const editable = canManage(organization.role) && entitled;
  return <section className="panel"><h2>{projectId ? 'Project' : 'Workspace'} policy</h2>
    <p>These rules decide what is blocked. Only owners and admins can change them. Rules of a project replace the rules of the workspace. Older results keep the rules they were made with.</p>
    {!entitled && <p className="notice">{projectId ? 'Your own rules for a project need the Starter, Team or Enterprise plan.' : 'Your own rules for a workspace need the Team or Enterprise plan.'} You can read the rules here, but not change them.</p>}
    {!canManage(organization.role) && <p className="notice">Your role can read these rules, but not change them.</p>}
    <ErrorNotice error={policy.error} retry={policy.reload} />{policy.loading && <Loading>Loading policy…</Loading>}
    {policy.data && <><p className="tag">Stored version {policy.data.version}{policy.data.effective ? ` · Effective: ${policy.data.effective.source} v${policy.data.effective.version}` : ''}</p>
      {!policy.data.policy && <p className="muted">{policy.data.effective?.rules ? 'No own rules are saved here. These are the rules of the workspace.' : editable ? 'No own rules are saved, so the built-in rules are used. The form shows a suggestion. Save it to use it.' : 'No own rules are saved, so the built-in rules are used. The form is an example of what can be set.'}</p>}
      {editable
        ? <PolicyForm key={`${url}-${policy.data.version}`} url={url} initial={policy.data.policy ?? policy.data.effective?.rules ?? explicitPolicy} editable reload={() => { policy.reload(); onChange?.(); }} />
        : <details><summary>{policy.data.policy || policy.data.effective?.rules ? 'View active rules' : 'View built-in rules'}</summary><PolicyForm key={`${url}-${policy.data.version}`} url={url} initial={policy.data.policy ?? policy.data.effective?.rules ?? explicitPolicy} editable={false} reload={() => { policy.reload(); onChange?.(); }} /></details>}
    </>}
  </section>;
}
