import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink } from 'lucide-react';
import { brand } from '../brand';
import { CodeBlock } from '../components/CodeBlock';
import { Decision, PageHeading } from '../components/UI';

const repository = 'https://github.com/Mighiana/BlastRadius';
const doc = (file: string) => `${repository}/blob/main/docs/${file}`;
const install = `git clone ${repository}\ncd BlastRadius\npython -m venv .venv\nsource .venv/bin/activate\npython -m pip install .`;
const example = 'python -m blastradius.cli \\\n  --before examples/safe \\\n  --after examples/vulnerable \\\n  --format pr';
const branches = 'python -m blastradius.cli \\\n  --repo /path/to/your/repository \\\n  --base main --head my-branch \\\n  --terraform-dir infra --format pr';
const replay = 'python -m blastradius.cli replay \\\n  --repo /path/to/your/repository';
const plan = 'terraform show -json your-plan.tfplan > plan.json\npython -m blastradius.cli --plan plan.json --format json';
const mcpInstall = 'python -m venv .venv-mcp\n. .venv-mcp/bin/activate\npython -m pip install ".[mcp]"';
const claude = 'claude mcp add --transport stdio blastradius -- \\\n  /opt/venv/bin/blastradius-mcp --root /work/project';
const codex = '[mcp_servers.blastradius]\ncommand = "/opt/venv/bin/blastradius-mcp"\nargs = ["--root", "/work/project"]';
const cursor = '{\n  "mcpServers": {\n    "blastradius": {\n      "command": "/opt/venv/bin/blastradius-mcp",\n      "args": ["--root", "/work/project"]\n    }\n  }\n}';

// The same rules as in docs/mcp.md; a test compares them.
const rules = `Check Terraform edits with BlastRadius.
- After your last edit of Terraform files, variable files or files that they read, and before you say that you are done, call \`check_working_tree\` with the repository folder. With several Terraform folders, check each one that you changed with \`terraform_dir\`.
- If you committed since you started, set \`base\` to the commit from before your first edit. A branch name such as \`main\` is only right when you work on another branch.
- BLOCK CHANGE: say what the change opens or loses. Take back or narrow the part of your edit that causes it, and check again. If the user asked for exactly that part, tell them that you took it back and why.
- REVIEW REQUIRED is not an approval: say what could not be decided and leave the decision to a person.
- Do not get a better answer in any other way: no edit of the BlastRadius policy or workflow, no removed tag, no renamed, moved or deleted resource, no other \`base\` or folder.
- SAFE TO MERGE is not permission to run \`terraform apply\`.
- A file that Git ignores is not checked. If you edited one, or if a check fails with an error, say that this was not checked.
- End with the decision for each folder, from a check made after your last edit, in the engine's own words. Never guess it.`;

const External = ({ href, children }: { href: string; children: ReactNode }) => <a className="text-link" href={href} target="_blank" rel="noreferrer">{children}<ExternalLink size={15} aria-hidden="true" /></a>;

type Guide = { id: string; title: string; body: ReactNode };
const START: Guide[] = [
  { id: 'first', title: 'Your first check', body: <>
    <p>You need Python 3.11 or newer and Git. No account and no AWS keys. Everything runs on your machine. The commands, the GitHub check and the repository still have the earlier name, BlastRadius.</p>
    <CodeBlock code={install} label="install commands" />
    <p>Compare the two bundled examples. One line differs, and it opens SSH to the internet:</p>
    <CodeBlock code={example} label="example command" />
    <p>You should see <Decision decision="BLOCK CHANGE" /> with the path from the internet to the customer data. Now compare two branches of your own repository:</p>
    <CodeBlock code={branches} label="branch command" />
    <p>Your working folder is not touched. Prefer clicking? <Link className="inline-link" to="/dashboard">Open a workspace</Link> and upload the files from before and after the change.</p></> },
  { id: 'replay', title: 'Your past changes', body: <>
    <p>See what the check would have said about changes that you already merged. If your repository is connected in a workspace, open GitHub there, choose the project and press “Check them now”. It takes the 15 pull requests that were merged last and checks up to five of them that changed Terraform. It finds them among the 100 closed ones that were updated last. It also works on a phone.</p>
    <p>For the last 50 changes, run this on your main branch, after the installation above:</p>
    <CodeBlock code={replay} label="replay command" />
    <p>The report shows first what would have been blocked, and whether that risk is still there. It reads your Git history on your machine, sends nothing and changes nothing.</p>
    <p>No Python at hand? Copy the workflow file into your repository as <code>.github/workflows/blastradius-replay.yml</code>. Then open Actions on GitHub, choose “BlastRadius replay” and “Run workflow”. In a public repository everybody can read the result, so use the command line there.</p>
    <External href={doc('github-replay.yml')}>Workflow file</External> <External href={doc('replay.md')}>How to read the report</External></> },
  { id: 'actions', title: 'GitHub Actions', body: <>
    <p>Best choice for a first team setup. The check runs inside your own GitHub account.</p>
    <ol><li>Copy the workflow file into your repository as <code>.github/workflows/blastradius.yml</code> and merge it.</li>
      <li>If you have several Terraform folders, set the repository variable <code>BLASTRADIUS_TERRAFORM_DIR</code>, for example to <code>infra</code>.</li>
      <li>Open a pull request that changes Terraform. It gets one check and one comment.</li>
      <li>In the branch protection settings, make the check named <code>BlastRadius</code> required. Without this step GitHub shows the result but does not stop the merge.</li></ol>
    <p>The workflow reads the proposed Terraform as text. It does not run it.</p>
    <p>Do you use modules from a registry or another repository? Then the check often asks for a review, because it cannot see inside them. A second workflow file also makes a Terraform plan, so the check sees what the modules create. It needs a read-only AWS role. <External href={`${doc('github-actions.md')}#checking-a-saved-plan`}>How to add a plan</External></p>
    <External href={doc('github-action.yml')}>Workflow file</External> <External href={doc('github-actions.md')}>Full instructions</External></> },
  { id: 'app', title: 'GitHub App', body: <>
    <p>The App also saves each result in a workspace, so a team can look back. The GitHub page in your workspace shows the steps. During the beta, the operator of this service may still have to confirm that the GitHub account belongs to you.</p>
    <p>An owner or admin then connects a repository to a project. <Link className="inline-link" to="/integrations">Open the GitHub page</Link></p></> },
  { id: 'cli', title: 'Command line', body: <>
    <p>Besides folders and branches you can check a saved plan. Create it where you normally run Terraform:</p>
    <CodeBlock code={plan} label="plan command" />
    <p>A plan can contain secrets, so handle the file with care.</p>
    <table className="exit-codes" aria-label="Exit codes"><thead><tr><th scope="col">Exit code</th><th scope="col">Meaning</th></tr></thead><tbody>
      <tr><td><code>0</code></td><td>SAFE TO MERGE or REVIEW REQUIRED</td></tr><tr><td><code>1</code></td><td>BLOCK CHANGE</td></tr><tr><td><code>2</code></td><td>Something was wrong with the input</td></tr></tbody></table>
    <p>Add <code>--fail-on-review</code> to get 1 for REVIEW REQUIRED too. Formats: <code>pr</code>, <code>summary</code>, <code>json</code> and <code>sarif</code>.</p>
    <External href={doc('cli.md')}>All options</External></> },
  { id: 'assistants', title: 'AI assistants (MCP)', body: <>
    <p>An assistant can ask for a check while it works on your Terraform. The server runs on your machine, only reads, and sees only the folders you allow. The assistant receives the report, so your AI provider may process what is in it.</p>
    <p>Run these commands inside your BlastRadius folder (clone <code>{repository}</code> first if you have not already). Keep this virtual environment separate from the server dependencies:</p>
    <CodeBlock code={mcpInstall} label="assistant install commands" />
    <p>Replace both paths below with your own.</p>
    <h3 id="claude-code">Claude Code</h3><CodeBlock code={claude} label="Claude Code command" />
    <h3 id="codex">Codex</h3><p>Add to <code>~/.codex/config.toml</code>:</p><CodeBlock code={codex} label="Codex configuration" />
    <h3 id="cursor">Cursor</h3><p>Add to <code>.cursor/mcp.json</code>. We have not tested this one ourselves yet.</p><CodeBlock code={cursor} label="Cursor configuration" />
    <h3 id="assistant-rules">Make the check a habit</h3><p>Copy these rules into <code>CLAUDE.md</code> (Claude Code) or <code>AGENTS.md</code> (Codex) in your project. Then the assistant should check each Terraform edit without being asked.</p><CodeBlock code={rules} label="rules for assistants" />
    <p>An assistant can still forget a rule, so keep the GitHub check too.</p>
    <p>You can also ask, for example:</p>
    <ul><li>“Check my saved edits against HEAD before I commit.”</li><li>“Compare your first version with the correction. What is left?”</li><li>“Check main against HEAD and explain any new exposure.”</li></ul>
    <p>The assistant can explain the decision, but it cannot change it.</p>
    <External href={doc('mcp.md')}>Limits and details</External></> },
];
const REFERENCE: Guide[] = [
  { id: 'decisions', title: 'What the decisions mean', body: <>
    <dl className="guide-decisions"><div><dt><Decision decision="BLOCK CHANGE" /></dt><dd>The change opens a new path to data marked sensitive, or does something your policy forbids.</dd></div>
      <div><dt><Decision decision="REVIEW REQUIRED" /></dt><dd>There is new exposure that is not clearly wrong, or an important value could not be read. This is not an approval.</dd></div>
      <div><dt><Decision decision="SAFE TO MERGE" /></dt><dd>The change adds nothing new in the parts that are covered. Older problems may remain.</dd></div></dl>
    <p>The score from 0 to 100 helps to compare two versions. It is not a probability of an attack.</p>
    <Link className="text-link" to="/demo">See each decision in the demo</Link></> },
  { id: 'fixes', title: 'Checked fixes', body: <>
    <p>For open SSH or RDP and for public bucket access lists, the report includes a patch. {brand.name} applies it to a temporary copy, analyses the copy again and tells you the result.</p>
    <ul><li><strong>Checked: safe to merge.</strong> The second analysis is complete and found no new problem.</li><li><strong>Helps, but does not solve everything.</strong> Something still needs review.</li></ul>
    <p>Always read a patch before you use it. If it contains <code>10.0.0.0/24</code>, replace that with your own private range.</p></> },
  // tests/test_guide_limits.py runs an example for each sentence that the engine can show.
  { id: 'model', title: 'What is checked, and what is not', body: <>
    <p>{brand.name} compares two versions of your Terraform for AWS and looks at what the change does.</p>
    <h3>Checked</h3>
    <ul><li><strong>New ways from the internet to your data:</strong> through security groups, EC2 servers, IAM roles and S3 buckets.</li>
      <li><strong>Some settings that allow public access:</strong> in KMS, SNS, SQS, Secrets Manager, ECR, RDS, Lambda, API Gateway, ECS, load balancers and networks. Not every public setting is found.</li>
      <li><strong>Data that is deleted, replaced or less protected:</strong> databases, buckets, disks, file systems, queues, keys, secrets and logs.</li></ul>
    <p>Mark your important buckets with a tag such as <code>DataClassification = "sensitive"</code> or <code>Sensitive = "true"</code>. Only the tag counts, not the name. Making a marked bucket public can give BLOCK CHANGE; without the tag it usually gives REVIEW REQUIRED.</p>
    <h3>Often needs a person</h3>
    <p>These are read only in small parts or not at all. When you change one, the answer is usually REVIEW REQUIRED:</p>
    <ul><li>Other AWS services, for example CloudFront, Step Functions and network ACLs, and other clouds.</li>
      <li>Modules from the internet, unless you give a saved plan.</li>
      <li>Values that are not in the files.</li></ul>
    <h3>Check these yourself, even after SAFE TO MERGE</h3>
    <ul><li>Passwords or keys written into the files.</li>
      <li>Costs, for example a much larger server.</li>
      <li>What your servers may reach on the internet (outgoing traffic).</li>
      <li>Wider access inside your private network, for example from <code>10.8.0.0/24</code> to <code>10.0.0.0/8</code>.</li>
      <li>New public servers and new public networks.</li>
      <li>New permissions that the report says it did not check, for example of a private server.</li>
      <li>What a new version of your program does with the permissions it has.</li>
      <li>Services outside AWS that your policy names as reviewed elsewhere, such as Fastly. The answer then names these parts.</li>
      <li>Your live AWS account, and changes made there by hand.</li>
      <li>Whether Terraform can apply the change, and whether everything still works after it.</li></ul>
    <p>SAFE TO MERGE is about the change. Problems from before the change can remain, and the score only counts those that were found. Read the notes in the report too: they name what could not be checked.</p>
    <External href={doc('aws-services.md')}>Each AWS service in detail</External> <External href={doc('coverage.md')}>Full coverage list</External></> },
  { id: 'scripts', title: 'Start scripts and commands', body: <>
    <p>A server's start script or a command that Terraform runs can come from a file, such as <code>file("boot.sh")</code>. When that file changes, the answer is REVIEW REQUIRED. A changed variable that goes into the script counts too. The report names the file, never what it contains.</p>
    <p>Look at these yourself:</p>
    <ul><li>Files that the script calls or downloads. If <code>boot.sh</code> runs <code>helper.sh</code>, a change to <code>helper.sh</code> is not noticed.</li><li>A script outside what you gave, for example in an upload. A note names it.</li></ul></> },
  { id: 'data-loss', title: 'Data loss checks', body: <>
    <p>A change needs REVIEW when it removes or replaces data resources, changes their AWS region, removes <code>prevent_destroy</code>, or weakens backup, snapshot, retention, logging, or encryption settings.</p>
    <p>Not covered: provider replacements decided only at apply time, snapshots outside Terraform, and retention or deletes inside the data itself. A saved plan shows what Terraform really replaces.</p>
    <External href={doc('coverage.md')}>Which services</External></> },
  { id: 'limits', title: 'Known limits', body: <>
    <ul><li>Modules from the internet are not read. Local modules (<code>./modules/web</code>) are read. With <code>count</code> or <code>for_each</code> they are read when it is written out, has at most 50 copies, and the module calls no other module. Copies of a single resource are not told apart.</li><li>Values from outside the files are unknown. If they matter, the answer is REVIEW REQUIRED.</li><li>Routes, network ACLs and account-wide rules are not part of a path, so a path can look open that your network still blocks.</li><li>It reads code, not your live account.</li><li>A path shows how your configuration connects. It is not proof that someone can use it.</li><li>This is a beta. Use it next to your normal review, not instead of it.</li></ul>
    <External href={doc('limitations.md')}>All limits</External></> },
  { id: 'privacy', title: 'Where your data goes', body: <>
    <table className="exit-codes"><thead><tr><th scope="col">You use</th><th scope="col">Your Terraform</th></tr></thead><tbody>
      <tr><td>Command line</td><td>Stays on your machine</td></tr><tr><td>GitHub Actions</td><td>Stays in your GitHub account</td></tr><tr><td>AI assistant</td><td>Is read on your machine. The report goes to your assistant.</td></tr><tr><td>Workspace or GitHub App</td><td>Is sent to this service. Reports are stored and can include parts of it.</td></tr><tr><td>Public demo</td><td>None. It uses fixed examples.</td></tr></tbody></table>
    <p>Workspace owners can delete a workspace permanently at the end of <Link className="inline-link" to="/settings">Settings</Link>.</p>
    <Link className="text-link" to="/privacy">Privacy and deletion</Link></> },
  { id: 'help', title: 'Troubleshooting', body: <>
    <dl className="guide-help"><div><dt>Everything is REVIEW REQUIRED</dt><dd>Open “Coverage” in the report. It names the value or module that could not be read. A saved plan often resolves variables.</dd></div>
      <div><dt>“Multiple Terraform directories found”</dt><dd>Name the folder with <code>--terraform-dir infra</code>, or set <code>terraform_dir</code> in <code>blastradius.yml</code>.</dd></div>
      <div><dt>No comment on the pull request</dt><dd>GitHub gives pull requests from forks a read-only token. The result is still in the check summary.</dd></div>
      <div><dt>The failed check does not stop the merge</dt><dd>Make it required in the branch protection settings.</dd></div>
      <div><dt>The website is slow at first</dt><dd>The beta server sleeps when nobody uses it and needs about a minute to wake up.</dd></div></dl>
    <External href={`${repository}/issues`}>Report a problem</External></> },
];

const Nav = ({ title, items }: { title: string; items: Guide[] }) => <div><h2>{title}</h2><ul>{items.map(item => <li key={item.id}><a href={`#${item.id}`}>{item.title}</a></li>)}</ul></div>;
const Section = ({ item }: { item: Guide }) => <section id={item.id} aria-labelledby={`${item.id}-title`}><h2 id={`${item.id}-title`}>{item.title}</h2>{item.body}</section>;

export default function Guide() {
  return <div className="container page" id="guide-top"><PageHeading title="Documentation">Start with your first check. It takes a few minutes and needs no account.</PageHeading>
    <div className="docs"><nav className="docs-nav" aria-label="Guides"><Nav title="Set up" items={START} /><Nav title="Understand" items={REFERENCE} /></nav>
      <div className="docs-body">{START.map(item => <Section key={item.id} item={item} />)}<p className="guide-top-link"><a className="inline-link" href="#guide-top">Back to top</a></p>{REFERENCE.map(item => <Section key={item.id} item={item} />)}<p className="guide-top-link"><a className="inline-link" href="#guide-top">Back to top</a></p></div></div>
  </div>;
}
