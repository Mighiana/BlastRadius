"""Local modules are read as if their files stood in the root folder."""

import json
import re
import textwrap
from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.local_modules import ABOVE
from blastradius.security.decision import Decision, decide

ROOT = Path(__file__).resolve().parent.parent
FLAT = (ROOT / "examples/safe/main.tf").read_text(encoding="utf-8")


def write(folder, files):
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return folder


def read(tmp_path, files, name="before"):
    return analyze(build_graph(parse_directory(write(tmp_path / name, files))), name)


def check(tmp_path, before, after):
    diff = compare(read(tmp_path, before, "before"), read(tmp_path, after, "after"))
    return diff, decide(diff)


def gaps(result):
    return [(d.code, d.message) for d in result.diagnostics if d.blocks_analysis]


def blocks_of(text):
    """The top-level blocks of the example by their header."""
    starts = [m.start() for m in re.finditer(r"^(?:resource|provider)", text, re.MULTILINE)]
    parts = [re.split(r"^#", text[start:end], maxsplit=1, flags=re.MULTILINE)[0]
             for start, end in zip(starts, [*starts[1:], len(text)])]
    return {part.partition("{")[0].strip(): part.rstrip() + "\n" for part in parts}


def as_modules(cidr):
    """The example project, split over three modules that pass values to one another."""
    block = blocks_of(FLAT)
    network = block['resource "aws_security_group" "web"']
    old = re.search(r'from_port\s*=\s*22.*?cidr_blocks\s*=\s*(\[[^\]]*\])', network, re.DOTALL)[1]
    network = network.replace(old, "var.ssh_ranges", 1)
    server = "".join(text for header, text in block.items() if "aws_instance" in header or "aws_iam" in header)
    server = server.replace("aws_security_group.web.id", "var.group_id")
    server = re.sub(r"aws_s3_bucket\.customer_data\.arn", "var.bucket_arn", server)
    data = "".join(text for header, text in block.items() if "aws_s3" in header)
    return {
        "main.tf": f"""
            module "network" {{
              source     = "./modules/network"
              ssh_ranges = {cidr}
            }}
            module "server" {{
              source     = "./modules/server"
              group_id   = module.network.group_id
              bucket_arn = module.data.arn
            }}
            module "data" {{
              source = "./modules/data"
            }}
        """,
        "modules/network/main.tf": network + 'variable "ssh_ranges" {\n  type = list(string)\n}\n'
                                   'output "group_id" {\n  value = aws_security_group.web.id\n}\n',
        "modules/server/main.tf": server + 'variable "group_id" {}\nvariable "bucket_arn" {}\n',
        "modules/data/main.tf": data + 'output "arn" {\n  value = aws_s3_bucket.customer_data.arn\n}\n',
    }


def test_the_example_split_into_modules_gives_the_same_answers(tmp_path):
    flat = (ROOT / "examples/vulnerable/main.tf").read_text(encoding="utf-8")
    plain, plain_decision = check(tmp_path / "flat", {"main.tf": FLAT}, {"main.tf": flat})
    diff, decision = check(tmp_path / "split", as_modules('["10.0.0.0/8"]'), as_modules('["0.0.0.0/0"]'))
    assert gaps(diff.before) == gaps(diff.after) == []
    assert decision.decision is plain_decision.decision is Decision.BLOCK
    assert (diff.before.score, diff.after.score) == (plain.before.score, plain.after.score)
    assert [path.nodes for path in diff.new_critical_paths] == [[
        "INTERNET", "module.network.aws_security_group.web", "module.server.aws_instance.web_server",
        "module.server.aws_iam_role.app", "module.data.aws_s3_bucket.customer_data",
        "sensitive_data.module.data.aws_s3_bucket.customer_data"]]
    edge = diff.new_critical_paths[0].edges[0]
    assert edge.terraform_resource == "module.network.aws_security_group.web"
    assert edge.source_file == "modules/network/main.tf"


def test_the_same_modules_without_a_risky_change_are_safe(tmp_path):
    before = as_modules('["10.0.0.0/8"]')
    diff, decision = check(tmp_path, before, as_modules('["10.1.0.0/16"]'))
    assert decision.decision is Decision.SAFE and diff.complete


# --- values, names and references ------------------------------------------

GROUP = """
    variable "ranges" { default = ["10.0.0.0/8"] }
    variable "port" { default = 22 }
    variable "name" { default = "web" }
    resource "aws_security_group" "g" {
      name = "${var.name}-sg"
      ingress {
        from_port   = var.port
        to_port     = var.port
        protocol    = "tcp"
        cidr_blocks = var.ranges
      }
    }
    output "id" { value = aws_security_group.g.id }
"""


def attributes(tmp_path, files, address):
    config = parse_directory(write(tmp_path / "read", files))
    short = {real: name for name, real in config.aliases.items()}.get(address, address)
    found = next(r for r in [*config.resources, *config.exposure_resources] if r.address == short)
    return found.attributes, config


def test_inputs_defaults_and_text_are_put_in_place(tmp_path):
    files = {"main.tf": """
        variable "office" { default = "192.0.2.0/24" }
        module "a" {
          source = "./m"
          ranges = [var.office]
          name   = "blue"
        }
        module "b" { source = "./m/" }
    """, "m/main.tf": GROUP}
    a, config = attributes(tmp_path, files, "module.a.aws_security_group.g")
    assert a["name"] == "blue-sg" and a["ingress"][0]["cidr_blocks"] == ["192.0.2.0/24"]
    assert a["ingress"][0]["from_port"] == 22
    b, _ = attributes(tmp_path, files, "module.b.aws_security_group.g")
    assert b["ingress"][0]["cidr_blocks"] == ["10.0.0.0/8"]
    # The default of the root variable can be overridden, the default of a module cannot.
    assert [(d.code, d.resource) for d in config.diagnostics if d.blocks_analysis] == [
        ("VARIABLE_DEFAULT_ASSUMED", "module.a.aws_security_group.g")]


@pytest.mark.parametrize(("given", "used", "result"), [
    ('{ port = 22, open = ["0.0.0.0/0"] }', "var.x.open", ["0.0.0.0/0"]),
    ('["10.0.0.0/8", "0.0.0.0/0"]', "[var.x[1]]", ["0.0.0.0/0"]),
    ('"0.0.0.0/0"', "[var.x]", ["0.0.0.0/0"]),
    ('"0.0.0.0"', '["${var.x}/0"]', ["0.0.0.0/0"]),
    ("0", '["0.0.0.0/${var.x}"]', ["0.0.0.0/0"]),
    ('"$${var.x}"', '["$${var.x}/${var.x}"]', ["$${var.x}/$${var.x}"]),
    ('"a-${aws_vpc.v.id}"', '["${var.x}-b"]', ["a-${aws_vpc.v.id}-b"]),
    ('"{y}"', '["$${var.x}", "a$${"$"}${var.x}"]', ["$${var.x}", "a$${\"$\"}{y}"]),
])
def test_how_an_input_is_used(tmp_path, given, used, result):
    files = {"main.tf": f'module "a" {{\n  source = "./m"\n  x = {given}\n}}\n',
             "m/main.tf": f"""
                variable "x" {{}}
                resource "aws_security_group" "g" {{
                  description = "var.x and module.a.b stay text"
                  ingress {{
                    from_port = 22
                    to_port = 22
                    protocol = "tcp"
                    cidr_blocks = {used}
                  }}
                }}
             """}
    found, _ = attributes(tmp_path, files, "module.a.aws_security_group.g")
    assert found["ingress"][0]["cidr_blocks"] == result
    assert found["description"] == "var.x and module.a.b stay text"


def test_null_means_not_set(tmp_path):
    files = {"main.tf": """
        module "a" {
          source = "./m"
          profile = null
          kept = null
        }
    """, "m/main.tf": """
        variable "profile" {}
        variable "kept" {
          default  = "t3.micro"
          nullable = false
        }
        resource "aws_instance" "i" {
          iam_instance_profile = var.profile
          instance_type = var.kept
        }
    """}
    found, config = attributes(tmp_path, files, "module.a.aws_instance.i")
    assert "iam_instance_profile" not in found and found["instance_type"] == "t3.micro"
    assert not [d for d in config.diagnostics if d.blocks_analysis]


def test_names_in_a_module_never_mean_something_in_the_root_folder(tmp_path):
    """Terraform refuses such a module, so nothing may be read into it."""
    files = {"main.tf": """
        resource "aws_iam_role" "app" { assume_role_policy = "{}" }
        module "a" { source = "./m" }
    """, "m/main.tf": """
        resource "aws_iam_instance_profile" "p" { role = aws_iam_role.app.name }
        resource "aws_instance" "i" { iam_instance_profile = local.app }
    """}
    found, config = attributes(tmp_path, files, "module.a.aws_iam_instance_profile.p")
    assert not found["role"].startswith("aws_iam_role.app")
    assert ("UNRESOLVED_REFERENCE", "module.a.aws_iam_instance_profile.p") in [
        (d.code, d.resource) for d in config.diagnostics]


def test_nested_modules_above_and_below(tmp_path):
    files = {
        "main.tf": 'module "a" {\n  source = "../../modules/outer"\n  cidr = "0.0.0.0/0"\n}\n'
                   'resource "aws_instance" "i" {\n  vpc_security_group_ids = [module.a.id]\n}\n',
        f"{ABOVE}/2/modules/outer/main.tf": 'variable "cidr" {}\nmodule "inner" {\n  source = "../inner"\n  ranges = [var.cidr]\n}\n'
                                            'output "id" {\n  value = module.inner.id\n}\n',
        f"{ABOVE}/2/modules/inner/main.tf": GROUP,
    }
    result = read(tmp_path, files)
    assert gaps(result) == []
    assert result.graph.has_edge("INTERNET", "module.a.module.inner.aws_security_group.g")
    assert result.graph.has_edge("module.a.module.inner.aws_security_group.g", "aws_instance.i")
    edge = result.graph.edges["INTERNET", "module.a.module.inner.aws_security_group.g"]["edge"]
    assert edge.source_file == "../../modules/inner/main.tf"


# --- calls that are not replaced ---------------------------------------------

@pytest.mark.parametrize(("call", "module", "reason"), [
    ("count = var.n", GROUP, "it uses count or for_each"),
    ('for_each = var.names', GROUP, "it uses count or for_each"),
    ("typo = 1", GROUP, "it has no variable typo"),
    ("", 'variable "x" {}', "its variable x is not set"),
    ("", 'variable "x" { default = 1 }\nvariable "x" { default = 2 }', "its variable x is defined more than once"),
    ("", 'module "again" { source = "./" }', "it calls itself"),
])
def test_a_call_that_cannot_be_replaced_stays_unread(tmp_path, call, module, reason):
    files = {"main.tf": f'module "a" {{\n  source = "./m"\n  {call}\n}}\n', "m/main.tf": module}
    result = read(tmp_path, files)
    assert any(code == "UNEXPANDED_MODULE" and reason in message for code, message in gaps(result)), gaps(result)


@pytest.mark.parametrize(("extra", "reason"), [
    ({}, "its folder is not part of this input"),
    ({"m/README.md": "x"}, "its folder has no .tf files"),
    ({"m/main.tf": GROUP, "m/more.tf.json": "{}"}, "it has .tf.json files"),
    ({"m/main.tf": GROUP, "m/override.tf": GROUP.replace("22", "443")}, "it has an override file"),
])
def test_a_folder_that_cannot_be_read_in_full_stays_unread(tmp_path, extra, reason):
    result = read(tmp_path, {"main.tf": 'module "a" {\n  source = "./m"\n}\n', **extra})
    assert gaps(result) == [("UNEXPANDED_MODULE", f"The content of module.a was not read: {reason}.")]


@pytest.mark.parametrize("use", ["module.a", "module.a[0].id", "module.a.missing", "values(module.a)"])
def test_a_module_that_is_used_as_a_whole_stays_unread_and_others_are_read(tmp_path, use):
    files = {"main.tf": f"""
        module "a" {{ source = "./m" }}
        module "b" {{ source = "./m" }}
        output "x" {{ value = {use} }}
    """, "m/main.tf": GROUP}
    config = parse_directory(write(tmp_path, files))
    assert set(config.inventory) == {"module.a", "module.b.aws_security_group.g"}
    assert not config.complete


def test_modules_that_depend_on_one_another_in_a_circle_stay_unread(tmp_path):
    files = {"main.tf": """
        module "a" {
          source = "./m"
          name   = module.b.name
        }
        module "b" {
          source = "./m"
          name   = module.a.name
        }
    """, "m/main.tf": GROUP + '\noutput "name" { value = var.name }\n'}
    assert not parse_directory(write(tmp_path, files)).complete


def test_nothing_outside_the_folder_is_read(tmp_path):
    write(tmp_path / "secret", {"main.tf": GROUP})
    root = write(tmp_path / "root", {"main.tf": 'module "a" { source = "../secret" }\nmodule "b" { source = "./link" }\n'})
    (root / "link").symlink_to(tmp_path / "secret")
    config = parse_directory(root)
    assert set(config.inventory) == {"module.a", "module.b"} and not config.complete


def test_many_nested_calls_stop_at_a_limit(tmp_path):
    files = {"main.tf": "".join(f'module "a{i}" {{ source = "./m0" }}\n' for i in range(5))}
    for depth in range(8):
        files[f"m{depth}/main.tf"] = "".join(f'module "a{i}" {{ source = "../m{depth + 1}" }}\n' for i in range(5))
    files["m8/main.tf"] = GROUP
    config = parse_directory(write(tmp_path, files))
    assert not config.complete
    assert any("too many module calls" in d.message for d in config.diagnostics)


# --- changes -----------------------------------------------------------------

SERVER = """
    variable "tags" { default = {} }
    resource "aws_security_group" "g" { name = "g" }
    resource "aws_ecs_service" "s" { name = "s" }
    resource "aws_instance" "i" {
      vpc_security_group_ids = [aws_security_group.g.id]
      tags = var.tags
    }
"""


@pytest.mark.parametrize(("before", "after", "module", "decision"), [
    ('tags = { Name = "a" }', 'tags = { Name = "b" }', SERVER, Decision.SAFE),   # the gap is an old one
    ('tags = { Name = "a" }', 'tags = { Name = "a" }', SERVER.replace('name = "s"', 'name = "t"'), Decision.REVIEW),
    ("", "", SERVER.replace('name = "g"', 'ingress {\n from_port = 22\n to_port = 22\n protocol = "tcp"\n'
                            ' cidr_blocks = ["0.0.0.0/0"]\n }'), Decision.REVIEW),
])
def test_a_change_inside_a_module_is_seen(tmp_path, before, after, module, decision):
    def files(call, text):
        return {"main.tf": f'module "a" {{\n  source = "./m"\n  {call}\n}}\n', "m/main.tf": text}
    diff, result = check(tmp_path, files(before, SERVER), files(after, module))
    assert result.decision is decision, result.headline


@pytest.mark.parametrize("change", [
    ('terraform { required_version = ">= 1.5" }', 'terraform { experiments = [x] }'),
    ('resource "aws_iam_user" "u" { name = "a" }', 'resource "aws_iam_user" "u" { name = "b" }'),
    ('provider "aws" { region = "eu-west-1" }', 'provider "aws" { region = "us-east-1" }'),
])
def test_other_settings_of_a_module_are_not_lost(tmp_path, change):
    """With an old gap in the project, only a change that is understood in full may be SAFE."""
    tags = [('tags = { Name = "a" }', 'tags = { Name = "a" }')[side] for side in (0, 1)]
    sides = [{"main.tf": f'module "a" {{\n  source = "./m"\n  {tags[side]}\n}}\n', "m/main.tf": SERVER + change[side]}
             for side in (0, 1)]
    _, result = check(tmp_path, *sides)
    assert result.decision is Decision.REVIEW


def test_moving_a_server_into_a_module_with_a_moved_block(tmp_path):
    flat = 'resource "aws_security_group" "g" {\n  name = "g"\n}\n'
    split = {"main.tf": 'module "a" { source = "./m" }\nmoved {\n  from = aws_security_group.g\n  to = module.a.aws_security_group.g\n}\n',
             "m/main.tf": flat}
    diff, result = check(tmp_path, {"main.tf": flat}, split)
    assert diff.after.graph.graph["moved"] == {"aws_security_group.g": "module.a.aws_security_group.g"}
    assert result.decision is Decision.SAFE


# --- the same code, flat and in a module -------------------------------------

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PAIRS = [("safe", "vulnerable"), ("vulnerable", "safe"), ("customer/before", "customer/after"), ("customer/before", "customer/review"),
         *((f"scenarios/{path.name}/before", f"scenarios/{path.name}/after") for path in sorted((EXAMPLES / "scenarios").iterdir())
           if path.name != "unknown_range")]   # its variable has no value


@pytest.mark.parametrize(("before", "after"), PAIRS, ids=lambda name: name.replace("/", "-"))
def test_an_example_in_a_module_gets_the_same_answer(tmp_path, before, after):
    texts = [(EXAMPLES / name / "main.tf").read_text("utf-8") for name in (before, after)]
    flat, decision = check(tmp_path / "flat", *({"main.tf": text} for text in texts))
    split, answer = check(tmp_path / "split", *({"main.tf": 'module "m" { source = "./m" }', "m/main.tf": text} for text in texts))

    def summary(diff):
        return json.loads(json.dumps(
            [diff.before.score, diff.after.score, [p.nodes for p in diff.new_attack_paths], diff.newly_exposed,
             sorted((f.kind, f.resource, f.severity.name) for f in diff.new_findings),
             sorted((d.code, d.message, d.resource) for d in diff.after.diagnostics if d.blocks_analysis)]
        ).replace("sensitive_data.module.m.aws_s3_bucket.", "sensitive_data.").replace("module.m.", ""))

    assert decision.decision is answer.decision
    assert summary(flat) == summary(split)


ROLE = """
    resource "aws_iam_role" "r" {
      name = "r"
      assume_role_policy = "{}"
    }
"""


def test_the_account_of_a_module_is_compared(tmp_path):
    """A module can bring its own provider, or get another one from its call."""
    own = 'provider "aws" {\n  %s\n}\n' + ROLE
    diff, result = check(tmp_path / "own", {"main.tf": 'module "a" { source = "./m" }', "m/main.tf": own % ""},
                         {"main.tf": 'module "a" { source = "./m" }', "m/main.tf": own % 'profile = "other"'})
    assert result.decision is Decision.REVIEW
    assert [f.resource for f in diff.new_findings] == ["module.a.provider.aws"]

    main = 'provider "aws" {}\nprovider "aws" {\n  alias = "b"\n  profile = "b"\n}\nmodule "a" {\n  source = "./m"\n  %s\n}\n'
    for number, given in enumerate(("", "providers = { aws = aws }")):
        found, _ = attributes(tmp_path / str(number), {"main.tf": main % given, "m/main.tf": ROLE}, "module.a.aws_iam_role.r")
        assert "provider" not in found
    found, _ = attributes(tmp_path / "b", {"main.tf": main % "providers = { aws = aws.b }", "m/main.tf": ROLE}, "module.a.aws_iam_role.r")
    assert found["provider"] == "aws.b"


def test_a_provider_that_a_module_does_not_get_is_reported(tmp_path):
    files = {"main.tf": 'module "a" { source = "./m" }', "m/main.tf": ROLE.replace('name = "r"', 'provider = aws.b')}
    assert gaps(read(tmp_path, files)) == [
        ("UNEXPANDED_MODULE", "The content of module.a was not read: its provider aws.b is not set.")]


def test_a_renamed_bucket_in_a_module_is_the_same_bucket(tmp_path):
    old = (EXAMPLES / "vulnerable" / "main.tf").read_text("utf-8")
    new = (old.replace("aws_s3_bucket.customer_data.", "aws_s3_bucket.now.")
           .replace('"aws_s3_bucket" "customer_data"', '"aws_s3_bucket" "now"')
           + "moved {\n  from = aws_s3_bucket.customer_data\n  to = aws_s3_bucket.now\n}\n")
    _, result = check(tmp_path, *({"main.tf": 'module "m" { source = "./m" }', "m/main.tf": text} for text in (old, new)))
    assert result.decision is Decision.SAFE, result.headline


def test_a_module_that_is_too_large_does_not_stop_the_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr("blastradius.parser.terraform_parser.MAX_FILES", 3)
    files = {"main.tf": 'module "a" { source = "./a" }\nmodule "b" { source = "./b" }\n',
             "a/main.tf": GROUP, "b/main.tf": GROUP, "b/x.tf": "", "b/y.tf": ""}
    config = parse_directory(write(tmp_path, files))
    assert set(config.inventory) == {"module.a.aws_security_group.g", "module.b"}
    assert any("it is too large, or the project has too many files" in d.message for d in config.diagnostics)


def test_a_large_module_that_is_called_often_is_not_put_together(tmp_path, monkeypatch):
    monkeypatch.setattr("blastradius.parser.local_modules.MAX_INPUT_BYTES", 5 * len(GROUP))
    files = {"main.tf": "".join(f'module "a{i}" {{ source = "./m" }}\n' for i in range(20)), "m/main.tf": GROUP}
    config = parse_directory(write(tmp_path, files))
    assert not config.complete and len(config.inventory) == 20
    assert all(d.message.endswith("the modules are too large when they are put together.") for d in config.diagnostics)


def test_many_resources_or_many_unclear_calls_do_not_stop_the_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr("blastradius.parser.local_modules.MAX_RESOURCES", 10)
    calls = "".join(f'module "a{i}" {{ source = "./m" }}\n' for i in range(20))
    config = parse_directory(write(tmp_path / "many", {"main.tf": calls, "m/main.tf": GROUP}))
    assert not config.complete and "too many resources" in config.diagnostics[0].message
    monkeypatch.undo()
    whole = "".join(f'output "o{i}" {{ value = module.a{i} }}\n' for i in range(40))
    calls = "".join(f'module "a{i}" {{ source = "./m" }}\n' for i in range(41))
    config = parse_directory(write(tmp_path / "unclear", {"main.tf": calls + whole, "m/main.tf": GROUP}))
    assert not config.complete and set(config.inventory) == {f"module.a{i}" for i in range(41)}


def test_a_name_made_of_other_names_is_one_text(tmp_path):
    files = {"main.tf": 'variable "env" { default = "prod" }\nmodule "a" {\n  source = "./m"\n  name = "shop-${var.env}"\n}\n',
             "m/main.tf": 'variable "name" {}\nresource "aws_s3_bucket" "b" {\n  bucket = "${var.name}-orders"\n}\n'}
    found, config = attributes(tmp_path, files, "module.a.aws_s3_bucket.b")
    assert found["bucket"] == "shop-prod-orders"
    assert {d.code for d in config.diagnostics} == {"VARIABLE_DEFAULT_ASSUMED"}


def test_an_escape_is_not_moved_from_quotes_into_a_heredoc(tmp_path):
    files = {"main.tf": 'module "a" {\n  source = "./m"\n  x = "a\\"b"\n}\n',
             "m/main.tf": 'variable "x" {}\nresource "aws_iam_role" "r" {\n  description = <<EOT\n${var.x}\nEOT\n  path = "${var.x}/"\n}\n'}
    found, _ = attributes(tmp_path, files, "module.a.aws_iam_role.r")
    assert '${"a\\"b"}' in found["description"] and found["path"] == 'a\\"b/'


@pytest.mark.parametrize("name", ["key", "value", "open"])
@pytest.mark.parametrize("beside", [True, False])
def test_a_resource_of_a_module_is_never_the_one_with_the_same_name_in_the_root(tmp_path, name, beside):
    """`.key` and `.value` also belong to dynamic blocks, but here they are names of resources."""
    module = f"""
resource "aws_security_group" "{name}" {{
  ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
resource "aws_security_group" "internal" {{}}
resource "aws_instance" "db" {{
  ami                    = "ami-1"
  vpc_security_group_ids = [aws_security_group.%s.id]
}}
"""
    root = 'module "app" {\n  source = "./app"\n}\n' + (f'resource "aws_security_group" "{name}" {{}}\n' if beside else "")
    diff, decision = check(tmp_path, *({"main.tf": root, "app/main.tf": module % used} for used in ("internal", name)))
    assert not gaps(diff.after) and decision.decision is Decision.REVIEW
    assert "module.app.aws_instance.db" in diff.newly_exposed


@pytest.mark.parametrize("loop", ["sg_rule", "rule", "aws_rule"])
def test_a_loop_variable_is_not_a_resource(tmp_path, loop):
    module = ('variable "rules" {}\nresource "aws_sns_topic" "t" {\n'
              f'  name = join(",", [for {loop} in var.rules : {loop}.cidr])\n}}\n')
    found, _ = attributes(tmp_path, {
        "main.tf": 'module "app" {\n  source = "./app"\n  rules = [{ cidr = "10.0.0.0/8" }]\n}\n', "app/main.tf": module},
        "module.app.aws_sns_topic.t")
    assert (f": {loop}.cidr" in found["name"]) is (loop != "aws_rule")


@pytest.mark.parametrize("before, after, tags, now, safe", [
    # A declared key with a meaning, a default inside the type, and a key that the type drops.
    ("object({ Team = string, Sensitive = string })", None, '{ Team = "a", Sensitive = "false" }', '{ Team = "a", Sensitive = "true" }', False),
    ('object({ Team = string, Sensitive = optional(string, "false") })',
     'object({ Team = string, Sensitive = optional(string, "true") })', '{ Team = "a" }', '{ Team = "a" }', False),
    ("object({ Team = string })", "object({ Team = string, Sensitive = optional(string) })",
     '{ Team = "a", Sensitive = "true" }', '{ Team = "a", Sensitive = "true" }', False),
    ("object({ Team = string, Sensitive = string })", None, '{ Team = "a", Sensitive = "false" }', '{ Team = "b", Sensitive = "false" }', True),
])
def test_a_tag_input_with_a_declared_shape(tmp_path, before, after, tags, now, safe):
    def files(kind, value):
        return {"main.tf": f'module "m" {{\n  source = "./m"\n  tags   = {value}\n}}\n', "m/main.tf": (
            f'variable "tags" {{\n  type = {kind}\n}}\nresource "aws_s3_bucket" "logs" {{\n  acl  = "public-read"\n  tags = var.tags\n}}\n')}
    _, result = check(tmp_path, files(before, tags), files(after or before, now))
    assert (result.decision is Decision.SAFE) is safe


def repeated_network(cidr):
    files = as_modules("each.value")
    files["main.tf"] = files["main.tf"].replace('module "network" {', f'''module "network" {{
              for_each = {{ checkout = ["{cidr}"], other = ["10.0.0.0/8"] }}''').replace(
        "module.network.group_id", 'module.network["checkout"].group_id')
    return files


def test_one_instance_opens_ssh(tmp_path):
    from blastradius.sarif import build_sarif

    diff, decision = check(tmp_path, repeated_network("10.0.0.0/8"), repeated_network("0.0.0.0/0"))
    assert decision.decision is Decision.BLOCK
    group = 'module.network["checkout"].aws_security_group.web'
    assert [path.nodes[1] for path in diff.new_critical_paths] == [group]
    assert not diff.after.graph.has_edge("INTERNET", 'module.network["other"].aws_security_group.web')
    report = json.dumps(build_sarif(diff, decision))
    assert json.dumps(group)[1:-1] in report and ".m_" not in report


@pytest.mark.parametrize("key", ["a.b", "a/b", 'a"b', "$5", "a].b"])
def test_literal_index_and_two_calls(tmp_path, key):
    quoted = json.dumps(key)
    files = {"main.tf": f'''
        module "a" {{
          source = "./m"
          for_each = toset([{quoted}])
          name = "app-${{each.key}}"
        }}
        module "b" {{
          source = "./m"
          count = 2
          name = "b-${{count.index}}"
        }}
        resource "aws_instance" "web" {{
          vpc_security_group_ids = [module.a[{quoted}].id, module.b[1].id]
        }}
    ''', "m/main.tf": GROUP}
    result = read(tmp_path, files)
    assert not gaps(result)
    assert set(result.graph.predecessors("aws_instance.web")) == {
        f"module.a[{quoted}].aws_security_group.g", "module.b[1].aws_security_group.g"}
    assert "module.b[0].aws_security_group.g" in result.graph
    attrs, _ = attributes(tmp_path, files, "module.b[1].aws_security_group.g")
    assert "b-1-sg" in str(attrs["name"])


def test_local_map_and_harmless_edit(tmp_path):
    files = {"main.tf": '''
        locals { apps = { blue = { name = "checkout" } } }
        module "a" {
          source = "./m"
          for_each = local.apps
          name = each.value.name
        }
    ''', "m/main.tf": GROUP}
    attrs, _ = attributes(tmp_path, files, 'module.a["blue"].aws_security_group.g')
    assert "checkout-sg" in str(attrs["name"])
    after = {**files, "m/main.tf": GROUP.replace("ingress {", 'tags = { Team = "ops" }\n      ingress {')}
    assert check(tmp_path, files, after)[1].decision is Decision.SAFE


def databases(setting, extra=""):
    return {"main.tf": 'module "db" {\n source = "./m"\n ' + setting + '\n}\n' + extra,
            "m/main.tf": 'resource "aws_db_instance" "main" { publicly_accessible = false }'}


@pytest.mark.parametrize("before, after", [
    ('for_each = toset(["a", "b"])', 'for_each = toset(["a"])'),
    ("count = 1", 'for_each = toset(["a"])'),
    ("", 'for_each = toset(["a"])'),
    ("count = 2", "count = 0"),
])
def test_database_instance_loss(tmp_path, before, after):
    diff, decision = check(tmp_path, databases(before), databases(after))
    assert decision.decision is Decision.REVIEW
    assert "aws_db_instance.main" in str(diff.new_findings)


@pytest.mark.parametrize("setting, extra, reason", [
    ("count = 51", "", "50"),
    ("for_each = var.apps", 'variable "apps" { default = toset(["a"]) }', "not known"),
    ("count = 1", "output \"x\" { value = module.db[*].name }", "whole"),
    ("for_each = {a = 1}", "output \"x\" { value = values(module.db) }", "whole"),
])
def test_unknown_instances_stay_unread(tmp_path, setting, extra, reason):
    files = databases(setting, extra)
    diff, decision = check(tmp_path, files, {**files, "m/main.tf": files["m/main.tf"].replace("false", "true")})
    assert decision.decision is Decision.REVIEW
    assert any(code == "UNEXPANDED_MODULE" and reason in text for code, text in gaps(diff.after))


@pytest.mark.parametrize("suffix", ["", ".aws_db_instance.main"])
def test_moved_database_instance(tmp_path, suffix):
    move = f'moved {{\n from = module.db[0]{suffix}\n to = module.db["a"]{suffix}\n}}'
    before = databases("count = local.n", "locals { n = 1 }")
    after = databases('for_each = { a = true }', move)
    assert check(tmp_path, before, after)[1].decision is Decision.SAFE


@pytest.mark.parametrize("before, after, move, expected", [
    ("old:count = 2", "new:count = 2", "module.old module.new", Decision.SAFE),
    ("old:count = 2", "new:count = 1", "module.old module.new", Decision.REVIEW),
    ('old:for_each = toset(["a", "b"])', 'new:for_each = toset(["a", "b"])', "module.old module.new", Decision.SAFE),
    ("old:", "new:", "module.old module.new", Decision.SAFE),
    ("old:", "old:count = 1", "module.old module.old[0]", Decision.SAFE),
    ("old:count = 2", "new:count = 2", "module.old module.new[0]", Decision.REVIEW),
    ("old:count = 2", "new:count = 2", "module.old[0] module.new[0]", Decision.REVIEW),
])
def test_a_module_with_another_name(tmp_path, before, after, move, expected):
    def project(call, extra=""):
        name, _, setting = call.partition(":")
        files = databases(setting, extra)
        return {**files, "main.tf": files["main.tf"].replace('"db"', f'"{name}"')}
    source, target = move.split()
    moved = project(after, f"moved {{\n from = {source}\n to = {target}\n}}")
    assert check(tmp_path, project(before), moved)[1].decision is expected


def test_more_instances_than_are_read(tmp_path):
    files = databases("count = 51")
    result = read(tmp_path, files)
    assert "more than 50 instances" in str(gaps(result))
    assert decide(compare(result, result, same_files=True)).decision is Decision.SAFE   # nothing changed
    assert check(tmp_path, files, {**files, "m/main.tf": files["m/main.tf"].replace("false", "true")})[1].decision is Decision.REVIEW
    assert len(read(tmp_path, databases("count = 50"), "after").graph.graph["managed"]) == 50


@pytest.mark.parametrize("name, users", [
    ("module.db", 2), ('module.db["a"]', 1), ("module.none", 0),
])
def test_dependency_on_a_repeated_module(tmp_path, name, users):
    extra = 'module "none" {\n source = "./m"\n count = 0\n}\nresource "aws_sqs_queue" "q" {\n name = "q"\n depends_on = [%s]\n}\n'
    files = databases('for_each = toset(["a", "b"])', extra % name)
    attrs, _ = attributes(tmp_path, files, "aws_sqs_queue.q")
    assert not gaps(read(tmp_path, files, "again"))
    assert len(attrs["depends_on"]) == users


def test_dependency_on_an_unknown_instance(tmp_path):
    files = databases('for_each = toset(["a"])', 'resource "aws_sqs_queue" "q" {\n name = "q"\n depends_on = [module.db["b"]]\n}\n')
    assert "its instance is unknown" in str(gaps(read(tmp_path, files)))


def test_paths_stay_inside_their_instance(tmp_path):
    before = {"main.tf": 'module "app" {\n source = "./m"\n count = 2\n}', "m/main.tf": FLAT}
    after = {**before, "m/main.tf": (ROOT / "examples/vulnerable/main.tf").read_text(encoding="utf-8")}
    diff, decision = check(tmp_path, before, after)
    assert decision.decision is Decision.BLOCK
    assert len(diff.new_critical_paths) == 2
    for path in diff.new_critical_paths:
        instance = path.nodes[1].partition(".aws_")[0]
        assert all(instance + "." in node for node in path.nodes[1:])


def test_repeated_parent_with_nested_call_is_a_gap(tmp_path):
    files = {**databases("count = 2"), "m/main.tf": 'module "inner" { source = "./inner" }',
             "m/inner/main.tf": GROUP}
    result = read(tmp_path, files)
    assert any(code == "UNEXPANDED_MODULE" and "another module call" in text for code, text in gaps(result))
