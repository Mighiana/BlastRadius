from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_render_blueprint_has_production_single_instance_contract():
    blueprint = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    service = blueprint["services"][0]
    values = {item["key"]: item for item in service["envVars"]}

    assert service["plan"] == "free"
    assert service["numInstances"] == 1
    assert service["healthCheckPath"] == "/health/live"
    assert service["dockerCommand"] == "sh /app/scripts/container-entrypoint.sh migrate-serve"
    assert "preDeployCommand" not in service
    assert values["BR_ENV"]["value"] == "production"
    assert values["BR_AUTH_MODE"]["value"] == "oidc"
    assert values["BR_AUTO_MIGRATE"]["value"] == "false"
    assert values["BR_RETENTION_SWEEP_SECONDS"]["value"] == "3600"
    assert values["BR_SESSION_SECRET"]["generateValue"] is True
    assert values["BR_DATABASE_URL"]["fromDatabase"]["name"] == "blastradius-db"
    for key in ("BR_PUBLIC_URL", "BR_OIDC_ISSUER", "BR_OIDC_CLIENT_ID", "BR_OIDC_CLIENT_SECRET"):
        assert values[key]["sync"] is False

    for item in service["envVars"]:
        assert "secret" not in item
        if item["key"] in {"BR_SESSION_SECRET", "BR_DATABASE_URL"}:
            continue
        assert "value" not in item or not any(
            marker in str(item["value"]).lower() for marker in ("password", "secret", "token")
        )
    assert blueprint["databases"][0]["plan"] == "free"


def test_container_entrypoint_never_reads_forwarded_headers():
    entrypoint = (ROOT / "scripts/container-entrypoint.sh").read_text(encoding="utf-8")

    assert "forwarded-allow-ips" not in entrypoint
    assert " --proxy-headers" not in entrypoint
    assert entrypoint.count("--no-proxy-headers") == 1
    assert '  sh)' in entrypoint
    assert '[ "${1:-}" = "/app/scripts/container-entrypoint.sh" ] && shift' in entrypoint
    assert "  migrate-serve)" in entrypoint
    assert "run_migrations" in entrypoint
    # The migration step is skipped only by the check that the schema is already the newest.
    assert "if python -I -m blastradius.server.schema_head; then" in entrypoint
    assert entrypoint.index("blastradius.server.schema_head") < entrypoint.rindex("run_migrations") < entrypoint.rindex("serve_app")
    assert "serve_app" in entrypoint
