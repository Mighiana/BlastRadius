"""The website shows a stored plan code by its name. It must be the name of the server."""
import re
from pathlib import Path

from blastradius.server.plans import CHECKS_PER_CHANGE, PLANS

ROOT = Path(__file__).resolve().parents[1]


def test_the_website_uses_the_plan_names_of_the_server():
    source = (ROOT / "web/src/plans.ts").read_text(encoding="utf-8")
    assert dict(re.findall(r"(\w+): '(\w+)'", source)) == {code: plan.name for code, plan in PLANS.items()}


def test_the_pricing_page_states_the_counting_and_the_team_price_of_the_server():
    page = (ROOT / "web/src/pages/Billing.tsx").read_text(encoding="utf-8")
    assert f"more than {CHECKS_PER_CHANGE} checks in a month, counts once more for each further {CHECKS_PER_CHANGE}." in page
    assert f"counts once a month for up to {CHECKS_PER_CHANGE} checks" in page
    assert f"get Team for $49 instead of ${PLANS['team'].monthly_price_usd} a month in their first year." in page


def test_a_year_costs_ten_months():
    for plan in PLANS.values():
        assert plan.yearly_price_usd == (plan.monthly_price_usd * 10 if plan.monthly_price_usd else None)
