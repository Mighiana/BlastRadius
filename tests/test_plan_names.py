"""The website shows a stored plan code by its name. It must be the name of the server."""
import re
from pathlib import Path

from blastradius.server.plans import CHECKS_PER_CHANGE, PLANS

ROOT = Path(__file__).resolve().parents[1]


def test_the_website_uses_the_plan_names_of_the_server():
    source = (ROOT / "web/src/plans.ts").read_text(encoding="utf-8")
    assert dict(re.findall(r"(\w+): '(\w+)'", source)) == {code: plan.name for code, plan in PLANS.items()}


def test_the_pricing_page_states_the_counting_and_the_half_price_of_the_server():
    page = (ROOT / "web/src/pages/Billing.tsx").read_text(encoding="utf-8")
    assert f"more than {CHECKS_PER_CHANGE} checks in a month, counts once more for each further {CHECKS_PER_CHANGE}." in page
    price = PLANS["team"].monthly_price_usd
    assert price and f"The first 10 teams pay half</h2><p>When sales start, the first 10 teams get Team for ${price // 2} " in page


def test_a_year_costs_ten_months():
    for plan in PLANS.values():
        assert plan.yearly_price_usd == (plan.monthly_price_usd * 10 if plan.monthly_price_usd else None)
