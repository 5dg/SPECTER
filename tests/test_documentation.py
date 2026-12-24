import re
from pathlib import Path

from samples import analyze
from specter_api.rules import COMBINATIONS, RULES

README = Path(__file__).parents[1] / "README.md"


def test_readme_lists_the_actual_rule_weights():
    text = README.read_text(encoding="utf-8")
    rule_rows = re.findall(r"^\| `(\w+)` \| [^|]+ \| (\d+) \| (\d+) \| [^|]+ \|$", text, re.MULTILINE)
    combination_rows = re.findall(r"^\| `(\w+)` \| [^|]+ \| (\d+) \| [^|]+ \|$", text, re.MULTILINE)

    assert rule_rows == [(rule.id, str(rule.points), str(rule.points_for("executable"))) for rule in RULES]
    assert combination_rows == [(item.id, str(item.points)) for item in COMBINATIONS]


def test_readme_itself_scores_low():
    assert analyze(README.read_bytes(), "README.md")["severity"] == "low"
