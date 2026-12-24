from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import islice

from specter_api import rules
from specter_api.filetypes import FileClass, file_extension
from specter_api.indicators import Indicator, points_to_executable
from specter_api.scanning import MAX_MATCHES_PER_RULE, View, regions_near, scan

MAX_EVIDENCE_ITEMS = 5
MAX_EVIDENCE_LENGTH = 120
PROSE_DISTANCE = 1500
PROSE_FAMILIES = frozenset({"text", "markup"})
NAME_ONLY_RULES = frozenset({"powershell_program"})
ENTROPY_FAMILIES = frozenset({"executable", "binary", "script", "text", "markup"})
DOCUMENT_EXTENSIONS = frozenset(
    "pdf doc docx xls xlsx ppt pptx rtf txt csv jpg jpeg png gif bmp html htm mp3 mp4 zip".split()
)
EXECUTABLE_EXTENSIONS = frozenset("exe scr com pif bat cmd ps1 vbs vbe js jse wsf hta lnk msi cpl dll jar".split())


@dataclass
class Match:
    view_index: int
    position: int
    text: str


@dataclass
class Findings:
    matches: dict[str, list[Match]] = field(default_factory=dict)

    def evidence(self, rule_id: str) -> list[str]:
        return list(dict.fromkeys(match.text for match in self.matches[rule_id]))[:MAX_EVIDENCE_ITEMS]


def printable(raw: bytes) -> str:
    text = raw[:MAX_EVIDENCE_LENGTH].decode("latin-1")
    return "".join(character if character.isprintable() else " " for character in text).strip()


def find_rules(views: list[View], file_class: FileClass, indicators: list[Indicator]) -> Findings:
    findings = Findings()
    for rule in rules.RULES:
        if not rule.applies_to(file_class.file_type, file_class.family):
            continue
        matches = [match for index, view in enumerate(views) for match in _rule_matches(rule, index, view)]
        if matches:
            findings.matches[rule.id] = matches
    public_urls = [
        Match(item.view_index, item.position, item.value[:MAX_EVIDENCE_LENGTH])
        for item in indicators
        if item.type == "url" and item.confidence == "high"
    ]
    if public_urls:
        findings.matches["url_public"] = public_urls
    return findings


def _rule_matches(rule: rules.Rule, view_index: int, view: View) -> list[Match]:
    found = (
        match
        for start, end in regions_near(view.lowered, rule.anchors, rule.reach)
        for match in scan(rule.pattern, view.lowered, start, end)
    )
    return [
        Match(view_index, match.start(), printable(view.original[match.start() : match.end()]))
        for match in islice(found, MAX_MATCHES_PER_RULE)
    ]


def combination_evidence(combination: rules.Combination, findings: Findings, family: str) -> list[str] | None:
    if combination.families and family not in combination.families:
        return None
    is_prose = family in PROSE_FAMILIES
    groups = [
        [match for rule_id in sorted(need) for match in findings.matches.get(rule_id, [])]
        for need in (need - NAME_ONLY_RULES if is_prose else need for need in combination.needs)
    ]
    if not all(groups):
        return None
    if not is_prose:
        return list(dict.fromkeys(group[0].text for group in groups))
    for first in groups[0]:
        chosen = [first]
        for group in groups[1:]:
            nearby = [
                match
                for match in group
                if match.view_index == first.view_index and abs(match.position - first.position) <= PROSE_DISTANCE
            ]
            if not nearby:
                break
            chosen.append(nearby[0])
        else:
            return list(dict.fromkeys(match.text for match in chosen))
    return None


class ScoreCard:
    def __init__(self) -> None:
        self.breakdown: list[dict] = []
        self.techniques: dict[str, dict] = {}

    def add(self, item_id: str, category: str, points: int, reason: str, evidence: list[str]) -> None:
        if points:
            self.breakdown.append(
                {"id": item_id, "category": category, "points": points, "reason": reason, "evidence": evidence}
            )

    def map_technique(self, technique_id: str, confidence: str, basis: str, evidence: list[str]) -> None:
        mapping = self.techniques.setdefault(
            technique_id,
            {
                "technique_id": technique_id,
                "technique_name": rules.ATTACK_TECHNIQUES[technique_id],
                "confidence": confidence,
                "basis": [],
                "evidence": [],
            },
        )
        if confidence == "medium":
            mapping["confidence"] = confidence
        mapping["basis"].append(basis)
        mapping["evidence"] = list(dict.fromkeys([*mapping["evidence"], *evidence]))[:MAX_EVIDENCE_ITEMS]

    @property
    def total(self) -> int:
        return sum(item["points"] for item in self.breakdown)


def score(
    file_class: FileClass, filename: str, findings: Findings, indicators: list[Indicator], entropy: float, size: int
) -> ScoreCard:
    card = ScoreCard()
    _score_capabilities(card, file_class, findings)
    _score_combinations(card, file_class, findings)
    _score_network(card, indicators)
    _score_file_traits(card, file_class, filename, entropy, size)
    if card.total > rules.MAX_SCORE:
        card.add("score_cap", "cap", rules.MAX_SCORE - card.total, f"Total limited to {rules.MAX_SCORE}", [])
    return card


def _score_capabilities(card: ScoreCard, file_class: FileClass, findings: Findings) -> None:
    for rule in rules.RULES:
        if rule.id not in findings.matches:
            continue
        evidence = findings.evidence(rule.id)
        points = rule.points_for(file_class.family)
        card.add(rule.id, "capability", points, rule.description, evidence)
        if rule.points and not points:
            continue
        for technique in rule.techniques:
            card.map_technique(technique, "medium" if points >= 12 else "low", rule.id, evidence)


def _score_combinations(card: ScoreCard, file_class: FileClass, findings: Findings) -> None:
    for combination in rules.COMBINATIONS:
        evidence = combination_evidence(combination, findings, file_class.family)
        if evidence is None:
            continue
        card.add(combination.id, "combination", combination.points, combination.description, evidence)
        for technique in combination.techniques:
            card.map_technique(technique, "medium", combination.id, evidence)


def _score_network(card: ScoreCard, indicators: list[Indicator]) -> None:
    named: dict[str, str] = {}
    ip_urls: dict[str, str] = {}
    executable_urls: list[str] = []
    addresses: list[str] = []
    for item in indicators:
        if item.confidence == "low":
            continue
        if item.type == "ip":
            addresses.append(item.value)
            continue
        (ip_urls if item.context == "public_ip_host" else named).setdefault(item.host, item.value)
        if points_to_executable(item.value):
            executable_urls.append(item.value)
    addresses = [value for value in addresses if value not in ip_urls]

    def shown(values: Iterable[str]) -> list[str]:
        return [value[:MAX_EVIDENCE_LENGTH] for value in values][:MAX_EVIDENCE_ITEMS]

    card.add(
        "public_urls",
        "network",
        min(rules.URL_CAP, rules.URL_POINTS * len(named)),
        f"{rules.URL_POINTS} points per distinct public host in URLs, at most {rules.URL_CAP}",
        shown(named.values()),
    )
    card.add(
        "ip_host_url",
        "network",
        rules.IP_HOST_URL_POINTS if ip_urls else 0,
        "URL that uses a public IP address instead of a name",
        shown(ip_urls.values()),
    )
    card.add(
        "executable_url",
        "network",
        rules.EXECUTABLE_URL_POINTS if executable_urls else 0,
        "URL whose path ends in a program or script extension",
        shown(executable_urls),
    )
    card.add(
        "public_ips",
        "network",
        min(rules.PUBLIC_IP_CAP, rules.PUBLIC_IP_POINTS * len(addresses)),
        f"{rules.PUBLIC_IP_POINTS} points per public IPv4 address, at most {rules.PUBLIC_IP_CAP}",
        shown(addresses),
    )


def _score_file_traits(card: ScoreCard, file_class: FileClass, filename: str, entropy: float, size: int) -> None:
    if (
        entropy > rules.HIGH_ENTROPY_THRESHOLD
        and size >= rules.MIN_ENTROPY_BYTES
        and file_class.family in ENTROPY_FAMILIES
    ):
        card.add(
            "high_entropy",
            "file",
            rules.HIGH_ENTROPY_POINTS,
            f"Entropy above {rules.HIGH_ENTROPY_THRESHOLD} in a file type that is not normally compressed",
            [f"{entropy:.3f} bits per byte"],
        )
    if file_class.has_macros:
        card.add("office_macros", "file", 10, "Office document with a VBA macro project", ["vbaProject.bin"])
    extension = file_extension(filename)
    if file_class.file_type in ("windows_pe_candidate", "elf", "mach_o") and extension in DOCUMENT_EXTENSIONS:
        card.add("type_mismatch", "file", 35, "Program content under a document or image file name", [filename[-60:]])
        card.map_technique("T1036.008", "medium", "type_mismatch", [filename[-60:]])
    parts = filename.lower().rstrip(". ").rsplit(".", 2)
    if len(parts) == 3 and parts[1].strip() in DOCUMENT_EXTENSIONS and parts[2] in EXECUTABLE_EXTENSIONS:
        if parts[2] not in ("js", "dll", "jar") or file_class.family == "executable":
            card.add(
                "double_extension", "file", 30, "Document extension placed before a program extension", [filename[-60:]]
            )
            card.map_technique("T1036.007", "medium", "double_extension", [filename[-60:]])


def suspicious_terms(findings: Findings) -> list[str]:
    texts = {rule_id: {match.text.lower() for match in matches} for rule_id, matches in findings.matches.items()}
    powershell = texts.get("powershell_mention", set())
    terms = [name for name in ("powershell.exe", "pwsh.exe") if name in powershell]
    terms.extend(name for name in ("powershell", "pwsh") if name in powershell and f"{name}.exe" not in powershell)
    for rule_id, name in (
        ("virtual_memory_api", "virtualalloc"),
        ("process_create_api", "createprocess"),
        ("cmd_mention", "cmd.exe"),
    ):
        if any(text.startswith(name) for text in texts.get(rule_id, ())):
            terms.append(name)
    return terms


def capabilities(findings: Findings) -> list[dict]:
    return [
        {"id": rule.id, "description": rule.description, "evidence": findings.evidence(rule.id)}
        for rule in rules.RULES
        if rule.id in findings.matches
    ]
