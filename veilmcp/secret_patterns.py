"""Motifs de clés d'API, partagés par ASI04 et le masquage des sorties."""

import re

MASK = "***"

# Du plus spécifique au plus générique. Une valeur ne produit qu'une correspondance.
PATTERNS = (
    ("Anthropic", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Stripe live", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
    ("Stripe test", re.compile(r"sk_test_[A-Za-z0-9]{16,}")),
    ("GitHub PAT", re.compile(r"github_pat_[A-Za-z0-9_]{30,}")),
    ("GitHub", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("GitLab PAT", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("AWS", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Google API", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("Hugging Face", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("npm", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("Slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        "Database URI",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)"
            r"://[^\s:/@]+:[^\s/@]+@[^\s/]+"
        ),
    ),
)


def find_secret(value: str) -> tuple[str, str] | None:
    """Renvoie le type de clé et la valeur trouvée, ou None."""
    for kind, pattern in PATTERNS:
        found = pattern.search(value)
        if found is not None:
            return kind, found.group(0)
    return None


def mask_secrets(text: str) -> tuple[str, list[str]]:
    """Remplace chaque clé reconnue par ***, et renvoie les valeurs retirées."""
    removed: list[str] = []

    def replace(match: re.Match) -> str:
        removed.append(match.group(0))
        return MASK

    for _, pattern in PATTERNS:
        text = pattern.sub(replace, text)
    return text, removed
