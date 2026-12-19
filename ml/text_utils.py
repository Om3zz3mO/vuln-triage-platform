import re

STRONG = re.compile(
    r"in the wild|actively exploit\w*|being exploited|known to be exploited|"
    r"aware of (?:a |the )?reports?|reports? of (?:active )?exploitation|"
    r"under (?:active )?exploitation|may have been (?:actively )?exploited|"
    r"exploitation (?:of this|has been|is occurring)",
    re.IGNORECASE,
)


def scrub(text: str) -> str:
    """Drop sentences that contain strong exploitation-in-the-wild language."""
    sentences = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(s for s in sentences if not STRONG.search(s))