#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hashmap.py — A smart hash type identifier and hashcat helper
Version: 7.2.1 (Smart Scoring Engine v2 - Audited)
Author: Xzar
Description:
  - Implements Smart Scoring Engine v2 with advanced detection:
    * Layer 1: High-priority prefix matching + structural/Base64 validation
    * Layer 2: Base64 binary analysis for LDAP hash byte-length detection
    * Layer 3: Shannon entropy calculation for false positive filtering
    * Layer 4: Strict length/charset enforcement (no tolerance for short hashes)
  - Signature database loaded from an external JSON file.
  - Dynamic path resolution makes the script portable and easy to install system-wide.
Usage:
  hashmap <hash>
  hashmap -f <hash_file> --tolerance 10
"""
from __future__ import annotations
import re
import sys
import json
import argparse
import base64
import os
import math
import shlex
import shutil
import subprocess
from functools import lru_cache
from typing import List, Tuple, Dict, Any, Optional, Set, NamedTuple
from collections import Counter

# ---- rich detection & utilities (fallback if not installed) ----
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel

    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False

    class _FakeConsole:
        def print(self, *args, **kwargs):
            text = " ".join(map(str, args))
            text = re.sub(r"\[bold red\](.*?)\[/bold red\]", r"ERROR: \1", text)
            text = re.sub(r"\[bold green\](.*?)\[/bold green\]", r"SUCCESS: \1", text)
            text = re.sub(r"\[yellow\](.*?)\[/yellow\]", r"WARNING: \1", text)
            text = re.sub(r"\[.*?\]", "", text)
            sys.stdout.write(text + "\n")

        def rule(self, *args, **kwargs):
            print("=" * 80)

    console = _FakeConsole()

# ------------------------ CONFIG / CONSTANTS ------------------------
__version__: str = "7.2.1"
PATTERN_MATCH_MULTIPLIER: float = 2.0
CHARSET_MATCH_MULTIPLIER: float = 0.6
MAX_CANDIDATES_DEFAULT: int = 10
LAST_UPDATE_FILE: str = ".hashmap_last_update"
SIGNATURES_URL: Optional[str] = None

# Scoring Engine v2 Constants
PREFIX_MATCH_BONUS: float = 500.0  # Layer 1: Massive bonus for prefix match
BASE64_BYTE_MATCH_BONUS: float = 100.0  # Layer 2: Bonus for decoded byte length match
ENTROPY_PENALTY_MULTIPLIER: float = 50.0  # Layer 3: Heavy penalty for low entropy
SHORT_HASH_LENGTH_THRESHOLD: int = (
    40  # Layer 4: No tolerance for hashes shorter than this
)
PRIORITY_BONUS_MULTIPLIER: float = 1.5
EXTERNAL_SALT_BONUS_MULTIPLIER: float = 1.35
MISSING_EXTERNAL_SALT_PENALTY: float = 0.55
UNEXPECTED_SALT_PENALTY: float = 0.5

# Calibrated probability estimation constants
PREFIX_MATCH_CONFIDENCE_PCT: float = 97.0
UNIQUE_STRUCTURAL_CONFIDENCE_PCT: float = 96.0
DOMINANT_STRUCTURAL_CONFIDENCE_PCT: float = 95.0
AMBIGUOUS_SOFTMAX_TEMPERATURE: float = 65.0
AMBIGUOUS_UNKNOWN_PRIOR_MASS: float = 0.8

ROCKYOU_COMMON_PATHS: Tuple[str, ...] = (
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/wordlists/SecLists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/dict/rockyou.txt",
    "/opt/wordlists/rockyou.txt",
    "/usr/local/share/wordlists/rockyou.txt",
)
ROCKYOU_FALLBACK_PATH: str = "/path/to/wordlist.txt"
LOCATE_TIMEOUT_SECONDS: float = 1.5
STANDARD_HEX_HASH_LENGTHS: Set[int] = {16, 32, 40, 56, 64, 96, 128}

# --- Dynamic path resolution for the signatures file ---
try:
    SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
    SIGNATURES_FILE = os.path.join(SCRIPT_DIR, "hashmap_signatures.json")
except NameError:
    SIGNATURES_FILE = "hashmap_signatures.json"


# ============================================================================
# LAYER 1: KNOWN_PREFIXES - Hardcoded prefix-to-algorithm mapping
# If hash_str.startswith(prefix), this algorithm gets +500 bonus and others
# are filtered out. This fixes MCF hash detection failures.
# ============================================================================
class ParsedInput(NamedTuple):
    """Result of splitting input line into hash, optional salt, and optional username."""

    hash_part: str
    salt_part: str
    username: str = ""


class PrefixMatch(NamedTuple):
    """Represents a known hash prefix with structural validation rules."""

    name: str
    hashcat_mode: Optional[int]
    notes: str
    pattern: Optional[str] = None
    case_sensitive: bool = True
    base64_exact_bytes: Optional[int] = None
    base64_min_bytes: Optional[int] = None
    strict_prefix: bool = True  # True => invalid structure emits malformed warning; False => fall through


KNOWN_PREFIXES: Dict[str, PrefixMatch] = {
    # MD5-Crypt / APR1 (Unix / Apache)
    "$1$": PrefixMatch(
        "md5crypt, MD5 (Unix), Cisco-IOS $1$ (MD5)",
        500,
        "MD5-based Unix crypt",
        pattern=r"^\$1\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{22}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$apr1$": PrefixMatch(
        "Apache $apr1$ MD5, md5apr1, MD5 (APR)",
        1600,
        "Apache MD5",
        pattern=r"^\$apr1\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{22}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Bcrypt variants
    "$2$": PrefixMatch(
        "bcrypt $2*$, Blowfish (Unix)",
        3200,
        "Bcrypt",
        pattern=r"^\$2\$\d{2}\$[./A-Za-z0-9]{53}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$2a$": PrefixMatch(
        "bcrypt $2*$, Blowfish (Unix)",
        3200,
        "Bcrypt",
        pattern=r"^\$2a\$\d{2}\$[./A-Za-z0-9]{53}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$2b$": PrefixMatch(
        "bcrypt $2*$, Blowfish (Unix)",
        3200,
        "Bcrypt",
        pattern=r"^\$2b\$\d{2}\$[./A-Za-z0-9]{53}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$2x$": PrefixMatch(
        "bcrypt $2*$, Blowfish (Unix)",
        3200,
        "Bcrypt",
        pattern=r"^\$2x\$\d{2}\$[./A-Za-z0-9]{53}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$2y$": PrefixMatch(
        "bcrypt $2*$, Blowfish (Unix)",
        3200,
        "Bcrypt",
        pattern=r"^\$2y\$\d{2}\$[./A-Za-z0-9]{53}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # SHA256-Crypt / SHA512-Crypt (Unix)
    "$5$": PrefixMatch(
        "sha256crypt $5$, SHA256 (Unix)",
        7400,
        "SHA256-based Unix crypt",
        pattern=r"^\$5\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$6$": PrefixMatch(
        "sha512crypt $6$, SHA512 (Unix)",
        1800,
        "SHA512-based Unix crypt",
        pattern=r"^\$6\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Cisco IOS $8$ / $9$
    "$8$": PrefixMatch(
        "Cisco-IOS $8$ (PBKDF2-SHA256)",
        9200,
        "Cisco IOS PBKDF2-SHA256",
        pattern=r"^\$8\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$9$": PrefixMatch(
        "Cisco-IOS $9$ (scrypt)",
        9300,
        "Cisco IOS scrypt",
        pattern=r"^\$9\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # PHPass
    "$P$": PrefixMatch(
        "phpass (WordPress, Joomla)",
        400,
        "PHPass portable hash",
        pattern=r"^\$P\$[./0-9A-Za-z]{31}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$H$": PrefixMatch(
        "phpass (phpBB3)",
        400,
        "PHPass portable hash",
        pattern=r"^\$H\$[./0-9A-Za-z]{31}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Argon2
    "$argon2id$": PrefixMatch(
        "Argon2id",
        34000,
        "Argon2id",
        pattern=r"^\$argon2id\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$argon2i$": PrefixMatch(
        "Argon2i",
        34000,
        "Argon2i",
        pattern=r"^\$argon2i\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$argon2d$": PrefixMatch(
        "Argon2d",
        34000,
        "Argon2d",
        pattern=r"^\$argon2d\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$argon2": PrefixMatch(
        "Argon2",
        34000,
        "Argon2 variant",
        pattern=r"^\$argon2(?:id|i|d)\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Passlib PBKDF2
    "$pbkdf2-sha512$": PrefixMatch(
        "Python passlib pbkdf2-sha512",
        20200,
        "Python passlib PBKDF2-SHA512",
        pattern=r"^\$pbkdf2-sha512\$\d+\$[./A-Za-z0-9+=]+\$[./A-Za-z0-9+=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$pbkdf2-sha256$": PrefixMatch(
        "Python passlib pbkdf2-sha256",
        20300,
        "Python passlib PBKDF2-SHA256",
        pattern=r"^\$pbkdf2-sha256\$\d+\$[./A-Za-z0-9+=]+\$[./A-Za-z0-9+=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$pbkdf2$": PrefixMatch(
        "Python passlib pbkdf2-sha1",
        20400,
        "Python passlib PBKDF2-SHA1",
        pattern=r"^\$pbkdf2\$\d+\$[./A-Za-z0-9+=]+\$[./A-Za-z0-9+=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Scrypt / Yescrypt
    "$7$": PrefixMatch(
        "scrypt (libcrypt $7$)",
        None,
        "libcrypt scrypt",
        pattern=r"^\$7\$[./A-Za-z0-9]{11,}\$[./A-Za-z0-9]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$scrypt$": PrefixMatch(
        "scrypt (passlib $scrypt$)",
        None,
        "passlib scrypt",
        pattern=r"^\$scrypt\$ln=\d+,r=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "SCRYPT:": PrefixMatch(
        "scrypt",
        8900,
        "scrypt",
        pattern=r"^SCRYPT:\d+:\d+:\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$y$": PrefixMatch(
        "yescrypt",
        None,
        "yescrypt",
        pattern=r"^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # DCC2
    "$DCC2$": PrefixMatch(
        "Domain Cached Credentials 2 (DCC2), MS Cache 2",
        2100,
        "MS Cache 2 (DCC2)",
        pattern=r"^\$DCC2\$\d+#[^#]+#[0-9a-fA-F]{32}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # BLAKE2b-512 (Hashcat $BLAKE2$ format)
    "$BLAKE2$": PrefixMatch(
        "BLAKE2b-512",
        600,
        "BLAKE2b-512 (Hashcat $BLAKE2$ format)",
        pattern=r"^\$BLAKE2\$[0-9a-fA-F]{128}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Kerberos 5
    "$krb5tgs$23$": PrefixMatch(
        "Kerberos 5, etype 23, TGS-REP",
        13100,
        "Kerberos 5 TGS-REP (RC4-HMAC)",
        pattern=r"^\$krb5tgs\$23\$\*?[^$]+\$[^$]+\$[^$*]+\*?\$[0-9a-fA-F]{32}\$[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5tgs$17$": PrefixMatch(
        "Kerberos 5, etype 17, TGS-REP",
        19600,
        "Kerberos 5 TGS-REP (AES128-CTS-HMAC-SHA1-96)",
        pattern=r"^\$krb5tgs\$17\$[^$]+\$[^$]+\$(?:[^$]+\$)?[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5tgs$18$": PrefixMatch(
        "Kerberos 5, etype 18, TGS-REP",
        19700,
        "Kerberos 5 TGS-REP (AES256-CTS-HMAC-SHA1-96)",
        pattern=r"^\$krb5tgs\$18\$[^$]+\$[^$]+\$(?:[^$]+\$)?[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5asrep$23$": PrefixMatch(
        "Kerberos 5, etype 23, AS-REP",
        18200,
        "Kerberos 5 AS-REP (RC4-HMAC)",
        pattern=r"^\$krb5asrep\$23\$[^:$]+:[0-9a-fA-F]{32}\$[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5pa$23$": PrefixMatch(
        "Kerberos 5, etype 23, AS-REQ Pre-Auth",
        7500,
        "Kerberos 5 AS-REQ Pre-Auth (etype 23)",
        pattern=r"^\$krb5pa\$23\$[^$]*\$[^$]*\$[^$]*\$[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5pa$17$": PrefixMatch(
        "Kerberos 5, etype 17, Pre-Auth",
        19800,
        "Kerberos 5 Pre-Auth (etype 17)",
        pattern=r"^\$krb5pa\$17\$[^$]*\$[^$]*\$[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "$krb5pa$18$": PrefixMatch(
        "Kerberos 5, etype 18, Pre-Auth",
        19900,
        "Kerberos 5 Pre-Auth (etype 18)",
        pattern=r"^\$krb5pa\$18\$[^$]*\$[^$]*\$[0-9a-fA-F]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # Django
    "pbkdf2_sha256$": PrefixMatch(
        "Django (PBKDF2-SHA256)",
        10000,
        "Django PBKDF2-SHA256",
        pattern=r"^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "argon2$argon2": PrefixMatch(
        "Django (Argon2)",
        None,
        "Django Argon2",
        pattern=r"^argon2\$argon2(?:id|i|d)\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # AIX (case-sensitive lowercase, checked before case-insensitive LDAP)
    "{smd5}": PrefixMatch(
        "AIX {smd5}",
        6300,
        "AIX salted MD5",
        pattern=r"^\{smd5\}[0-9a-fA-F]+\$[./0-9A-Za-z]{22}$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "{ssha1}": PrefixMatch(
        "AIX {ssha1}",
        6700,
        "AIX salted SHA1",
        pattern=r"^\{ssha1\}\d{2}\$[./0-9A-Za-z]+\$[./0-9A-Za-z]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "{ssha256}": PrefixMatch(
        "AIX {ssha256}",
        6400,
        "AIX salted SHA256",
        pattern=r"^\{ssha256\}\d{2}\$[./0-9A-Za-z]+\$[./0-9A-Za-z]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    "{ssha512}": PrefixMatch(
        "AIX {ssha512}",
        6500,
        "AIX salted SHA512",
        pattern=r"^\{ssha512\}\d{2}\$[./0-9A-Za-z]+\$[./0-9A-Za-z]+$",
        case_sensitive=True,
        strict_prefix=True,
    ),
    # LDAP (case-insensitive prefix + Base64 byte validation)
    "{SHA}": PrefixMatch(
        "LDAP {SHA}",
        101,
        "LDAP SHA1",
        pattern=r"^\{SHA\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_exact_bytes=20,
        strict_prefix=True,
    ),
    "{SSHA}": PrefixMatch(
        "LDAP {SSHA}",
        111,
        "LDAP Salted SHA1",
        pattern=r"^\{SSHA\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_min_bytes=21,
        strict_prefix=True,
    ),
    "{SSHA256}": PrefixMatch(
        "LDAP {SSHA256}",
        1411,
        "LDAP Salted SHA256",
        pattern=r"^\{SSHA256\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_min_bytes=33,
        strict_prefix=True,
    ),
    "{SSHA512}": PrefixMatch(
        "LDAP {SSHA512}",
        1711,
        "LDAP Salted SHA512",
        pattern=r"^\{SSHA512\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_min_bytes=65,
        strict_prefix=True,
    ),
    "{MD5}": PrefixMatch(
        "LDAP {MD5}",
        None,
        "LDAP MD5",
        pattern=r"^\{MD5\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_exact_bytes=16,
        strict_prefix=True,
    ),
    "{SMD5}": PrefixMatch(
        "LDAP {SMD5}",
        None,
        "LDAP Salted MD5",
        pattern=r"^\{SMD5\}[A-Za-z0-9+/=]+$",
        case_sensitive=False,
        base64_min_bytes=17,
        strict_prefix=True,
    ),
    # Databases (non-strict prefixes: fall through if structure doesn't match)
    "*": PrefixMatch(
        "MySQL 4.1/MySQL 5",
        300,
        "MySQL 4.1+",
        pattern=r"^\*[0-9A-Fa-f]{40}$",
        case_sensitive=True,
        strict_prefix=False,
    ),
    "md5": PrefixMatch(
        "PostgreSQL MD5",
        12,
        "PostgreSQL md5(pass+user)",
        pattern=r"^md5[0-9a-fA-F]{32}$",
        case_sensitive=True,
        strict_prefix=False,
    ),
}


# ============================================================================
# LAYER 2: Base64 decoded byte lengths for LDAP-style hashes
# ============================================================================
DECODED_BYTE_SIGNATURES: Dict[int, List[Tuple[str, Optional[int], str]]] = {
    20: [  # SHA1 = 20 bytes
        ("SHA1 (Base64)", 100, "SHA1 hash in Base64"),
        ("LDAP {SHA}", 101, "LDAP SHA1"),
    ],
    # SSHA = 20 bytes SHA1 + variable salt (typically 4-16 bytes)
    # So 24-36 byte range indicates SSHA
    32: [  # SHA256 = 32 bytes
        ("SHA256 (Base64)", 1400, "SHA256 hash in Base64"),
    ],
    64: [  # SHA512 = 64 bytes
        ("SHA512 (Base64)", 1700, "SHA512 hash in Base64"),
    ],
    16: [  # MD5 = 16 bytes
        ("MD5 (Base64)", 0, "MD5 hash in Base64"),
    ],
}

# SSHA has SHA1 (20 bytes) + salt (usually 4-16 bytes)
SSHA_BYTE_RANGE: Tuple[int, int] = (24, 40)  # 20 + 4 to 20 + 20


# ============================================================================
# LAYER 3: Shannon Entropy thresholds
# Random hex string: ~4.0 bits/char, Random base64: ~6.0 bits/char
# Low entropy strings (like "6f95959841804c00") should not match Argon2
# ============================================================================
MIN_ENTROPY_FOR_COMPLEX_HASH: float = 3.0  # Minimum entropy for Argon2/bcrypt/scrypt
ENTROPY_EXPECTED_HEX: float = 3.8
ENTROPY_EXPECTED_BASE64: float = 5.5


# ============================================================================
# LAYER 4: Charset definitions for strict validation
# ============================================================================
CHARSET_CHECKS: Dict[str, Any] = {
    "hex": lambda s: bool(re.fullmatch(r"[0-9a-fA-F]+", s)),
    "hex_upper": lambda s: bool(re.fullmatch(r"[0-9A-F]+", s)),
    "radix64": lambda s: bool(re.fullmatch(r"[A-Za-z0-9./$*=\-_\+]+", s)),
    "base64": lambda s: is_base64(s),
    "bcrypt": lambda s: bool(re.fullmatch(r"[./A-Za-z0-9]+", s)),
    "ascii": lambda s: all(32 <= ord(ch) <= 126 for ch in s),
}

# Characters that CANNOT appear in hex strings
HEX_INVALID_CHARS: set = set(
    "ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()_+-=[]{}|;':\",./<>?`~"
)


# ---------------- Helper Functions ----------------
def is_base64(s: str) -> bool:
    """Check if string is valid base64 format."""
    if not isinstance(s, str) or not s or not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        return False
    return len(s) % 4 == 0


def is_valid_base64_not_hex(s: str) -> bool:
    """Check if string is Base64 but NOT pure hex (contains g-z or +/)."""
    if not is_base64(s):
        return False
    # If it only contains hex chars, it's not "base64-specific"
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return False
    return True


def percent(x: float) -> float:
    """Convert decimal to percentage."""
    return round(x * 100, 2)


def is_valid_hash_line(line: str) -> bool:
    """Filter out invalid hash lines from input."""
    s = line.strip()
    min_len = 3 if s.startswith("$") else 8
    if len(s) < min_len:
        return False
    if any(word in s.lower() for word in ["hashes", "analysis", "hash:", "(cd", "---"]):
        return False
    if s.count(" ") > 2:
        return False
    # Allow parentheses for some hash formats but filter obvious non-hashes
    if "(" in s and ")" in s and not s.startswith("{"):
        return False
    return True


def get_similar_candidates(
    candidates: List[Dict], tolerance_pct: float = 15.0
) -> List[Dict]:
    """Return candidates within tolerance percentage of best score."""
    if not candidates:
        return []
    best_score = candidates[0]["score"]
    if best_score == 0:
        return [c for c in candidates if c["score"] == 0]
    threshold = best_score * (1 - tolerance_pct / 100)
    return [c for c in candidates if c["score"] >= threshold]


def _looks_like_hash(token: str) -> bool:
    """Heuristically check if a token looks like a hash rather than a username or plain salt."""
    if not token:
        return False
    if token.startswith(("$", "{")):
        return True
    if re.fullmatch(r"\*[0-9a-fA-F]{40}", token) or re.fullmatch(
        r"md5[0-9a-fA-F]{32}", token
    ):
        return True
    if is_hex_string(token) and len(token) in STANDARD_HEX_HASH_LENGTHS:
        return True
    if is_valid_base64_not_hex(token):
        decoded = try_base64_decode(token)
        if decoded is not None and len(decoded) >= 16:
            return True
    return False


def parse_hash_input(line: str) -> ParsedInput:
    """Parse input line into (hash_part, salt_part, username), handling user:hash and hash:salt."""
    s = line.strip()
    if not s:
        return ParsedInput("", "", "")
    if s.startswith(("$", "{")):
        return ParsedInput(s, "", "")
    parts = s.split(":")
    if len(parts) != 2:
        return ParsedInput(s, "", "")

    left, right = parts
    if not left or not right:
        if not left and _looks_like_hash(right):
            return ParsedInput(right, "", "")
        return ParsedInput(s, "", "")

    left_is_hash = _looks_like_hash(left)
    right_is_hash = _looks_like_hash(right)

    if left_is_hash and not right_is_hash:
        return ParsedInput(left, right, "")
    if not left_is_hash and right_is_hash:
        return ParsedInput(right, "", left)
    if left_is_hash and right_is_hash:
        if right.startswith(("$", "{")) and not left.startswith(("$", "{")):
            return ParsedInput(right, "", left)
        return ParsedInput(left, right, "")
    return ParsedInput(s, "", "")


def split_hash_salt(line: str) -> Tuple[str, str]:
    """Split input into (hash_part, salt_part), recognizing user:hash and long-salt hash:salt."""
    parsed = parse_hash_input(line)
    return parsed.hash_part, parsed.salt_part


def calculate_shannon_entropy(s: str) -> float:
    """
    Calculate Shannon entropy of a string (bits per character).
    High entropy indicates randomness typical of cryptographic hashes.
    Low entropy (< 3.0) suggests simple patterns or non-random data.
    """
    if not s:
        return 0.0
    length = len(s)
    freq = Counter(s)
    entropy = 0.0
    for count in freq.values():
        if count > 0:
            prob = count / length
            entropy -= prob * math.log2(prob)
    return entropy


def try_base64_decode(s: str) -> Optional[bytes]:
    """
    Attempt to decode a Base64 string to raw bytes.
    Returns None if not valid Base64 or decode fails.
    """
    # Strip any prefix like {SHA} or {SSHA}
    data = s
    if s.startswith("{") and "}" in s:
        end_idx = s.index("}") + 1
        detected_prefix = s[:end_idx].upper()
        data = s[end_idx:]

    if not data or len(data) % 4 != 0:
        return None

    # Check if it looks like base64
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", data):
        return None

    try:
        decoded = base64.b64decode(data, validate=True)
        if len(decoded) > 0:
            return decoded
    except Exception:
        pass
    return None


def is_hex_string(s: str) -> bool:
    """Check if string contains only valid hex characters."""
    return bool(re.fullmatch(r"[0-9a-fA-F]+", s))


def has_hex_invalid_chars(s: str) -> bool:
    """Check if string contains characters invalid for hex (like G, Z, etc.)."""
    return bool(set(s) & HEX_INVALID_CHARS)


SALTED_BLAKE2_PATTERN = re.compile(r"^\$BLAKE2\$[0-9a-fA-F]{128}:.+$")


def check_salted_blake2_prefix(hash_str: str) -> Optional[List[Dict[str, Any]]]:
    """
    Recognize official Hashcat salted $BLAKE2$<128hex>:<salt> hashes (modes 610 & 620)
    so they are not rejected as malformed unsalted mode-600 hashes.
    """
    s = hash_str.strip()
    if not SALTED_BLAKE2_PATTERN.fullmatch(s):
        return None
    details = [
        f"Prefix '$BLAKE2$' + 128-hex + external salt validated: +{PREFIX_MATCH_BONUS}"
    ]
    return [
        {
            "name": "BLAKE2b-512($pass.$salt)",
            "score": PREFIX_MATCH_BONUS,
            "details": list(details),
            "notes": "BLAKE2b-512($pass.$salt) (Hashcat $BLAKE2$ salted format)",
            "hashcat_mode": 610,
            "malformed": False,
        },
        {
            "name": "BLAKE2b-512($salt.$pass)",
            "score": PREFIX_MATCH_BONUS,
            "details": list(details),
            "notes": "BLAKE2b-512($salt.$pass) (Hashcat $BLAKE2$ salted format)",
            "hashcat_mode": 620,
            "malformed": False,
        },
    ]


# ============================================================================
# LAYER 1: Check for known prefix match (highest priority)
# ============================================================================
def check_known_prefix(hash_str: str) -> Optional[Dict[str, Any]]:
    """
    Check if hash starts with a known prefix and validate its full structure.
    Checks case-sensitive rules (longest first) before case-insensitive rules (longest first).
    Returns a high-scoring result dict if valid, a malformed warning dict if a strict
    prefix has invalid/truncated structure, or None if no prefix matches.
    """
    s = hash_str.strip()
    if not s:
        return None

    cs_rules = sorted(
        ((p, m) for p, m in KNOWN_PREFIXES.items() if m.case_sensitive),
        key=lambda item: len(item[0]),
        reverse=True,
    )
    ci_rules = sorted(
        ((p, m) for p, m in KNOWN_PREFIXES.items() if not m.case_sensitive),
        key=lambda item: len(item[0]),
        reverse=True,
    )

    for prefix, match in cs_rules + ci_rules:
        matched = (
            s.startswith(prefix)
            if match.case_sensitive
            else s.upper().startswith(prefix.upper())
        )
        if not matched:
            continue

        valid = True
        reason = ""

        if match.pattern:
            flags = re.IGNORECASE if not match.case_sensitive else 0
            if not re.fullmatch(match.pattern, s, flags):
                valid = False
                reason = "format does not match expected hash structure"

        if valid and (
            match.base64_exact_bytes is not None or match.base64_min_bytes is not None
        ):
            decoded = try_base64_decode(s)
            if decoded is None:
                valid = False
                reason = "invalid Base64 payload"
            elif (
                match.base64_exact_bytes is not None
                and len(decoded) != match.base64_exact_bytes
            ):
                valid = False
                reason = f"expected {match.base64_exact_bytes} decoded bytes, got {len(decoded)}"
            elif (
                match.base64_min_bytes is not None
                and len(decoded) < match.base64_min_bytes
            ):
                valid = False
                reason = f"expected at least {match.base64_min_bytes} decoded bytes, got {len(decoded)}"

        if valid:
            return {
                "name": match.name,
                "score": PREFIX_MATCH_BONUS,
                "probability_pct": PREFIX_MATCH_CONFIDENCE_PCT,
                "details": [
                    f"Prefix '{prefix}' + structure validated: +{PREFIX_MATCH_BONUS}"
                ],
                "notes": match.notes,
                "hashcat_mode": match.hashcat_mode,
                "malformed": False,
            }

        if not match.strict_prefix:
            continue

        hint = (
            " (if passing '$' in shell, wrap hash in single quotes '...')"
            if "$" in prefix
            else ""
        )
        return {
            "name": f"{match.name} [Invalid/Truncated]",
            "score": 0.0,
            "probability_pct": 0.0,
            "details": [
                f"Prefix '{prefix}' matched, but structure validation failed: {reason}"
            ],
            "notes": f"WARNING: Truncated or malformed {match.name} hash{hint}.",
            "hashcat_mode": None,
            "malformed": True,
        }

    return None


# ============================================================================
# LAYER 2: Base64 binary analysis for LDAP-style hashes
# ============================================================================
def analyze_base64_content(hash_str: str) -> Optional[Dict[str, Any]]:
    """
    If hash appears to be Base64 (not hex), decode and analyze byte length.
    Returns detection result if confident, None otherwise.
    """
    s = hash_str.strip()

    # Check if it's LDAP-style with prefix
    prefix_stripped = s
    detected_prefix = None
    if s.startswith("{") and "}" in s:
        end_idx = s.index("}") + 1
        detected_prefix = s[:end_idx].upper()
        prefix_stripped = s[end_idx:]

    # Only process if it looks like Base64 and NOT pure hex
    if not is_valid_base64_not_hex(prefix_stripped):
        return None

    decoded = try_base64_decode(s)
    if decoded is None:
        return None

    byte_len = len(decoded)
    details = [f"Base64 decoded to {byte_len} bytes"]

    # Check for SSHA (SHA1 + salt = 24-40 bytes typically)
    if detected_prefix == "{SSHA}" or (
        SSHA_BYTE_RANGE[0] <= byte_len <= SSHA_BYTE_RANGE[1]
    ):
        if detected_prefix == "{SSHA}":
            return {
                "name": "LDAP {SSHA}",
                "score": PREFIX_MATCH_BONUS + BASE64_BYTE_MATCH_BONUS,
                "probability_pct": PREFIX_MATCH_CONFIDENCE_PCT,
                "details": details + ["SSHA: SHA1 (20 bytes) + salt"],
                "notes": "LDAP Salted SHA1",
                "hashcat_mode": 111,
            }

    # Check exact byte lengths
    if byte_len in DECODED_BYTE_SIGNATURES:
        sigs = DECODED_BYTE_SIGNATURES[byte_len]
        best = sigs[0]
        return {
            "name": best[0],
            "score": BASE64_BYTE_MATCH_BONUS,
            "probability_pct": 80.0,
            "details": details + [f"Matches {best[0]} byte length"],
            "notes": best[2],
            "hashcat_mode": best[1],
        }

    return None


# ============================================================================
# SCORING ENGINE v2 - Main scoring logic
# ============================================================================
class ScoringEngine:
    """
    Smart Scoring Engine v2 - Implements 4-layer detection:
    Layer 1: Prefix matching (handled externally)
    Layer 2: Base64 binary analysis (handled externally)
    Layer 3: Entropy-based false positive filtering
    Layer 4: Strict length/charset enforcement
    """

    def __init__(self, input_string: str):
        """Initialize engine with input hash string."""
        self.original_input: str = input_string.strip()
        parsed = parse_hash_input(self.original_input)
        self.hash_part: str = parsed.hash_part
        self.salt_part: str = parsed.salt_part
        self.username: str = parsed.username
        self._entropy: float = calculate_shannon_entropy(self.hash_part)
        self._is_hex: bool = is_hex_string(self.hash_part)
        self._has_invalid_hex: bool = has_hex_invalid_chars(self.hash_part)
        self._hash_length: int = len(self.hash_part)

    def score_candidate(self, sig: Dict) -> Tuple[float, List[str], bool]:
        """
        Score a candidate signature against the input hash.
        Returns (score, details, is_disqualified).

        Implements:
        - Layer 3: Entropy filtering
        - Layer 4: Strict length/charset enforcement
        """
        score = 0.0
        details: List[str] = []
        s = self.hash_part

        # ================================================================
        # LAYER 4a: Strict Charset Enforcement
        # If signature expects "hex" and input has invalid hex chars -> score = 0
        # ================================================================
        charset = sig.get("charset", "")
        if charset in ("hex", "hex_upper"):
            if self._has_invalid_hex or not self._is_hex:
                return (
                    0.0,
                    ["Charset 'hex' violation: contains invalid characters"],
                    True,
                )

        # ================================================================
        # LAYER 4b: Strict Length Enforcement for short hashes
        # No tolerance (+/-2) for hashes under 40 characters
        # ================================================================
        sig_lengths = sig.get("lengths", [])
        if sig_lengths:
            exact_match = self._hash_length in sig_lengths

            if self._hash_length < SHORT_HASH_LENGTH_THRESHOLD:
                # STRICT mode: exact length match required for short hashes
                if not exact_match:
                    return (
                        0.0,
                        [f"Length {self._hash_length} != required {sig_lengths}"],
                        True,
                    )
                else:
                    bonus = sig.get("weight", 100)
                    score += bonus
                    details.append(
                        f"Length exact match ({self._hash_length}): +{bonus}"
                    )
            else:
                # For longer hashes, allow small tolerance
                if exact_match:
                    bonus = sig.get("weight", 100)
                    score += bonus
                    details.append(f"Length ({self._hash_length}): +{bonus}")
                else:
                    # Check tolerance for longer hashes only
                    for L in sig_lengths:
                        if abs(self._hash_length - L) <= 2:
                            bonus = sig.get("weight", 100) * 0.12
                            score += bonus
                            details.append(f"Near length (~{L}): +{bonus:.1f}")
                            break
                    else:
                        # No length match at all
                        return (
                            0.0,
                            [f"Length {self._hash_length} not in {sig_lengths}"],
                            True,
                        )

        # ================================================================
        # LAYER 3: Entropy-based false positive filtering
        # Penalize low-entropy strings matching high-entropy signatures
        # ================================================================
        sig_name_lower = sig.get("name", "").lower()
        is_complex_hash = any(
            x in sig_name_lower
            for x in ["argon2", "bcrypt", "scrypt", "pbkdf2", "yescrypt"]
        )

        if is_complex_hash:
            if self._entropy < MIN_ENTROPY_FOR_COMPLEX_HASH:
                penalty = ENTROPY_PENALTY_MULTIPLIER * (
                    MIN_ENTROPY_FOR_COMPLEX_HASH - self._entropy
                )
                score -= penalty
                details.append(
                    f"Low entropy ({self._entropy:.2f}) for complex hash: -{penalty:.1f}"
                )
                # If score goes very negative, disqualify
                if score < -100:
                    return 0.0, details + ["DISQUALIFIED: entropy too low"], True

        # General entropy check for hex hashes
        if charset == "hex" and self._entropy < ENTROPY_EXPECTED_HEX * 0.7:
            penalty = 20.0 * (1 - self._entropy / ENTROPY_EXPECTED_HEX)
            score -= penalty
            details.append(f"Low entropy for hex ({self._entropy:.2f}): -{penalty:.1f}")

        # ================================================================
        # Pattern matching bonus
        # ================================================================
        pattern = sig.get("pattern", "")
        if pattern:
            target = (
                self.hash_part
                if (self.salt_part or self.username)
                else self.original_input
            )
            pattern_matched = False
            try:
                if re.fullmatch(pattern, target, re.IGNORECASE):
                    pattern_matched = True
                    bonus = sig.get("weight", 100) * PATTERN_MATCH_MULTIPLIER
                    score += bonus
                    details.append(f"Pattern match: +{bonus:.1f}")
            except re.error:
                pass
            if not sig_lengths and not pattern_matched:
                return (
                    0.0,
                    ["Pattern-only signature did not match"],
                    True,
                )

        # ================================================================
        # Charset match bonus (if passed validation)
        # ================================================================
        if charset and charset in CHARSET_CHECKS:
            check_func = CHARSET_CHECKS[charset]
            if check_func(s):
                bonus = sig.get("weight", 100) * CHARSET_MATCH_MULTIPLIER
                score += bonus
                details.append(f"Charset '{charset}': +{bonus:.1f}")

        if score <= 0:
            return 0.0, details, False

        # ================================================================
        # Priority bonus
        # ================================================================
        priority = sig.get("priority", 50)
        priority_bonus = (priority - 50) * PRIORITY_BONUS_MULTIPLIER
        score += priority_bonus
        if abs(priority_bonus) > 0.1:
            details.append(f"Priority ({priority}): {priority_bonus:+.1f}")

        # ================================================================
        # NTLM heuristics
        # ================================================================
        heuristic_bonus = self._apply_ntlm_heuristics(sig, details)
        score += heuristic_bonus

        # ================================================================
        # Salt handling
        # ================================================================
        if score > 0:
            salt_pos = sig.get("salt_position", "none")
            requires_external_salt = salt_pos == "external" or (
                "$salt" in sig_name_lower and salt_pos != "internal"
            )

            if self.salt_part:
                if salt_pos == "external":
                    score *= EXTERNAL_SALT_BONUS_MULTIPLIER
                    details.append(
                        f"External salt detected: ×{EXTERNAL_SALT_BONUS_MULTIPLIER}"
                    )
                elif salt_pos == "internal":
                    score *= 0.7
                    details.append("Internal-salt format with external salt: ×0.7")
                else:
                    score *= UNEXPECTED_SALT_PENALTY
                    details.append(f"Salt unexpected: ×{UNEXPECTED_SALT_PENALTY}")
            else:
                if requires_external_salt:
                    score *= MISSING_EXTERNAL_SALT_PENALTY
                    details.append(
                        f"Requires external salt (none provided): ×{MISSING_EXTERNAL_SALT_PENALTY}"
                    )

        return max(score, 0.0), details, False

    def _apply_ntlm_heuristics(self, sig: Dict, details: List[str]) -> float:
        """Apply NTLM vs MD5 vs LM heuristics strictly for 32-hex raw hashes."""
        if not (self._hash_length == 32 and self._is_hex):
            return 0.0

        bonus = 0.0
        sig_name = sig.get("name", "").strip().lower()
        s_lower = self.hash_part.lower()

        if sig_name == "ntlm":
            # Pure uppercase hex (e.g. Mimikatz/Pwdump) is slightly more characteristic of NTLM
            if self.hash_part.isupper() and any(
                "A" <= ch <= "F" for ch in self.hash_part
            ):
                bonus += 5.0
                details.append("NTLM uppercase hex hint: +5.0")
        elif sig_name == "lm":
            # Empty LM half or repeated 16-char halves (e.g. aad3b435b51404ee...)
            if s_lower[:16] == s_lower[16:] or "aad3b435b51404ee" in s_lower:
                bonus += 15.0
                details.append("LM pattern hint: +15.0")
        elif sig_name == "md5":
            if re.search(r"(.)\1{4,}", s_lower):
                bonus -= 4.0
                details.append("MD5 less likely (repetition): -4.0")

        return bonus

    @property
    def entropy(self) -> float:
        """Get calculated entropy of the hash."""
        return self._entropy


def calibrate_probabilities(
    candidates: List[Dict[str, Any]], engine: ScoringEngine
) -> List[float]:
    """
    Compute calibrated probability estimates (0.0-100.0%) for sorted candidates.

    - Malformed or non-positive candidates receive 0.0%.
    - Unique structural pattern matches (non-hex, non-raw-base64 with no close
      competitor within 15% of top score) receive high confidence (95.0-96.0%).
    - Ambiguous raw hashes (pure hex, raw base64, or multi-candidate ties) use a
      Boltzmann/softmax share across all positive candidates plus an unknown/out-of-DB
      prior mass so sums remain strictly < 100%, single ambiguous raw candidates stay
      well below 65%, and order strictly matches score.
    """
    if not candidates:
        return []

    top = candidates[0]
    max_score = top.get("score", 0.0)
    if top.get("malformed") or max_score <= 0:
        return [0.0] * len(candidates)

    is_ambiguous_raw = engine._is_hex or is_valid_base64_not_hex(engine.hash_part)
    top_sig = top.get("sig", {})
    top_has_pattern = bool(top_sig.get("pattern")) and any(
        d.startswith("Pattern match:") for d in top.get("details", [])
    )
    no_close_competitor = (
        len(candidates) == 1 or candidates[1].get("score", 0.0) < max_score * 0.85
    )

    if not is_ambiguous_raw and top_has_pattern and no_close_competitor:
        if len(candidates) == 1:
            return [UNIQUE_STRUCTURAL_CONFIDENCE_PCT]
        rem_weights = [
            math.exp((c.get("score", 0.0) - max_score) / AMBIGUOUS_SOFTMAX_TEMPERATURE)
            if c.get("score", 0.0) > 0 and not c.get("malformed")
            else 0.0
            for c in candidates[1:]
        ]
        rem_denom = sum(rem_weights) + 1.0
        probs = [DOMINANT_STRUCTURAL_CONFIDENCE_PCT]
        for w in rem_weights:
            probs.append(round(3.0 * w / rem_denom, 2) if w > 0 else 0.0)
        return probs

    weights = [
        math.exp((c.get("score", 0.0) - max_score) / AMBIGUOUS_SOFTMAX_TEMPERATURE)
        if c.get("score", 0.0) > 0 and not c.get("malformed")
        else 0.0
        for c in candidates
    ]
    denom = sum(weights) + AMBIGUOUS_UNKNOWN_PRIOR_MASS
    return [round(100.0 * w / denom, 2) if w > 0 else 0.0 for w in weights]


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================
def detect_hash(
    input_str: str,
    signatures: List[Dict[str, Any]],
    top_k: int = MAX_CANDIDATES_DEFAULT,
) -> List[Dict[str, Any]]:
    """
    Detect hash type using Smart Scoring Engine v2.

    Detection order:
    1. LAYER 1: Check known prefixes (MCF, LDAP) - if match, return immediately
    2. LAYER 2: Base64 binary analysis - if confident, include in results
    3. LAYER 3+4: Score against signatures with entropy/length/charset checks
    """
    s = input_str.strip()
    parsed = parse_hash_input(s)
    if parsed.username:
        layer1_input = parsed.hash_part
        layer2_input = parsed.hash_part
    else:
        layer1_input = parsed.hash_part if not parsed.salt_part else s
        layer2_input = parsed.hash_part

    # ================================================================
    # LAYER 1: Known prefix check (highest priority)
    # ================================================================
    salted_blake2 = check_salted_blake2_prefix(layer1_input)
    if salted_blake2:
        engine = ScoringEngine(input_str)
        calibrated_probs = calibrate_probabilities(salted_blake2, engine)
        return [
            {
                "name": cand["name"],
                "score": round(cand["score"], 2),
                "probability_pct": prob,
                "details": cand["details"],
                "notes": cand["notes"],
                "hashcat_mode": cand["hashcat_mode"],
                "malformed": False,
            }
            for cand, prob in zip(salted_blake2[:top_k], calibrated_probs[:top_k])
        ]

    prefix_result = check_known_prefix(layer1_input)
    if prefix_result:
        # Return prefix match as the definitive answer
        return [prefix_result]

    # ================================================================
    # LAYER 2: Base64 binary analysis
    # ================================================================
    base64_result = analyze_base64_content(layer2_input)
    candidates = []
    if base64_result:
        candidates.append(base64_result)

    # ================================================================
    # LAYERS 3 & 4: Score against JSON signatures
    # ================================================================
    engine = ScoringEngine(input_str)

    # Pre-filter signatures by length (with some margin for longer hashes)
    hash_len = len(engine.hash_part)
    prefiltered_sigs = []
    for sig in signatures:
        lengths = sig.get("lengths", [])
        if lengths:
            if hash_len < SHORT_HASH_LENGTH_THRESHOLD:
                # Strict: must match exactly for short hashes
                if hash_len in lengths:
                    prefiltered_sigs.append(sig)
            else:
                # Allow tolerance for longer hashes
                if hash_len in lengths or any(abs(hash_len - L) <= 2 for L in lengths):
                    prefiltered_sigs.append(sig)
        elif sig.get("pattern"):
            prefiltered_sigs.append(sig)

    for sig in prefiltered_sigs:
        score, details, is_disqualified = engine.score_candidate(sig)

        if is_disqualified:
            continue

        if score > 0:
            candidates.append(
                {
                    "sig": sig,
                    "score": score,
                    "details": details,
                    "name": sig["name"],
                    "notes": sig.get("notes", ""),
                    "hashcat_mode": sig.get("hashcat_mode"),
                }
            )

    # Sort by score
    candidates.sort(key=lambda x: x.get("score", 0), reverse=True)
    if not candidates:
        return []

    # Calibrate probabilities across all qualifying candidates before top_k slicing
    calibrated_probs = calibrate_probabilities(candidates, engine)

    # Format output
    output = []
    for cand, prob in zip(candidates[:top_k], calibrated_probs[:top_k]):
        output.append(
            {
                "name": cand.get("name", cand.get("sig", {}).get("name", "Unknown")),
                "score": round(cand.get("score", 0), 2),
                "probability_pct": prob,
                "details": cand.get("details", []),
                "notes": cand.get("notes", ""),
                "hashcat_mode": cand.get("hashcat_mode"),
                "malformed": cand.get("malformed", False),
            }
        )

    return output


# ------------------ Legacy Compatibility ------------------
def score_candidate(hash_str: str, sig: Dict) -> Tuple[float, List[str]]:
    """Legacy wrapper for backward compatibility."""
    engine = ScoringEngine(hash_str)
    score, details, _ = engine.score_candidate(sig)
    return score, details


def apply_ntlm_heuristics(hash_str: str, sig: Dict, details: List[str]) -> float:
    """Legacy wrapper for NTLM heuristics."""
    engine = ScoringEngine(hash_str)
    return engine._apply_ntlm_heuristics(sig, details)


# ------------------ Signature Management ------------------
def load_signatures() -> List[Dict[str, Any]]:
    """Load hash signatures from JSON file."""
    if not os.path.exists(SIGNATURES_FILE):
        console.print(
            f"[bold red]Critical Error: Signatures file "
            f"'{os.path.basename(SIGNATURES_FILE)}' not found.[/bold red]"
        )
        sys.exit(1)
    try:
        with open(SIGNATURES_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        console.print(
            f"[bold red]Error: Could not load signatures file "
            f"'{os.path.basename(SIGNATURES_FILE)}' ({e}).[/bold red]"
        )
        sys.exit(1)


# ------------------ Output & Helpers ------------------
@lru_cache(maxsize=1)
def find_rockyou_wordlist() -> str:
    """
    Locate an unpacked rockyou.txt wordlist on the system.
    Checks standard paths first, then fast plocate/locate with a short timeout.
    Never selects compressed (.gz/.tar.gz) archives or runs os.walk('/').
    Falls back to '/path/to/wordlist.txt' if not found.
    """
    candidate_paths = list(ROCKYOU_COMMON_PATHS) + [
        os.path.expanduser("~/wordlists/rockyou.txt"),
        os.path.expanduser("~/rockyou.txt"),
        os.path.join(SCRIPT_DIR, "rockyou.txt"),
    ]
    for path in candidate_paths:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            return path

    for cmd_name in ("plocate", "locate"):
        exe = shutil.which(cmd_name)
        if not exe:
            continue
        try:
            proc = subprocess.run(
                [exe, "-l", "10", "-b", "rockyou.txt"],
                capture_output=True,
                text=True,
                timeout=LOCATE_TIMEOUT_SECONDS,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    cand = line.strip()
                    if (
                        cand
                        and os.path.basename(cand) == "rockyou.txt"
                        and os.path.isfile(cand)
                        and os.access(cand, os.R_OK)
                    ):
                        return cand
        except (subprocess.SubprocessError, OSError):
            continue

    return ROCKYOU_FALLBACK_PATH


def gen_hashcat_cmd(hash_str: str, best_candidate: Dict) -> str:
    """Generate a sample hashcat command with auto-detected wordlist and safe quoting."""
    if best_candidate.get("malformed"):
        return f"# Invalid or truncated hash for {best_candidate['name']}. Cannot generate hashcat command."
    mode = best_candidate.get("hashcat_mode")
    if mode is None:
        return f"# No certain hashcat mode for {best_candidate['name']}. Please verify manually."

    parsed = parse_hash_input(hash_str)
    # Strip username for user:hash inputs, preserve hash:salt and multi-colon hashes
    cmd_hash = parsed.hash_part if parsed.username else hash_str.strip()
    escaped_hash = cmd_hash.replace("'", "'\"'\"'")
    quoted_hash = f"'{escaped_hash}'"
    wordlist = find_rockyou_wordlist()
    return f"hashcat -m {mode} -a 0 {quoted_hash} {shlex.quote(wordlist)}"


HELP_TEXT = f"""hashmap v{__version__} — Smart Hash Identifier + Hashcat Helper

Smart Scoring Engine v2 Features:
  * Layer 1: High-priority prefix matching for MCF/LDAP (+500 bonus)
  * Layer 2: Base64 binary analysis (decoded byte length detection)
  * Layer 3: Shannon entropy filtering (false positive prevention)
  * Layer 4: Strict length/charset enforcement (no tolerance < 40 chars)

Usage:
  hashmap <hash>
  hashmap '$2y$10$...'   Use single quotes '...' for hashes with '$'
                         (double quotes "..." expand '$' in the shell).
  hashmap -f <hash_file>
  cat hashes.txt | hashmap

Output Options:
  --json                 Output in JSON format.
  --hashcat-only         Print only the best hashcat mode (-m).
  --cmd                  Print a suggested hashcat command.
  -k, --top              Show top K candidates (default: 10).
  -v, --verbose          Show detailed scoring information.

Filtering & Accuracy:
  --tolerance <%>        Candidates within N% of top score (def: 15.0).
  --strict               Show only the best match (ignores tolerance).
  --min-weight <N>       Ignore signatures with weight lower than N.
"""


def print_help_and_exit(parser: argparse.ArgumentParser) -> None:
    """Display help message and exit."""
    if RICH_AVAILABLE:
        help_markup = (
            f"[bold]hashmap v{__version__} — Smart Hash Identifier + Hashcat Helper[/bold]\n\n"
            "[bold yellow]Smart Scoring Engine v2 Features[/bold yellow]\n"
            "  [cyan]•[/cyan] Layer 1: High-priority prefix matching for MCF/LDAP (+500 bonus)\n"
            "  [cyan]•[/cyan] Layer 2: Base64 binary analysis (decoded byte length detection)\n"
            "  [cyan]•[/cyan] Layer 3: Shannon entropy filtering (false positive prevention)\n"
            "  [cyan]•[/cyan] Layer 4: Strict length/charset enforcement (no tolerance < 40 chars)\n\n"
            "[bold yellow]Usage[/bold yellow]\n"
            "  [bold green]hashmap <hash>[/bold green]\n"
            "  [bold green]hashmap '$2y$10$...'[/bold green]   Use single quotes '...' for hashes with '$'\n"
            "                         (double quotes \"...\" expand '$' in the shell).\n"
            "  [bold green]hashmap -f <hash_file>[/bold green]\n"
            "  [bold green]cat hashes.txt | hashmap[/bold green]\n\n"
            "[bold yellow]Output Options[/bold yellow]\n"
            "  [bold cyan]--json[/bold cyan]                 Output in JSON format.\n"
            "  [bold cyan]--hashcat-only[/bold cyan]         Print only the best hashcat mode (-m).\n"
            "  [bold cyan]--cmd[/bold cyan]                  Print a suggested hashcat command.\n"
            "  [bold cyan]-k, --top[/bold cyan]              Show top K candidates (default: 10).\n"
            "  [bold cyan]-v, --verbose[/bold cyan]          Show detailed scoring information.\n\n"
            "[bold yellow]Filtering & Accuracy[/bold yellow]\n"
            "  [bold cyan]--tolerance <%>[/bold cyan]        Candidates within N% of top score (def: 15.0).\n"
            "  [bold cyan]--strict[/bold cyan]               Show only the best match (ignores tolerance).\n"
            "  [bold cyan]--min-weight <N>[/bold cyan]       Ignore signatures with weight lower than N."
        )
        console.print(
            Panel(
                help_markup,
                title=f"[bold cyan]hashmap v{__version__} — Help[/bold cyan]",
                expand=False,
                border_style="cyan",
                padding=(1, 2),
            )
        )
    else:
        print(HELP_TEXT)
    sys.exit(0)


def pretty_print_results(
    hash_str: str, candidates: List[Dict[str, Any]], verbose: bool
) -> None:
    """Pretty print detection results using rich tables."""
    if not candidates:
        console.print(f"[yellow]Could not identify hash: {hash_str}[/yellow]")
        return

    has_malformed = any(c.get("malformed") for c in candidates)

    if RICH_AVAILABLE:
        if has_malformed:
            console.print(
                "[yellow]WARNING: Input appears to be truncated or malformed.[/yellow]"
            )
        title = (
            f"[bold]Analysis for: [white]"
            f"{hash_str if len(hash_str) < 80 else hash_str[:77] + '...'}[/white][/bold]"
        )
        table = Table(show_header=True, header_style="bold magenta", title=title)
        table.add_column("#", style="dim", width=2)
        table.add_column("Algorithm", style="bold", min_width=20)
        table.add_column("Mode", style="cyan", width=8)
        table.add_column("Score", style="yellow", width=8)
        table.add_column("Prob", style="green", width=7)
        if verbose:
            table.add_column("Scoring Details", style="white", min_width=30)
        table.add_column("Notes", style="dim")

        for i, c in enumerate(candidates, 1):
            mode = (
                f"-m {c['hashcat_mode']}"
                if c.get("hashcat_mode") is not None
                else "N/A"
            )
            score = "INVALID" if c.get("malformed") else f"{c['score']:.1f}"
            prob = "0.0%" if c.get("malformed") else f"{c['probability_pct']:.1f}%"
            row_items = [str(i), c["name"], mode, score, prob]
            if verbose:
                row_items.append(", ".join(c["details"]))
            row_items.append(c["notes"])
            table.add_row(*row_items)
        console.print(table)
    else:
        print(f"\n--- Analysis for: {hash_str} ---")
        if has_malformed:
            print("WARNING: Input appears to be truncated or malformed.")
        for i, c in enumerate(candidates, 1):
            mode = (
                f"-m {c['hashcat_mode']}"
                if c.get("hashcat_mode") is not None
                else "N/A"
            )
            score_display = "INVALID" if c.get("malformed") else f"{c['score']:.1f}"
            prob_display = "0.0%" if c.get("malformed") else f"{c['probability_pct']:.1f}%"
            print(f"{i}. {c['name']} (Score: {score_display}, Prob: {prob_display})")
            print(f"   Mode: {mode} | Notes: {c['notes']}")
        print("-" * (22 + len(hash_str)))


# ------------------ CLI Main ------------------
def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description=f"hashmap v{__version__} — Smart Hash Identifier", add_help=False
    )
    parser.add_argument("hashes", nargs="*", help="One or more hashes to identify")
    parser.add_argument("-f", "--file", help="File with one hash per line")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument(
        "-k",
        "--top",
        type=int,
        default=MAX_CANDIDATES_DEFAULT,
        help=f"Show top K candidates (default: {MAX_CANDIDATES_DEFAULT})",
    )
    parser.add_argument(
        "--hashcat-only", action="store_true", help="Print only the best hashcat mode"
    )
    parser.add_argument(
        "--cmd", action="store_true", help="Generate a sample hashcat command"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Show detailed scoring information"
    )
    parser.add_argument(
        "--tolerance",
        type=float,
        default=15.0,
        help="Show candidates within N%% of top score (def: 15%%)",
    )
    parser.add_argument(
        "--strict", action="store_true", help="Show only best match (ignores tolerance)"
    )
    parser.add_argument(
        "--min-weight", type=int, default=0, help="Ignore signatures with weight < N"
    )
    parser.add_argument(
        "-h", "--help", action="store_true", help="Show this help message"
    )
    args = parser.parse_args()

    if args.help or (len(sys.argv) == 1 and sys.stdin.isatty()):
        print_help_and_exit(parser)

    signatures = load_signatures()

    # Filter signatures by weight if specified
    if args.min_weight > 0:
        signatures = [s for s in signatures if s.get("weight", 0) >= args.min_weight]

    all_hashes = args.hashes

    # Load hashes from file
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
                all_hashes.extend(
                    [line.strip() for line in f if is_valid_hash_line(line)]
                )
        except FileNotFoundError:
            console.print(f"[bold red]Error: File not found: {args.file}[/bold red]")
            sys.exit(1)
    elif not sys.stdin.isatty():
        stdin_data = sys.stdin.read()
        all_hashes.extend(
            [
                line.strip()
                for line in stdin_data.splitlines()
                if is_valid_hash_line(line)
            ]
        )

    all_hashes = [h for h in all_hashes if is_valid_hash_line(h)]

    if not all_hashes:
        console.print("[yellow]No valid hashes provided. Use -h for help.[/yellow]")
        sys.exit(0)

    results_json = {}
    for hash_str in all_hashes:
        if not hash_str:
            continue

        candidates = detect_hash(hash_str, signatures, top_k=args.top)

        if not candidates:
            if not args.json:
                console.print(f"[yellow]Could not identify hash: {hash_str}[/yellow]")
            continue

        # Apply tolerance or strict mode
        if args.strict:
            final_candidates = candidates[:1]
        else:
            final_candidates = get_similar_candidates(candidates, args.tolerance)

        if not final_candidates:
            if not args.json:
                console.print(
                    f"[yellow]No candidates for hash: {hash_str} within tolerance[/yellow]"
                )
            continue

        best_candidate = final_candidates[0]

        if args.json:
            results_json[hash_str] = final_candidates
        elif args.hashcat_only:
            mode_val = best_candidate.get("hashcat_mode")
            print(mode_val if mode_val is not None else "N/A")
        elif args.cmd:
            print(gen_hashcat_cmd(hash_str, best_candidate))
        else:
            pretty_print_results(hash_str, final_candidates, args.verbose)

    if args.json:
        print(json.dumps(results_json, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
