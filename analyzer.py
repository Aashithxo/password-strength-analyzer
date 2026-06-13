"""
core/analyzer.py
================
Password Strength Analyzer Engine
Handles all password analysis, scoring, and feedback generation.

Author: Password Strength Analyzer
"""

import re
import math
import string
from dataclasses import dataclass, field
from typing import List, Tuple


# ─── Common weak passwords (top patterns to detect) ───────────────────────────
COMMON_PASSWORDS = {
    "password", "123456", "password1", "qwerty", "abc123", "letmein",
    "monkey", "master", "dragon", "111111", "baseball", "iloveyou",
    "trustno1", "sunshine", "princess", "welcome", "shadow", "superman",
    "michael", "football", "admin", "login", "hello", "pass", "test",
    "guest", "access", "root", "toor", "changeme", "secret",
    "1234567890", "12345678", "1234567", "123456789", "password123",
}

# Character set sizes used for entropy calculation
CHARSET_SIZES = {
    "lowercase": 26,
    "uppercase": 26,
    "digits": 10,
    "special": 32,
}


@dataclass
class AnalysisResult:
    """Complete result of a password analysis."""
    password: str = ""
    score: int = 0                          # 0–100
    strength_label: str = "Weak"           # Weak / Medium / Strong / Very Strong
    strength_color: str = "#ef4444"        # Hex color for UI
    entropy_bits: float = 0.0              # Bits of entropy
    entropy_label: str = "Very Low"        # Human-readable entropy tier
    crack_time: str = "Instant"            # Estimated crack time

    # Per-criterion flags
    length_ok: bool = False
    has_uppercase: bool = False
    has_lowercase: bool = False
    has_digits: bool = False
    has_special: bool = False
    no_common: bool = True
    no_repeats: bool = True
    no_sequences: bool = True

    # Detailed counts
    length: int = 0
    uppercase_count: int = 0
    lowercase_count: int = 0
    digit_count: int = 0
    special_count: int = 0

    suggestions: List[str] = field(default_factory=list)
    positive_notes: List[str] = field(default_factory=list)


class PasswordAnalyzer:
    """
    Main analysis class.
    Scores a password across multiple independent criteria and
    aggregates them into a 0–100 score.
    """

    # ── Scoring weights (must sum to 100) ──────────────────────────────────
    WEIGHTS = {
        "length":     30,
        "uppercase":   8,
        "lowercase":   8,
        "digits":      8,
        "special":    16,
        "no_common":  15,
        "no_repeats":  8,
        "no_sequence": 7,
    }

    def analyze(self, password: str) -> AnalysisResult:
        """Run all checks and return a fully populated AnalysisResult."""
        result = AnalysisResult(password=password)

        if not password:
            result.suggestions.append("Enter a password to begin analysis.")
            return result

        # ── Populate raw counts ────────────────────────────────────────────
        result.length = len(password)
        result.uppercase_count = sum(1 for c in password if c.isupper())
        result.lowercase_count = sum(1 for c in password if c.islower())
        result.digit_count     = sum(1 for c in password if c.isdigit())
        result.special_count   = sum(1 for c in password
                                     if c in string.punctuation or
                                     (not c.isalnum() and not c.isspace()))

        # ── Run each criterion check ───────────────────────────────────────
        result.has_uppercase = result.uppercase_count > 0
        result.has_lowercase = result.lowercase_count > 0
        result.has_digits    = result.digit_count > 0
        result.has_special   = result.special_count > 0
        result.no_common     = not self._is_common(password)
        result.no_repeats    = not self._has_excessive_repeats(password)
        result.no_sequences  = not self._has_sequences(password)
        result.length_ok     = result.length >= 8

        # ── Calculate aggregate score ──────────────────────────────────────
        result.score = self._calculate_score(result)

        # ── Entropy ────────────────────────────────────────────────────────
        result.entropy_bits  = self._calculate_entropy(result)
        result.entropy_label = self._entropy_label(result.entropy_bits)
        result.crack_time    = self._estimate_crack_time(result.entropy_bits)

        # ── Strength label & color ─────────────────────────────────────────
        result.strength_label, result.strength_color = \
            self._strength_from_score(result.score)

        # ── User-facing feedback ───────────────────────────────────────────
        result.suggestions    = self._build_suggestions(result)
        result.positive_notes = self._build_positives(result)

        return result

    # ──────────────────────────────────────────────────────────────────────────
    # Scoring helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _calculate_score(self, r: AnalysisResult) -> int:
        """
        Weighted scoring across 8 criteria.
        Length is graded on a curve (not binary), everything else binary.
        """
        score = 0

        # Length: graduated from 0 → full weight at 16+ chars
        length_score = min(r.length / 16, 1.0) * self.WEIGHTS["length"]
        # Bonus for very long passwords
        if r.length >= 20:
            length_score = min(length_score * 1.1, self.WEIGHTS["length"])
        score += length_score

        # Binary criteria
        if r.has_uppercase: score += self.WEIGHTS["uppercase"]
        if r.has_lowercase: score += self.WEIGHTS["lowercase"]
        if r.has_digits:    score += self.WEIGHTS["digits"]
        if r.has_special:   score += self.WEIGHTS["special"]
        if r.no_common:     score += self.WEIGHTS["no_common"]
        if r.no_repeats:    score += self.WEIGHTS["no_repeats"]
        if r.no_sequences:  score += self.WEIGHTS["no_sequence"]

        # Penalty: very short passwords are capped
        if r.length < 6:
            score = min(score, 15)
        elif r.length < 8:
            score = min(score, 35)

        return max(0, min(100, round(score)))

    # ──────────────────────────────────────────────────────────────────────────
    # Pattern detection
    # ──────────────────────────────────────────────────────────────────────────

    def _is_common(self, password: str) -> bool:
        """Check against known weak passwords (case-insensitive)."""
        return password.lower() in COMMON_PASSWORDS

    def _has_excessive_repeats(self, password: str) -> bool:
        """
        Detect runs of the same character (e.g. 'aaaa', '1111').
        Flags if any character repeats 3+ times consecutively.
        """
        return bool(re.search(r'(.)\1{2,}', password))

    def _has_sequences(self, password: str) -> bool:
        """
        Detect keyboard walks or alphabetic/numeric sequences.
        Examples: 'abcd', '1234', 'qwerty'.
        """
        lower = password.lower()
        sequences = [
            "abcdefghijklmnopqrstuvwxyz",
            "zyxwvutsrqponmlkjihgfedcba",
            "0123456789",
            "9876543210",
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm",
            "poiuytrewq",
        ]
        for seq in sequences:
            # Flag if any 4-char substring from the sequence appears
            for i in range(len(seq) - 3):
                if seq[i:i+4] in lower:
                    return True
        return False

    # ──────────────────────────────────────────────────────────────────────────
    # Entropy calculation
    # ──────────────────────────────────────────────────────────────────────────

    def _calculate_entropy(self, r: AnalysisResult) -> float:
        """
        Shannon-style entropy: H = L × log2(N)
        where L = password length, N = size of the character pool used.
        """
        if r.length == 0:
            return 0.0

        pool = 0
        if r.has_lowercase: pool += CHARSET_SIZES["lowercase"]
        if r.has_uppercase: pool += CHARSET_SIZES["uppercase"]
        if r.has_digits:    pool += CHARSET_SIZES["digits"]
        if r.has_special:   pool += CHARSET_SIZES["special"]

        if pool == 0:
            return 0.0

        return r.length * math.log2(pool)

    def _entropy_label(self, bits: float) -> str:
        if bits < 28:  return "Very Low"
        if bits < 36:  return "Low"
        if bits < 60:  return "Moderate"
        if bits < 80:  return "High"
        return "Very High"

    def _estimate_crack_time(self, bits: float) -> str:
        """
        Estimate offline brute-force time at 10 billion guesses/second
        (modern GPU hash cracking).
        """
        guesses = 2 ** bits
        rate    = 10_000_000_000  # 10B guesses/sec

        seconds = guesses / rate
        if seconds < 1:        return "Instant"
        if seconds < 60:       return f"{seconds:.0f} seconds"
        if seconds < 3600:     return f"{seconds/60:.0f} minutes"
        if seconds < 86400:    return f"{seconds/3600:.0f} hours"
        if seconds < 2592000:  return f"{seconds/86400:.0f} days"
        if seconds < 31536000: return f"{seconds/2592000:.0f} months"
        years = seconds / 31536000
        if years < 1_000:      return f"{years:.0f} years"
        if years < 1_000_000:  return f"{years/1000:.0f} thousand years"
        return "Millions+ years"

    # ──────────────────────────────────────────────────────────────────────────
    # Strength label mapping
    # ──────────────────────────────────────────────────────────────────────────

    def _strength_from_score(self, score: int) -> Tuple[str, str]:
        """Return (label, hex_color) based on score."""
        if score < 30:   return "Weak",        "#ef4444"   # red
        if score < 55:   return "Medium",      "#f97316"   # orange
        if score < 75:   return "Strong",      "#22c55e"   # green
        return               "Very Strong",    "#6366f1"   # indigo

    # ──────────────────────────────────────────────────────────────────────────
    # Feedback generation
    # ──────────────────────────────────────────────────────────────────────────

    def _build_suggestions(self, r: AnalysisResult) -> List[str]:
        tips = []
        if r.length < 8:
            tips.append(f"Use at least 8 characters (currently {r.length}).")
        elif r.length < 12:
            tips.append("Aim for 12+ characters for stronger protection.")
        if not r.has_uppercase:
            tips.append("Add uppercase letters (A–Z).")
        if not r.has_lowercase:
            tips.append("Add lowercase letters (a–z).")
        if not r.has_digits:
            tips.append("Include at least one number (0–9).")
        if not r.has_special:
            tips.append("Add special characters (!@#$%^&*…).")
        if not r.no_common:
            tips.append("Avoid common or easily guessed passwords.")
        if not r.no_repeats:
            tips.append("Remove repeated characters (e.g. 'aaa', '111').")
        if not r.no_sequences:
            tips.append("Avoid sequences like 'abc', '123', or 'qwerty'.")
        if not tips:
            tips.append("Great password! Consider using a password manager to store it safely.")
        return tips

    def _build_positives(self, r: AnalysisResult) -> List[str]:
        notes = []
        if r.length >= 16:      notes.append(f"Excellent length ({r.length} chars).")
        elif r.length >= 12:    notes.append(f"Good length ({r.length} chars).")
        if r.has_uppercase:     notes.append("Contains uppercase letters.")
        if r.has_lowercase:     notes.append("Contains lowercase letters.")
        if r.has_digits:        notes.append("Contains numbers.")
        if r.has_special:       notes.append(f"Contains special characters ({r.special_count}).")
        if r.no_common:         notes.append("Not a commonly used password.")
        if r.no_repeats:        notes.append("No excessive character repetition.")
        if r.no_sequences:      notes.append("No predictable keyboard sequences.")
        return notes
