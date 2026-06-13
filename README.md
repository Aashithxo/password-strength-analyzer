# 🔐 PassGuard — Password Strength Analyzer

A professional, real-time password strength analyzer built with **Python + Flask**.
Designed as an academic/interview-ready project demonstrating clean architecture,
cybersecurity principles, and modern UI engineering.

---

## Features

| Feature | Detail |
|---|---|
| Real-time analysis | Debounced API call on every keystroke (160 ms) |
| Strength score | 0–100 weighted algorithm across 8 criteria |
| Strength levels | Weak / Medium / Strong / Very Strong |
| Entropy calculation | Shannon-style bits (H = L × log₂N) |
| Crack time estimate | Offline GPU attack at 10 B guesses/sec |
| 8-criterion checklist | Length, case, digits, special chars, common passwords, repeats, sequences |
| Visual meter | Animated fill bar with hue shift (red → indigo) |
| Password toggle | Show/hide with eye icon |
| Suggestions | Specific, actionable improvement tips |
| Positive notes | Acknowledges what the user got right |
| Explainer panel | Score algorithm breakdown, expandable |
| Zero storage | No password is ever logged or stored |

---

## Project Structure

```
password-strength-analyzer/
├── app.py                  # Flask entry point + /api/analyze route
├── requirements.txt
├── README.md
├── core/
│   ├── __init__.py
│   └── analyzer.py         # PasswordAnalyzer class + AnalysisResult dataclass
├── templates/
│   └── index.html          # Single-page HTML UI
└── static/
    ├── css/
    │   └── style.css       # Dark terminal aesthetic, CSS custom properties
    └── js/
        └── main.js         # Fetch, debounce, DOM update logic
```

---

## Installation & Usage

### Prerequisites
- Python 3.10+
- pip

### Steps

```bash
# 1. Clone / unzip the project
cd password-strength-analyzer

# 2. (Optional) create a virtual environment
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the Flask development server
python app.py

# 5. Open your browser
#    http://localhost:5000
```

---

## Scoring Algorithm

The score is a **weighted sum** of 8 independent criteria, capped at 100.

```
Score = Σ (criterion_weight × criterion_passed)
```

| Criterion | Weight | Type | Notes |
|---|---|---|---|
| Length | 30 | Graduated | Full weight at 16+ chars; proportional below |
| Special characters | 16 | Binary | Any of !@#$%^&*… |
| Not a common password | 15 | Binary | Checked against ~30 top weak passwords |
| Uppercase letters | 8 | Binary | At least one A–Z |
| Lowercase letters | 8 | Binary | At least one a–z |
| Numbers | 8 | Binary | At least one 0–9 |
| No excessive repeats | 8 | Binary | Flags 3+ consecutive identical chars |
| No keyboard sequences | 7 | Binary | Flags 4-char walks (abcd, 1234, qwerty…) |

**Penalties:** Passwords under 6 chars are capped at 15; under 8 chars capped at 35.

---

## Entropy Formula

```
H = L × log₂(N)
```

- **H** = entropy in bits  
- **L** = password length  
- **N** = size of the character pool used (lowercase=26, uppercase=26, digits=10, special=32)

| Entropy (bits) | Label | Example crack time |
|---|---|---|
| < 28 | Very Low | Instant |
| 28–36 | Low | Seconds |
| 36–60 | Moderate | Minutes–days |
| 60–80 | High | Months–years |
| 80+ | Very High | Millions+ years |

Crack time assumes offline brute-force at **10 billion guesses/second** (modern GPU).

---

## API Reference

### `POST /api/analyze`

**Request body:**
```json
{ "password": "MyP@ssw0rd!" }
```

**Response:**
```json
{
  "score": 78,
  "strength_label": "Strong",
  "strength_color": "#22c55e",
  "entropy_bits": 65.5,
  "entropy_label": "High",
  "crack_time": "3 years",
  "length": 11,
  "criteria": {
    "length_ok": true,
    "uppercase": true,
    "lowercase": true,
    "digits": true,
    "special": true,
    "no_common": true,
    "no_repeats": true,
    "no_sequences": true
  },
  "counts": {
    "length": 11,
    "uppercase": 1,
    "lowercase": 7,
    "digits": 1,
    "special": 1
  },
  "suggestions": ["Aim for 12+ characters for stronger protection."],
  "positive_notes": ["Contains uppercase letters.", "Contains special characters (1)."]
}
```

---

## Future Enhancements

1. **Haveibeenpwned integration** — check if the password appears in known data breaches (k-anonymity model; no full hash sent).
2. **Passphrase generator** — suggest secure multi-word passphrases (Diceware-style).
3. **Zxcvbn integration** — use Dropbox's realistic-strength estimator as a second opinion.
4. **Dark/light theme toggle** — extend CSS custom properties.
5. **Clipboard detection** — warn when a password is pasted (possible clipboard snooping risk).
6. **Password history** — compare multiple candidates side-by-side.
7. **Export report** — generate a PDF summary of the analysis.
8. **Dockerize** — add `Dockerfile` + `docker-compose.yml` for one-command deploy.
9. **Unit test suite** — `pytest` coverage for `PasswordAnalyzer` edge cases.
10. **WCAG 2.1 audit** — full keyboard navigation and screen-reader support.

---

## Security Notes

- All analysis happens **server-side**; the password travels over localhost only.
- **No passwords are logged, stored, or transmitted** to any third party.
- Input is capped at 512 characters to prevent DoS via huge payloads.
- The API rejects non-string inputs with a 400 error.

---

## License

MIT — free for academic, personal, and commercial use.
