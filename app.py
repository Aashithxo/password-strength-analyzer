"""
app.py
======
Flask application entry point for the Password Strength Analyzer.
Exposes a single-page UI and a JSON API endpoint for real-time analysis.
"""

from flask import Flask, render_template, jsonify, request
from core.analyzer import PasswordAnalyzer

app = Flask(__name__)
analyzer = PasswordAnalyzer()


@app.route("/")
def index():
    """Serve the main single-page application."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    POST /api/analyze
    Body: { "password": "<string>" }
    Returns: JSON with full analysis result.
    """
    data     = request.get_json(silent=True) or {}
    password = data.get("password", "")

    # Guard: accept only strings, cap at 512 chars for safety
    if not isinstance(password, str):
        return jsonify({"error": "Invalid input"}), 400
    password = password[:512]

    result = analyzer.analyze(password)

    return jsonify({
        "score":          result.score,
        "strength_label": result.strength_label,
        "strength_color": result.strength_color,
        "entropy_bits":   round(result.entropy_bits, 1),
        "entropy_label":  result.entropy_label,
        "crack_time":     result.crack_time,
        "length":         result.length,
        "criteria": {
            "length_ok":    result.length_ok,
            "uppercase":    result.has_uppercase,
            "lowercase":    result.has_lowercase,
            "digits":       result.has_digits,
            "special":      result.has_special,
            "no_common":    result.no_common,
            "no_repeats":   result.no_repeats,
            "no_sequences": result.no_sequences,
        },
        "counts": {
            "length":    result.length,
            "uppercase": result.uppercase_count,
            "lowercase": result.lowercase_count,
            "digits":    result.digit_count,
            "special":   result.special_count,
        },
        "suggestions":    result.suggestions,
        "positive_notes": result.positive_notes,
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
