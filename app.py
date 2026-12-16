
from flask import Flask, render_template, request
from urllib.parse import urlparse
import ipaddress
import re

app = Flask(__name__)


def analyse_url(url):
    score = 0
    details = []

    url = url.strip()

    if not url:
        return {
            "status": "Invalid URL",
            "score": 0,
            "details": ["Please enter a URL."]
        }

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""

    if not host or "." not in host:
        return {
            "status": "Invalid URL",
            "score": 0,
            "details": ["Invalid URL format."]
        }

    if parsed.scheme != "https":
        score += 15
        details.append("HTTPS is not used.")
    else:
        details.append("HTTPS detected.")

    if "@" in url:
        score += 20
        details.append("URL contains an @ symbol.")

    if len(url) > 75:
        score += 10
        details.append("URL is unusually long.")

    try:
        ipaddress.ip_address(host)
        score += 25
        details.append("Host uses an IP address.")
    except ValueError:
        details.append("Host is not a plain IP address.")

    if host.startswith("xn--") or ".xn--" in host:
        score += 15
        details.append("Punycode hostname detected.")

    if host.count(".") >= 4:
        score += 10
        details.append("Many subdomains detected.")

    keywords = [
        "login", "verify", "account",
        "secure", "update", "password"
    ]

    found = [word for word in keywords if word in url.lower()]

    if found:
        score += 10
        details.append("Sensitive keywords: " + ", ".join(found))

    score = min(score, 100)

    status = "Suspicious" if score >= 40 else "No obvious warning signs"

    return {
        "status": status,
        "score": score,
        "details": details
    }


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    entered_url = ""

    if request.method == "POST":
        entered_url = request.form.get("url", "")
        result = analyse_url(entered_url)

    return render_template(
        "index.html",
        result=result,
        entered_url=entered_url
    )


if __name__ == "__main__":
    app.run(debug=True)
