import re
from urllib.parse import urlparse

import streamlit as st


# ---------- Helper functions ----------

def extract_urls(text: str):
    url_pattern = r"(https?://[^\s]+)"
    return re.findall(url_pattern, text)


def is_suspicious_url(url: str):
    parsed = urlparse(url)
    host = parsed.netloc.lower()

    # IP address in URL
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return True

    # URL shorteners / common suspicious domains
    shorteners = [
        "bit.ly", "tinyurl.com", "goo.gl", "t.co",
        "ow.ly", "buff.ly", "is.gd", "cutt.ly"
    ]
    if any(s in host for s in shorteners):
        return True

    # Very long domain or path often looks fishy
    if len(host) > 40 or len(parsed.path) > 60:
        return True

    return False


def analyze_sender(sender: str):
    score = 0
    reasons = []

    sender = sender.strip()
    if not sender:
        return score, reasons

    # Basic pattern check
    if "@" not in sender:
        score += 10
        reasons.append("Sender email address is malformed or missing '@' symbol.")
        return score, reasons

    name, domain = sender.split("@", 1)
    domain = domain.lower()

    # Free email providers often used in scams
    free_domains = [
        "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com"
    ]
    if domain in free_domains:
        reasons.append(
            "Email is sent from a free email provider (often abused in phishing)."
        )
        score += 10

    # Suspicious: many digits / random characters in local part
    if len(re.findall(r"\d", name)) >= 4:
        reasons.append(
            "Sender name has many numbers, which is common in fake accounts."
        )
        score += 10

    # Generic names
    generic_keywords = ["support", "service", "admin", "helpdesk", "noreply"]
    if any(g in name.lower() for g in generic_keywords) and domain in free_domains:
        reasons.append(
            "Generic support name from a free provider – may be impersonating a company."
        )
        score += 10

    return score, reasons


def analyze_text(subject: str, body: str):
    text = (subject + " " + body).lower()
    score = 0
    reasons = []
    suggestions = []

    # Urgency / pressure words
    urgent_words = [
        "urgent", "immediately", "asap", "act now", "last warning",
        "suspend", "suspended", "verify now", "final notice"
    ]
    if any(w in text for w in urgent_words):
        score += 15
        reasons.append("Uses urgency / threat language to force quick action.")
        suggestions.append("Be careful with emails that pressure you to act quickly.")

    # Credential / money requests
    sensitive_words = [
        "password", "otp", "one-time", "pin", "login", "account details",
        "bank", "credit card", "debit card", "cvv", "ssn"
    ]
    if any(w in text for w in sensitive_words):
        score += 20
        reasons.append("Asks for sensitive information (passwords, banking, OTP, etc.).")
        suggestions.append("Legitimate companies almost never ask for passwords or OTPs by email.")

    # Financial bait
    bait_words = [
        "lottery", "prize", "winner", "you have won", "jackpot",
        "inheritance", "claim your reward", "gift card"
    ]
    if any(w in text for w in bait_words):
        score += 20
        reasons.append("Mentions unrealistic rewards or lottery-style winnings.")
        suggestions.append("Be suspicious of unexpected rewards or prizes.")

    # Poor formatting: MANY exclamation marks or ALL CAPS
    exclamations = text.count("!")
    if exclamations >= 5:
        score += 5
        reasons.append("Contains too many exclamation marks, indicating spam style.")

    if subject.isupper() and len(subject) > 5:
        score += 5
        reasons.append("Subject line is in ALL CAPS, common in spam/phishing emails.")

    # Attachments mention
    if "attachment" in text or ".zip" in text or ".exe" in text:
        score += 10
        reasons.append("Mentions attachments or executable files which may contain malware.")
        suggestions.append("Never open unexpected attachments, especially .zip or .exe files.")

    # Very short body
    if len(body.strip()) < 30:
        score += 5
        reasons.append("Body is extremely short and vague.")

    return score, reasons, suggestions


def analyze_urls(subject: str, body: str):
    combined = subject + "\n" + body
    urls = extract_urls(combined)
    score = 0
    reasons = []
    suspicious_urls = []

    for url in urls:
        if is_suspicious_url(url):
            score += 15
            suspicious_urls.append(url)

    if urls and not suspicious_urls:
        reasons.append("Email contains links, but none look obviously suspicious.")
    if suspicious_urls:
        reasons.append("Detected suspicious-looking URLs which may lead to phishing sites.")

    return score, reasons, suspicious_urls


def compute_risk_level(score: int):
    if score < 25:
        return "Likely Safe", "green"
    elif score < 55:
        return "Suspicious", "orange"
    else:
        return "Highly Suspicious", "red"


# ---------- Streamlit UI ----------

st.set_page_config(
    page_title="PhishGuard AI – Email Phishing Detector",
    page_icon="📧",
    layout="wide"
)

st.title("📧 PhishGuard AI – Email Phishing Detector")
st.write(
    "Paste any email content, and this agent will estimate how likely it is to be a phishing attempt "
    "based on multiple risk signals (sender, content, URLs, and social-engineering patterns)."
)

with st.form("phishing_form"):
    sender = st.text_input("Sender Email Address (optional)", placeholder="e.g. support-secure123@gmail.com")
    subject = st.text_input("Email Subject", placeholder="e.g. Your account has been suspended – act now!")
    body = st.text_area("Email Body", height=220, placeholder="Paste the email content here...")

    submitted = st.form_submit_button("Analyze Email")

if submitted:
    if not subject and not body:
        st.warning("Please provide at least a subject or body to analyze.")
    else:
        st.subheader("Analysis Result")

        sender_score, sender_reasons = analyze_sender(sender)
        text_score, text_reasons, suggestions = analyze_text(subject, body)
        url_score, url_reasons, suspicious_urls = analyze_urls(subject, body)

        total_score = min(sender_score + text_score + url_score, 100)
        level, color = compute_risk_level(total_score)

        # High-level metrics
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Phishing Risk Score (0–100)", total_score)
        with col2:
            st.markdown(f"**Risk Level:** :{color}_circle: **{level}**")

        st.markdown("---")

        # Detailed breakdown
        st.markdown("### 🔍 Detailed Signals")

        if sender_reasons:
            st.markdown("**Sender Analysis**")
            for r in sender_reasons:
                st.markdown(f"- {r}")

        if text_reasons:
            st.markdown("**Content / Language Analysis**")
            for r in text_reasons:
                st.markdown(f"- {r}")

        if url_reasons:
            st.markdown("**Link & URL Analysis**")
            for r in url_reasons:
                st.markdown(f"- {r}")

        if suspicious_urls:
            st.markdown("**Suspicious URLs Detected**")
            for u in suspicious_urls:
                st.code(u)

        if suggestions:
            st.markdown("---")
            st.markdown("### ✅ Safety Suggestions")
            for s in suggestions:
                st.markdown(f"- {s}")