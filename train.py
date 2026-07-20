"""
rebuild_and_train.py
--------------------
Trains a RandomForest phishing-URL classifier and saves it as
phishing_model.pkl — which gemini.py loads on startup.

Run once (or whenever you want to retrain):
    python rebuild_and_train.py

Requirements:
    pip install scikit-learn joblib numpy
"""

import re
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

# ─────────────────────────────────────────────────────────────
# Feature extraction  ← MUST match gemini.py exactly
# ─────────────────────────────────────────────────────────────
def extract_features(url):
    u = str(url).lower()
    return [
        len(u),
        u.count('.'),
        1 if '@'    in u else 0,
        1 if '-'    in u else 0,
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', u) else 0,
        1 if u.startswith('https') else 0,
        1 if 'login'  in u else 0,
        1 if 'verify' in u else 0,
        1 if 'bank'   in u else 0,
        1 if re.search(r'bit\.ly|goo\.gl|tinyurl', u) else 0,
        sum(c.isdigit() for c in u),
        1 if u.count('.') > 3 else 0,
        1 if ';' in u else 0,
        1 if '_' in u else 0,
        1 if '?' in u else 0,
        1 if '=' in u else 0,
        u.count('/'),
        1 if 'https' in u.replace('https://', '') else 0,
    ]

# ─────────────────────────────────────────────────────────────
# Training data  (label 0 = safe, 1 = phishing)
# ─────────────────────────────────────────────────────────────
SAMPLES = [
    # ── Safe URLs ──────────────────────────────────────────── label 0
    ("https://www.google.com/search?q=python", 0),
    ("https://github.com/user/repo", 0),
    ("https://stackoverflow.com/questions/12345", 0),
    ("https://www.wikipedia.org/wiki/Phishing", 0),
    ("https://docs.python.org/3/library/re.html", 0),
    ("https://www.amazon.com/dp/B08N5WRWNW", 0),
    ("https://www.microsoft.com/en-us/windows", 0),
    ("https://www.apple.com/iphone", 0),
    ("https://www.linkedin.com/in/johndoe", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
    ("https://www.reddit.com/r/python", 0),
    ("https://news.ycombinator.com", 0),
    ("https://www.nytimes.com/2024/01/01/tech/ai.html", 0),
    ("https://flask.palletsprojects.com/en/2.3.x/", 0),
    ("https://scikit-learn.org/stable/modules/ensemble.html", 0),
    ("https://www.gov.uk/government/publications", 0),
    ("https://www.bbc.com/news/technology", 0),
    ("https://arxiv.org/abs/2301.00001", 0),
    ("https://www.coursera.org/learn/machine-learning", 0),
    ("https://www.khan academy.org/math/algebra", 0),

    # ── Phishing / Suspicious URLs ────────────────────────── label 1
    ("http://192.168.1.1/login/verify-account", 1),
    ("http://paypal-secure-login.verify-account.xyz/login", 1),
    ("https://google.com.phishing-site.ru/login", 1),
    ("http://bit.ly/3xYzABc", 1),
    ("http://secure-bank-login.info/verify?user=abc&token=xyz", 1),
    ("http://amazon-account-suspended.net/reactivate-now", 1),
    ("http://apple-id-locked.support-desk.com/verify", 1),
    ("http://update-your-bankdetails.com/login?redirect=1", 1),
    ("http://10.0.0.1/admin/login?token=abc123", 1),
    ("https://microsoft-support-alert.verify-now.com/login", 1),
    ("http://tinyurl.com/fake-irs-refund", 1),
    ("http://irs-gov-refund.scam-domain.com/submit", 1),
    ("http://ebay-account-verify.login.suspicious.biz", 1),
    ("http://dlinkrouter.local/bank/verify?session=1&user=admin", 1),
    ("http://netflix-billing-update.verify-card.xyz/login", 1),
    ("http://goo.gl/phish123", 1),
    ("https://login-verify-bankofamerica.phishing.io/secure", 1),
    ("http://wellsfargo-secure-verify.com/login?account=&token=", 1),
    ("http://172.16.0.5/phish/verify;sessionid=abc@evil.com", 1),
    ("http://chase-bank-login-alert.info/verify?user=x&pass=y", 1),
    ("http://dropbox-shared-document.phish.cc/login-verify", 1),
    ("http://secure-paypal-update.login-now.ml/bank/verify", 1),
    ("https://dhl-parcel-verify-delivery.site/login?id=1234", 1),
    ("http://fedex-package-confirm.bank-verify.tk/login", 1),
    ("http://government-covid-relief.scam.ws/verify?ssn=123", 1),
]

urls, labels = zip(*SAMPLES)
X = np.array([extract_features(u) for u in urls])
y = np.array(labels)

# ─────────────────────────────────────────────────────────────
# Train / evaluate
# ─────────────────────────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    random_state=42,
    class_weight='balanced',
)
model.fit(X_train, y_train)

print("\n── Evaluation on held-out test set ──")
print(classification_report(y_test, model.predict(X_test),
                             target_names=["Safe", "Phishing"]))

# ─────────────────────────────────────────────────────────────
# Save
# ─────────────────────────────────────────────────────────────
joblib.dump(model, 'phishing_model.pkl')
print("✅  phishing_model.pkl saved — restart gemini.py to load it.")
