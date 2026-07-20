"""
app.py - Phishing Detection Gateway
-------------------------------------
Features:
  1. URL phishing detection  ->  RandomForest ML model
  2. PDF / TXT file upload   ->  Gemini AI extracts & scans all URLs + content
  3. Paste text / email      ->  Gemini AI detects phishing language & URLs

Install dependencies first:
    pip install flask joblib scikit-learn numpy requests pypdf
"""

from flask import Flask, request, render_template_string, jsonify
import joblib, re, os, io, json, threading, uuid
import numpy as np
import time
import requests as http_requests   # pure REST - no google SDK needed
try:
    from pypdf import PdfReader          # pypdf (modern, recommended)
except ImportError:
    from PyPDF2 import PdfReader         # fallback to PyPDF2 if pypdf not installed

app = Flask(__name__)

# In-memory job store for async Gemini calls
_jobs = {}   # job_id -> {"status": "pending|done", "result": {...}}

# ─────────────────────────────────────────────────────────────
# Gemini AI — direct REST API (works with free AI-Studio keys)
# HOW TO SET YOUR KEY (choose one):
#   Option A:  export GOOGLE_API_KEY="AIza...your-key..."
#   Option B:  hardcoded in _HARDCODED_KEY below
# Get a free key: https://aistudio.google.com/apikey
# ─────────────────────────────────────────────────────────────
_HARDCODED_KEY = "AIzaSyBoGW8g2AkWbmmfjvwje5Wz5SCU1KXD-Uc"

GEMINI_API_KEY = os.environ.get("GOOGLE_API_KEY") or _HARDCODED_KEY

if not GEMINI_API_KEY:
    print("=" * 60)
    print("❌  NO API KEY — AI features disabled!")
    print("   Fix: export GOOGLE_API_KEY='AIza...your-key...'")
    print("   Get a free key: https://aistudio.google.com/apikey")
    print("=" * 60)
else:
    print(f"✅ Gemini API key loaded ({GEMINI_API_KEY[:10]}...)")

# ── Model fallback chain ─────────────────────────────────────
# Free AI-Studio keys (AIzaSy...) use SHORT alias names via REST.
# Do NOT use versioned suffixes (-001/-002) — those are Vertex AI only.
MODELS = [
    "gemini-2.0-flash",           # line 52 — primary model
    "gemini-2.5-flash-lite",      # line 53 — faster/cheaper fallback
   # "gemini-1.5-flash-latest",    # line 54 — FIXED: was "gemini-1.5-flash" (404 error)
]

# REST endpoint template for Google AI Studio (free tier)
GEMINI_REST_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models"
    "/{model}:generateContent?key={key}"
)

# ─────────────────────────────────────────────────────────────
# RandomForest ML model
# ─────────────────────────────────────────────────────────────
try:
    rf_model = joblib.load('phishing_model.pkl')
    print("✅ ML model loaded.")
except FileNotFoundError:
    print("❌ phishing_model.pkl not found - run rebuild_and_train.py first.")
    rf_model = None

# ─────────────────────────────────────────────────────────────
# Feature extraction  (must be identical to training script)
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

def get_reasons(url):
    u, r = url.lower(), []
    if any(k in u for k in ['login','verify','bank']):
        r.append("Contains sensitive keywords (login / bank / verify)")
    if re.search(r'\d+\.\d+\.\d+\.\d+', u):
        r.append("URL uses a raw IP address instead of a domain name")
    if '-' in u:
        r.append("Suspicious hyphenation in domain")
    if len(u) > 75:
        r.append("URL is abnormally long")
    if '@' in u:
        r.append("Contains '@' - often used to mask the real destination")
    if not u.startswith('https'):
        r.append("No HTTPS - connection is not secure")
    return r

TRUSTED = [
    "google.com","gov.in","gov.uk","gouv.fr","microsoft.com",
    "apple.com","amazon.com","facebook.com","linkedin.com","github.com",
]
def is_trusted(url):
    u = url.lower()
    return any(u == d or u.endswith('.'+d) or ('/'+d) in u for d in TRUSTED)

def ml_score(url):
    if not rf_model:
        return None
    return int(rf_model.predict_proba([extract_features(url)])[0][1] * 100)

# Pre-compiled URL extractor for speed
_URL_RE = re.compile(r'https?://[^\s\'"<>]+')

def smart_trim(text, limit=4000):
    """Keep only the most relevant lines - strips boilerplate footers."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    # Drop common footer noise
    noise = ('unsubscribe','privacy policy','terms of service',
             'you received this','copyright ©','all rights reserved',
             'google llc','mountain view','ca 94043')
    lines = [l for l in lines if not any(n in l.lower() for n in noise)]
    return '\n'.join(lines)[:limit]

def gemini_analyze(text_content):
    # Guard: API key not configured
    if not GEMINI_API_KEY:
        return {
            "error": "Gemini API key not set. Add it to _HARDCODED_KEY in gemini.py.",
            "overall_verdict": "Error",
            "summary": "API key missing.",
            "urls_found": [],
            "text_indicators": [],
        }

    trimmed = smart_trim(text_content)
    local_urls = list(dict.fromkeys(_URL_RE.findall(text_content)))[:20]

    prompt = (
        "You are a cybersecurity expert. Analyse the following for phishing. Be concise.\n\n"
        "URLs found: " + json.dumps(local_urls) + "\n\n"
        "TEXT (trimmed):\n\"\"\""  + trimmed + "\"\"\"\n\n"
        "Reply ONLY with valid JSON (no markdown, no backticks):\n"
        '{"overall_verdict":"Safe|Suspicious|Phishing","summary":"2 sentences max",'
        '"urls_found":[{"url":"...","risk":"Safe|Suspicious|Phishing","reason":"short"}],'
        '"text_indicators":["signal"]}'
    )

    last_error = "Unknown error"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": 800},
    }

    for model_name in MODELS:
        url = GEMINI_REST_URL.format(model=model_name, key=GEMINI_API_KEY)
        try:
            print(f"INFO: Trying model {model_name} via REST...")
            resp = http_requests.post(url, json=payload, timeout=30)

            # Handle HTTP-level errors
            if resp.status_code == 404:
                last_error = f"{model_name} not found (404) — skipping."
                print(f"INFO: {last_error}")
                continue
            elif resp.status_code == 429:
                last_error = f"{model_name} rate-limited (429)."
                print(f"INFO: {last_error} Sleeping 10s...")
                time.sleep(10)
                continue
            elif resp.status_code in (400, 401, 403):
                body = resp.text[:300]
                return {
                    "error": f"API key rejected (HTTP {resp.status_code}): {body}",
                    "overall_verdict": "Error",
                    "summary": "Invalid or unauthorized API key.",
                    "urls_found": [],
                    "text_indicators": [],
                }
            elif resp.status_code != 200:
                last_error = f"{model_name} HTTP {resp.status_code}: {resp.text[:200]}"
                print(f"WARNING: {last_error}")
                continue

            data = resp.json()
            raw = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            raw = raw.replace("```json", "").replace("```", "").strip()

            try:
                result = json.loads(raw)
            except json.JSONDecodeError:
                last_error = f"{model_name} returned invalid JSON: {raw[:100]}"
                print(f"WARNING: {last_error}")
                continue

            print(f"✅ Model {model_name} succeeded.")
            if result.get("overall_verdict") == "Error":
                result["error"] = result.get("summary", "Gemini returned an error verdict.")
            return result

        except http_requests.exceptions.Timeout:
            last_error = f"{model_name} timed out."
            print(f"WARNING: {last_error}")
            continue
        except Exception as e:
            last_error = f"{model_name}: {str(e)[:200]}"
            print(f"WARNING: {last_error}")
            continue

    result = {
        "overall_verdict": "Error",
        "summary": f"All Gemini models failed. Last error: {last_error}",
        "urls_found": [],
        "text_indicators": [],
    }
    result["error"] = result["summary"]
    return result

def pdf_to_text(file_bytes):
    try:
        reader = PdfReader(io.BytesIO(file_bytes))
        pages_text = []
        for page in reader.pages:
            t = page.extract_text()
            if t:
                pages_text.append(t)
        return "\n".join(pages_text), len(reader.pages)
    except Exception as e:
        print(f"PDF extraction error: {e}")
        return "", 0

# ─────────────────────────────────────────────────────────────
# HTML template
# ─────────────────────────────────────────────────────────────
HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>URL phishing Detection Gateway</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0f1117;--sur:#1a1d2e;--sur2:#232640;
  --acc:#4f8ef7;--acc2:#7c3aed;
  --danger:#ef4444;--warn:#f59e0b;--safe:#10b981;
  --text:#e2e8f0;--muted:#64748b;--bdr:#2d3154;--r:12px;
}
body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);
     color:var(--text);min-height:100vh;padding:30px 16px 60px}
.wrap{max-width:800px;margin:0 auto}
.hdr{text-align:center;margin-bottom:36px}
.hdr h1{font-size:2rem;font-weight:700;letter-spacing:-.5px;
  background:linear-gradient(135deg,var(--acc),var(--acc2));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.hdr p{color:var(--muted);margin-top:8px;font-size:.95rem}
.tabs{display:flex;gap:6px;background:var(--sur);border-radius:var(--r);
      padding:6px;margin-bottom:24px}
.tab{flex:1;padding:10px;text-align:center;border-radius:8px;cursor:pointer;
     border:none;background:transparent;color:var(--muted);font-size:.88rem;
     font-weight:500;transition:all .2s}
.tab.active{background:var(--acc);color:#fff}
.tab:hover:not(.active){background:var(--sur2);color:var(--text)}
.panel{background:var(--sur);border:1px solid var(--bdr);
       border-radius:var(--r);padding:28px;display:none}
.panel.active{display:block}
.lbl{font-size:.78rem;color:var(--muted);margin-bottom:8px;
     text-transform:uppercase;letter-spacing:.06em}
input[type=text],textarea{
  width:100%;padding:13px 16px;background:var(--sur2);
  border:1px solid var(--bdr);border-radius:8px;color:var(--text);
  font-size:.95rem;outline:none;transition:border .2s;font-family:inherit}
input[type=text]:focus,textarea:focus{border-color:var(--acc)}
textarea{resize:vertical;min-height:130px}
.dz{border:2px dashed var(--bdr);border-radius:10px;padding:36px 20px;
    text-align:center;cursor:pointer;transition:border .2s,background .2s;
    background:var(--sur2)}
.dz:hover,.dz.ov{border-color:var(--acc);background:#1e2440}
.dz input[type=file]{display:none}
.dz-icon{font-size:2.2rem;margin-bottom:10px}
.dz p{color:var(--muted);font-size:.88rem}
.dz strong{color:var(--acc)}
.fc{margin-top:10px;font-size:.85rem;color:var(--safe)}
.btn{display:block;width:100%;margin-top:18px;padding:14px;border:none;
     border-radius:8px;cursor:pointer;font-size:1rem;font-weight:600;
     background:linear-gradient(135deg,var(--acc),var(--acc2));
     color:#fff;transition:opacity .2s,transform .1s}
.btn:hover{opacity:.9}.btn:active{transform:scale(.99)}
.res{margin-top:28px;background:var(--sur2);border:1px solid var(--bdr);
     border-radius:var(--r);overflow:hidden}
.vb{padding:18px 22px;display:flex;align-items:center;gap:14px}
.vb.safe  {background:rgba(16,185,129,.12);border-bottom:1px solid rgba(16,185,129,.25)}
.vb.warn  {background:rgba(245,158,11,.10);border-bottom:1px solid rgba(245,158,11,.25)}
.vb.danger{background:rgba(239,68,68,.10); border-bottom:1px solid rgba(239,68,68,.25)}
.vi{font-size:2rem}
.vt h2{font-size:1.1rem;font-weight:700}
.vt p{font-size:.85rem;color:var(--muted);margin-top:3px}
.c-safe{color:var(--safe)}.c-warn{color:var(--warn)}.c-danger{color:var(--danger)}
.mw{padding:18px 22px;border-bottom:1px solid var(--bdr)}
.mh{display:flex;justify-content:space-between;font-size:.82rem;
    color:var(--muted);margin-bottom:8px}
.mt{height:10px;background:var(--bdr);border-radius:5px;overflow:hidden}
.mf{height:100%;border-radius:5px;transition:width .6s ease}
.mf.safe{background:var(--safe)}.mf.warn{background:var(--warn)}.mf.danger{background:var(--danger)}
.sec{padding:18px 22px;border-bottom:1px solid var(--bdr)}
.sec:last-child{border-bottom:none}
.stitle{font-size:.75rem;text-transform:uppercase;letter-spacing:.07em;
        color:var(--muted);margin-bottom:12px;font-weight:600}
.ri{display:flex;align-items:flex-start;gap:8px;font-size:.88rem;
    color:var(--warn);margin-bottom:6px}
.ri::before{content:"⚠";flex-shrink:0}
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{text-align:left;color:var(--muted);padding:6px 10px;
   border-bottom:1px solid var(--bdr);font-weight:500}
td{padding:8px 10px;border-bottom:1px solid var(--bdr);
   vertical-align:top;word-break:break-all}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;padding:2px 10px;border-radius:20px;
       font-size:.75rem;font-weight:600;white-space:nowrap}
.b-safe  {background:rgba(16,185,129,.15);color:var(--safe)}
.b-warn  {background:rgba(245,158,11,.15);color:var(--warn)}
.b-danger{background:rgba(239,68,68,.15); color:var(--danger)}
.pill{display:inline-block;background:rgba(239,68,68,.12);
      border:1px solid rgba(239,68,68,.25);color:#fca5a5;
      border-radius:6px;padding:4px 10px;font-size:.8rem;margin:3px 3px 3px 0}
.err{padding:18px 22px;color:var(--danger);font-size:.9rem}
/* Loading spinner */
.loader-wrap{display:flex;flex-direction:column;align-items:center;
             gap:16px;padding:40px 22px;color:var(--muted)}
.spinner{width:44px;height:44px;border:4px solid var(--bdr);
         border-top-color:var(--acc);border-radius:50%;
         animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.loader-msg{font-size:.9rem;color:var(--muted)}
</style>
</head>
<body>
<div class="wrap">

<div class="hdr">
  <h1>&#x1F6E1;&#xFE0F; URL Phishing Detection Gateway</h1>
  <p>ML-powered URL scanner &nbsp;+&nbsp;  AI file &amp; text analysis</p>
</div>

<div class="tabs">
  <button class="tab {% if not active_tab or active_tab=='url' %}active{% endif %}"
          onclick="sw('url',this)">&#x1F517; URL Scanner</button>
  <button class="tab {% if active_tab=='file' %}active{% endif %}"
          onclick="sw('file',this)">&#x1F4C4; PDF / File Upload</button>
  <button class="tab {% if active_tab=='text' %}active{% endif %}"
          onclick="sw('text',this)">&#x270F;&#xFE0F; Paste Text</button>
</div>

<!-- TAB 1: URL -->
<div class="panel {% if not active_tab or active_tab=='url' %}active{% endif %}" id="tab-url">
  <form method="POST">
    <input type="hidden" name="tab" value="url">
    <div class="lbl">Enter URL to scan</div>
    <input type="text" name="url"
           placeholder="https://suspicious-site.com/login"
           value="{{ form_url or '' }}" required>
    <button class="btn">&#x1F50D; Analyze URL</button>
  </form>

  {% if url_report %}
  <div class="res">
    {% if url_report.trusted %}
      <div class="vb safe">
        <div class="vi">✅</div>
        <div class="vt"><h2 class="c-safe">Trusted Domain</h2>
          <p>On our verified whitelist - safe to visit.</p></div>
      </div>
    {% elif url_report.error %}
      <div class="err">&#x26A0;&#xFE0F; {{ url_report.error }}</div>
    {% else %}
      {% set s = url_report.score %}
      {% set c = 'danger' if s > 70 else ('warn' if s > 40 else 'safe') %}
      <div class="vb {{ c }}">
        <div class="vi">{{ '🚨' if c == 'danger' else ('⚠️' if c == 'warn' else '✅') }}</div>
        <div class="vt">
          <h2 class="c-{{ c }}">
            {{ 'High Phishing Risk' if c == 'danger' else ('Suspicious URL' if c == 'warn' else 'Likely Safe') }}
          </h2>
          <p>Phishing probability: {{ s }}%</p>
        </div>
      </div>
      <div class="mw">
        <div class="mh"><span>Risk Score</span><span>{{ s }}%</span></div>
        <div class="mt"><div class="mf {{ c }}" style="width:{{ s }}%"></div></div>
      </div>
      {% if url_report.reasons %}
      <div class="sec">
        <div class="stitle">Threat Signals</div>
        {% for r in url_report.reasons %}<div class="ri">{{ r }}</div>{% endfor %}
      </div>
      {% endif %}
    {% endif %}
  </div>
  {% endif %}
</div>

<!-- TAB 2: FILE -->
<div class="panel {% if active_tab=='file' %}active{% endif %}" id="tab-file">
  <form method="POST" enctype="multipart/form-data">
    <input type="hidden" name="tab" value="file">
    <div class="lbl">Upload PDF or TXT file</div>
    <div class="dz" onclick="document.getElementById('fi').click()"
         ondragover="this.classList.add('ov');event.preventDefault()"
         ondragleave="this.classList.remove('ov')"
         ondrop="drop(event)">
      <input type="file" id="fi" name="uploaded_file"
             accept=".pdf,.txt" onchange="pick(this)">
      <div class="dz-icon">&#x1F4C2;</div>
      <p>Drag &amp; drop or <strong>click to browse</strong></p>
      <p>Supported: PDF &nbsp;|&nbsp; TXT</p>
      <div class="fc" id="fn"></div>
    </div>
    <button class="btn">🤖 Scan with AI</button>
  </form>

  {% if job_id and active_tab == 'file' %}
  <div class="res" id="loader-box">
    <div class="loader-wrap">
      <div class="spinner"></div>
      <div class="loader-msg" id="loader-msg">🔍 Extracting text from PDF…</div>
    </div>
  </div>
  {% endif %}

  {% if file_report %}
    {% if file_report.error %}
      <div class="res"><div class="err">⚠️ {{ file_report.error }}</div></div>
    {% else %}
      {% set vd = file_report.overall_verdict %}
      {% set c = 'danger' if vd == 'Phishing' else ('warn' if vd == 'Suspicious' else 'safe') %}
      <div class="res">
        <div class="vb {{ c }}">
          <div class="vi">{{ '🚨' if c=='danger' else ('⚠️' if c=='warn' else '✅') }}</div>
          <div class="vt"><h2 class="c-{{ c }}">{{ vd }}</h2><p>{{ file_report.summary }}</p></div>
        </div>
        {% if file_report.text_indicators %}
        <div class="sec">
          <div class="stitle">Phishing Signals in Document</div>
          {% for i in file_report.text_indicators %}<span class="pill">{{ i }}</span>{% endfor %}
        </div>
        {% endif %}
        {% if file_report.urls_found %}
        <div class="sec">
          <div class="stitle">URLs Extracted ({{ file_report.urls_found | length }})</div>
          <table>
            <thead><tr><th>URL</th><th>Risk</th><th>Reason</th></tr></thead>
            <tbody>
            {% for item in file_report.urls_found %}
              {% set rc = 'danger' if item.risk=='Phishing' else ('warn' if item.risk=='Suspicious' else 'safe') %}
              <tr>
                <td>{{ item.url }}</td>
                <td><span class="badge b-{{ rc }}">{{ item.risk }}</span></td>
                <td style="color:var(--muted)">{{ item.reason }}</td>
              </tr>
            {% endfor %}
            </tbody>
          </table>
        </div>
        {% else %}
        <div class="sec" style="color:var(--muted);font-size:.88rem">No URLs found in document.</div>
        {% endif %}
      </div>
    {% endif %}
  {% endif %}
</div>

<!-- TAB 3: TEXT -->
<div class="panel {% if active_tab=='text' %}active{% endif %}" id="tab-text">
  <form method="POST">
    <input type="hidden" name="tab" value="text">
    <div class="lbl">Paste suspicious email / SMS / message</div>
    <textarea name="pasted_text"
      placeholder="Paste the full content of a suspicious email or message here...">{{ form_text or '' }}</textarea>
    <button class="btn">🤖 Analyse with AI</button>
  </form>

  {% if job_id and active_tab == 'text' %}
  <div class="res" id="loader-box">
    <div class="loader-wrap">
      <div class="spinner"></div>
      <div class="loader-msg" id="loader-msg">🔍 Analysing message with AI…</div>
    </div>
  </div>
  {% endif %}

  {% if text_report %}
    {% if text_report.error %}
      <div class="res"><div class="err">&#x26A0;&#xFE0F; {{ text_report.error }}</div></div>
    {% else %}
      {% set vd = text_report.overall_verdict %}
      {% set c = 'danger' if vd == 'Phishing' else ('warn' if vd == 'Suspicious' else 'safe') %}
      <div class="res">
        <div class="vb {{ c }}">
          <div class="vi">{{ '🚨' if c=='danger' else ('⚠️' if c=='warn' else '✅') }}</div>
          <div class="vt"><h2 class="c-{{ c }}">{{ vd }}</h2><p>{{ text_report.summary }}</p></div>
        </div>
        {% if text_report.text_indicators %}
        <div class="sec">
          <div class="stitle">Phishing Signals Detected</div>
          {% for i in text_report.text_indicators %}<span class="pill">{{ i }}</span>{% endfor %}
        </div>
        {% endif %}
        {% if text_report.urls_found %}
        <div class="sec">
          <div class="stitle">URLs Found in Text</div>
          <table>
            <thead><tr><th>URL</th><th>Risk</th><th>Reason</th></tr></thead>
            <tbody>
            {% for item in text_report.urls_found %}
              {% set rc = 'danger' if item.risk=='Phishing' else ('warn' if item.risk=='Suspicious' else 'safe') %}
              <tr>
                <td>{{ item.url }}</td>
                <td><span class="badge b-{{ rc }}">{{ item.risk }}</span></td>
                <td style="color:var(--muted)">{{ item.reason }}</td>
              </tr>
            {% endfor %}
            </tbody>
          </table>
        </div>
        {% endif %}
      </div>
    {% endif %}
  {% endif %}
</div>

</div>
<script>
function sw(name,btn){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('tab-'+name).classList.add('active');
}
function pick(i){
  document.getElementById('fn').textContent = i.files[0] ? '📎 '+i.files[0].name : '';
}
function drop(e){
  e.preventDefault();
  e.currentTarget.classList.remove('ov');
  const fi = document.getElementById('fi');
  fi.files = e.dataTransfer.files;
  pick(fi);
}

// Async job polling
const JOB_ID = "{{ job_id or '' }}";
const MESSAGES = [
  "🔍 Sending to Gemini AI…",
  "🧠 Analysing for phishing signals…",
  "🔗 Checking URLs…",
  "📋 Compiling results…"
];
if (JOB_ID) {
  let msgIdx = 0;
  const msgEl = document.getElementById('loader-msg');
  const msgTimer = setInterval(() => {
    msgIdx = (msgIdx + 1) % MESSAGES.length;
    if (msgEl) msgEl.textContent = MESSAGES[msgIdx];
  }, 2000);

  const poll = setInterval(async () => {
    try {
      const r = await fetch('/job/' + JOB_ID);
      const data = await r.json();
      if (data.status === 'done') {
        clearInterval(poll);
        clearInterval(msgTimer);
        renderResult(data.result);
      }
    } catch(e) { /* keep polling */ }
  }, 800);

  function renderResult(res) {
    const box = document.getElementById('loader-box');
    if (!box) return;
    if (res.error) {
      box.innerHTML = `<div class="err">⚠️ ${res.error}</div>`;
      return;
    }
    const vd = res.overall_verdict || 'Unknown';
    const c  = vd==='Phishing'?'danger': vd==='Suspicious'?'warn':'safe';
    const ic = vd==='Phishing'?'🚨': vd==='Suspicious'?'⚠️':'✅';
    let html = `<div class="vb ${c}">
      <div class="vi">${ic}</div>
      <div class="vt"><h2 class="c-${c}">${vd}</h2><p>${res.summary||''}</p></div>
    </div>`;
    if (res.text_indicators && res.text_indicators.length) {
      html += `<div class="sec"><div class="stitle">Phishing Signals</div>
        ${res.text_indicators.map(i=>`<span class="pill">${i}</span>`).join('')}</div>`;
    }
    if (res.urls_found && res.urls_found.length) {
      const rows = res.urls_found.map(u=>{
        const rc=u.risk==='Phishing'?'danger':u.risk==='Suspicious'?'warn':'safe';
        return `<tr><td>${u.url}</td><td><span class="badge b-${rc}">${u.risk}</span></td>
                <td style="color:var(--muted)">${u.reason||''}</td></tr>`;
      }).join('');
      html += `<div class="sec"><div class="stitle">URLs Found (${res.urls_found.length})</div>
        <table><thead><tr><th>URL</th><th>Risk</th><th>Reason</th></tr></thead>
        <tbody>${rows}</tbody></table></div>`;
    } else {
      html += `<div class="sec" style="color:var(--muted);font-size:.88rem">No URLs found.</div>`;
    }
    box.innerHTML = html;
  }
}
</script>
</body>
</html>
"""

# ─────────────────────────────────────────────────────────────
# Async job runner
# ─────────────────────────────────────────────────────────────
def run_gemini_job(job_id, text_content):
    try:
        result = gemini_analyze(text_content)
    except Exception as e:
        result = {"error": str(e), "urls_found": [], "text_indicators": []}
    _jobs[job_id] = {"status": "done", "result": result}

@app.route('/job/<job_id>')
def job_status(job_id):
    job = _jobs.get(job_id)
    if not job:
        return jsonify({"status": "pending"})
    return jsonify(job)

# ─────────────────────────────────────────────────────────────
# Flask route
# ─────────────────────────────────────────────────────────────
@app.route('/', methods=['GET','POST'])
def home():
    url_report = file_report = text_report = None
    active_tab = form_url = form_text = None
    job_id = None

    if request.method == 'POST':
        tab = request.form.get('tab', 'url')
        active_tab = tab

        # URL scan - fast, no async needed
        if tab == 'url':
            url = request.form.get('url', '').strip()
            form_url = url
            if url:
                if is_trusted(url):
                    url_report = {'trusted': True}
                elif rf_model:
                    url_report = {
                        'trusted': False,
                        'score':   ml_score(url),
                        'reasons': get_reasons(url),
                    }
                else:
                    url_report = {'error': 'ML model not loaded - run train.py first.'}

        # File upload - async Gemini call
        elif tab == 'file':
            f = request.files.get('uploaded_file')
            if f and f.filename:
                data  = f.read()
                fname = f.filename.lower()
                if fname.endswith('.pdf'):
                    text, pages = pdf_to_text(data)
                    if not text.strip():
                        file_report = {'error': 'No text extracted. PDF may be image/scanned only.'}
                    else:
                        job_id = str(uuid.uuid4())
                        _jobs[job_id] = {"status": "pending"}
                        t = threading.Thread(target=run_gemini_job,
                                             args=(job_id, f"[PDF - {pages} pages]\n\n{text}"),
                                             daemon=True)
                        t.start()
                elif fname.endswith('.txt'):
                    job_id = str(uuid.uuid4())
                    _jobs[job_id] = {"status": "pending"}
                    t = threading.Thread(target=run_gemini_job,
                                         args=(job_id, data.decode('utf-8', errors='replace')),
                                         daemon=True)
                    t.start()
                else:
                    file_report = {'error': 'Unsupported file type. Upload PDF or TXT.'}
            else:
                file_report = {'error': 'No file selected.'}

        # Paste text - async Gemini call
        elif tab == 'text':
            pasted = request.form.get('pasted_text', '').strip()
            form_text = pasted
            if pasted:
                job_id = str(uuid.uuid4())
                _jobs[job_id] = {"status": "pending"}
                t = threading.Thread(target=run_gemini_job,
                                     args=(job_id, pasted),
                                     daemon=True)
                t.start()
            else:
                text_report = {'error': 'Please paste some text to analyse.'}

    return render_template_string(
        HTML,
        active_tab  = active_tab,
        url_report  = url_report,
        file_report = file_report,
        text_report = text_report,
        form_url    = form_url,
        form_text   = form_text,
        job_id      = job_id,
    )

if __name__ == '__main__':
    import socket

    def find_free_port(preferred=5010):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("", preferred))
                return preferred
        except OSError:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("", 0))
                return s.getsockname()[1]

    PORT = find_free_port(5010)
    print(f"Starting on http://127.0.0.1:{PORT}")
    app.run(debug=True, port=PORT, threaded=True, use_reloader=False)
