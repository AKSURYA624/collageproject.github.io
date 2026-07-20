# collageproject.github.io
My collage project
1. Local Setup Instructions
On Linux / macOS
Open Terminal and clone/navigate to your project folder:

Bash
mkdir phishing-gateway && cd phishing-gateway
Create and Activate a Virtual Environment:

Bash
python3 -m venv venv
source venv/bin/activate
Install Dependencies:

Bash
pip install flask joblib scikit-learn numpy requests pypdf
Set Your Gemini API Key (Get one free at Google AI Studio):

Bash
export GOOGLE_API_KEY="AIzaSy...your-actual-api-key..."
Train or Provide Model:

Ensure phishing_model.pkl is present in the root folder (or run your model training script first).

Run the App:

Bash
python app.py
Open [http://127.0.0.1:5010](http://127.0.0.1:5010) in your web browser.

On Windows (Command Prompt / PowerShell)
Open Command Prompt / PowerShell and navigate to your folder:

DOS
mkdir phishing-gateway
cd phishing-gateway
Create and Activate a Virtual Environment:

Cmd:

DOS
python -m venv venv
venv\Scripts\activate
PowerShell:

PowerShell
python -m venv venv
.\venv\Scripts\Activate.ps1
Install Dependencies:

DOS
pip install flask joblib scikit-learn numpy requests pypdf
Set Your Gemini API Key:

Cmd:

DOS
set GOOGLE_API_KEY=AIzaSy...your-actual-api-key...
PowerShell:

PowerShell
$env:GOOGLE_API_KEY="AIzaSy...your-actual-api-key..."
Run the App:

DOS
python app.py
2. Preparing the Repository for GitHub
Step 1: Remove Hardcoded Secret Keys
⚠️ CRITICAL SECURITY STEP:
Your code snippet contains a hardcoded API key on line 28 (_HARDCODED_KEY = "AIzaSyBoGW8g2AkWbmmfjvwje5Wz5SCU1KXD-Uc").
Never commit real API keys to GitHub. GitHub scanners will flag or revoke publicly exposed keys automatically.

Change line 28 in app.py to:

Python
_HARDCODED_KEY = ""  # Keep empty for public security
Step 2: Create Project Helper Files
requirements.txt
Create a file named requirements.txt in your project folder with the following contents:

Plaintext
flask
joblib
scikit-learn
numpy
requests
pypdf
.gitignore
Create a file named .gitignore to prevent uploading environment files, cache files, and API secrets:

Plaintext
# Python Bytecode & Cache
__pycache__/
*.py[cod]
*$py.class

# Virtual Environment
venv/
env/
ENV/

# Environment variables / Local Secrets
.env

# OS generated files
.DS_Store
Thumbs.db
README.md
Create a standard README.md file for your GitHub repository:

Markdown
# 🛡️ Phishing Detection Gateway

An AI & ML-powered gateway for detecting phishing URLs, emails, and document attachments.

## Features
- **URL Scanner:** Fast Machine Learning evaluation using `RandomForestClassifier`.
- **Document Analysis:** Upload PDF / TXT files for Gemini AI threat scanning.
- **Text & Email Analysis:** Paste suspicious messages for real-time natural language threat scoring.

## Setup & Installation

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/phishing-detection-gateway.git](https://github.com/YOUR_USERNAME/phishing-detection-gateway.git)
   cd phishing-detection-gateway
Create a virtual environment and install dependencies:

Bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
Set your Gemini API Key:

Get a free key at Google AI Studio.

Set the environment variable:

Bash
export GOOGLE_API_KEY="your-api-key"   # Windows CMD: set GOOGLE_API_KEY="your-api-key"
Run the Application:

Bash
python app.py

Step 3: Push to GitHub
Run these commands in your terminal/command prompt inside your project directory:

Bash
# 1. Initialize git repository
git init

# 2. Add files
git add .

# 3. Commit your changes
git commit -m "Initial commit - Phishing Detection Gateway"

# 4. Set main branch
git branch -M main

# 5. Link your GitHub remote repository
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPOSITORY_NAME.git

# 6. Push to GitHub
git push -u origin main
