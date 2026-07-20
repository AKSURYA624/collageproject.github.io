# collageproject.github.io
My collage project
Linux Setup Guide (Ubuntu / Debian / RHEL / macOS)
1. Update Packages & Install Python
Bash
sudo apt update && sudo apt install -y python3 python3-pip python3-venv
2. Create and Activate Virtual Environment
Bash
# Navigate to project directory
cd /path/to/phishing-gateway

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate
3. Install Dependencies
Bash
pip install --upgrade pip
pip install -r requirements.txt
4. Set Gemini API Key & Run App
Bash
# Export your Google AI Studio key (optional if hardcoded)
export GOOGLE_API_KEY="AIzaSy...your_real_key_here..."

# Run application
python3 app.py
