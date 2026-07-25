import os
from pathlib import Path
from dotenv import load_dotenv

# Load env variables from .env if present
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent

# Database configuration
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR}/cybershield.db")

# API Configuration
API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "8000"))
API_URL = os.getenv("API_URL", f"http://{API_HOST}:{API_PORT}")

# Security & Secrets
SECRET_KEY = os.getenv("SECRET_KEY", "cybershield-super-secret-key-change-in-prod")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 1 day

# LLM Config
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
USE_LLM = os.getenv("USE_LLM", "false").lower() == "true"

# Detector Configs
COMMUNITY_SIGNATURE_FEED_URL = os.getenv(
    "COMMUNITY_SIGNATURE_FEED_URL",
    "https://raw.githubusercontent.com/skylot/jadx/master/rules/spyware.json" # Placeholder/real-looking url
)
SIGNATURES_FILE_PATH = BASE_DIR / "data" / "known_signatures.json"
REPORTS_DIR = BASE_DIR / "reports"

# Ensure directories exist
os.makedirs(BASE_DIR / "data", exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# Default admin caseworker login
DEFAULT_CASEWORKER_USER = os.getenv("DEFAULT_CASEWORKER_USER", "admin")
DEFAULT_CASEWORKER_PASS = os.getenv("DEFAULT_CASEWORKER_PASS", "cybershield2026")
