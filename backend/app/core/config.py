import os
from dotenv import load_dotenv

load_dotenv()

# 외부 API
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

# LLM
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_API_URL = os.getenv("LLM_API_URL", "")  # watsonx.ai 또는 호환 엔드포인트
LLM_MODEL = os.getenv("LLM_MODEL", "ibm/granite-13b-chat-v2")

# DB
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./fintwin.db")

# 캐시 TTL (초)
CACHE_TTL_SECONDS = 300  # 5분

# 폴백 CVE (외부 API 장애 시 사용)
FALLBACK_CVE_IDS = ["CVE-2021-44228", "CVE-2024-6387", "CVE-2023-23397"]

# 서버 보안
API_KEY = os.getenv("API_KEY", "dev-secret-key")
