"""Constants for URL parsing, validation, and lexical checks."""

DEFAULT_MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = ("http", "https")
BLOCKED_SCHEMES = (
    "ftp",
    "file",
    "javascript",
    "data",
    "mailto",
    "ssh",
    "telnet",
    "gopher",
)

# Suspicious keyword tokens frequently observed in deceptive URLs
SUSPICIOUS_TOKENS = (
    "account",
    "auth",
    "banking",
    "confirm",
    "credential",
    "ebayisapi",
    "invoice",
    "login",
    "password",
    "payment",
    "recover",
    "secure",
    "security",
    "signin",
    "submit",
    "support",
    "update",
    "verification",
    "verify",
    "wallet",
    "webscr",
)

# Lexical heuristic thresholds
LEXICAL_MAX_URL_LENGTH = 100
LEXICAL_MAX_SUBDOMAINS = 3

# Well-known brand domains for similarity and impersonation checks
_CORE_BRAND_DOMAINS = (
    # Indian banks, payment systems, and public services
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "pnbindia.in",
    "bankofbaroda.in",
    "paytm.com",
    "phonepe.com",
    "npci.org.in",
    "irctc.co.in",
    "parivahan.gov.in",
    "flipkart.com",
    # Global services, financial, and logistics brands
    "paypal.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "netflix.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "linkedin.com",
    "dropbox.com",
    "adobe.com",
    "chase.com",
    "dhl.com",
    "fedex.com",
    "github.com",
    "yahoo.com",
    "outlook.com",
    "icloud.com",
    "americanexpress.com",
)

# Additional Indian government and bank domains for look-alike checks only (not path/subdomain check)
_LOOKALIKE_ONLY_DOMAINS = (
    "incometax.gov.in",
    "uidai.gov.in",
    "digilocker.gov.in",
    "epfindia.gov.in",
    "passportindia.gov.in",
    "indiapost.gov.in",
    "umang.gov.in",
    "onlinesbi.sbi",
    "canarabank.com",
    "unionbankofindia.co.in",
    "bankofindia.co.in",
    "indianbank.in",
    "idfcfirstbank.com",
    "indusind.com",
    "federalbank.co.in",
    "yesbank.in",
    "cybercrime.gov.in",
    "mygov.in",
    "cowin.gov.in",
    "bhimupi.org.in",
    "licindia.in",
    "sbicard.com",
    "bajajfinserv.in",
    "zerodha.com",
    "groww.in",
    "airtel.in",
    "myntra.com",
    "meesho.com",
    "swiggy.com",
    "zomato.com",
)

BRAND_DOMAINS = _CORE_BRAND_DOMAINS + _LOOKALIKE_ONLY_DOMAINS

# Derived brand tokens reused by obfuscation checks (excludes lookalike-only additions)
BRAND_TOKENS = tuple(dict.fromkeys(domain.split(".")[0] for domain in _CORE_BRAND_DOMAINS))

# Brand similarity length and distance thresholds
BRAND_MIN_LABEL_LEN = 5
BRAND_DIST1_MEDIUM_MIN_LEN = 7
BRAND_DIST2_LOW_MIN_LEN = 8
BRAND_MAX_EDIT_DISTANCE = 2

# Controlled redirect checker limits and allowlists (Phase 13)
REDIRECT_ALLOWED_SCHEMES = ("http", "https")
REDIRECT_ALLOWED_PORTS = (80, 443)
REDIRECT_MAX_HOPS = 5
REDIRECT_TOTAL_BUDGET_SECONDS = 10
REDIRECT_MAX_RESPONSE_BYTES = 65536
REDIRECT_LONG_CHAIN_THRESHOLD = 3
REDIRECT_STATUS_CODES = (301, 302, 303, 307, 308)
REDIRECT_USER_AGENT = "PhishingIntelligenceAssistant/1.0"


