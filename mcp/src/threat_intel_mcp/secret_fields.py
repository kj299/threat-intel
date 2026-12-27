"""Credential header names shared by logging and cassette recording."""
SECRET_HEADERS = [
    "authorization",       # Q-Feeds, ANY.RUN, VulnCheck, Intel 471, Censys (Basic)
    "x-apikey",            # VirusTotal
    "x-otx-api-key",       # AlienVault OTX
    "auth-key",            # abuse.ch (URLhaus, Feodo Tracker, ThreatFox)
    "key",                 # GreyNoise, AbuseIPDB
    "x-api-key",           # generic
    "x-auth-token",        # generic
    "apikey",              # NVD (header form)
    "cookie",
    "set-cookie",
    "proxy-authorization",
]
