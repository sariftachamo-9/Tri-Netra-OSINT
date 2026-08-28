import re
from typing import Dict, Any

PATTERNS: Dict[str, str] = {
    "ipv4": r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$",
    "ipv6": r"^(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}$",
    "email": r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
    "domain": r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$",
    "url": r"^https?://[^\s/$.?#].[^\s]*$",
    "onion_url": r"^https?://[a-z2-7]{16,56}\.onion(?:/[^\s]*)?$",
    "crypto_btc": r"^(?:1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,90})$",
    "crypto_eth": r"^0x[a-fA-F0-9]{40}$",
    "crypto_sol": r"^[1-9A-HJ-NP-Za-km-z]{32,44}$",
    "md5_hash": r"^[a-fA-F0-9]{32}$",
    "sha256_hash": r"^[a-fA-F0-9]{64}$",
    "phone": r"^\+?[1-9]\d{1,14}$",
    "username": r"^[a-zA-Z0-9_-]{3,30}$"
}

def classify_input(target: str) -> str:
    """Auto-detect target category"""
    target = target.strip()
    
    if not target:
        return "unknown"
        
    # Check onion before general URL/domain
    if ".onion" in target:
        return "onion_url"
        
    for input_type, pattern in PATTERNS.items():
        if re.match(pattern, target):
            return input_type
            
    # Default fallback heuristics
    if "@" in target:
        return "email"
    if "." in target and not target.endswith("."):
        return "domain"
        
    return "username"
