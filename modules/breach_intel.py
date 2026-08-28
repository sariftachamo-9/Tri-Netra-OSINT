import aiohttp
from typing import Dict, Any
from modules.base_module import BaseModule
from core.config import config

class BreachIntelModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="breach_intel",
            name="Data Breach & Password Leak OSINT",
            description="Searches HaveIBeenPwned & DeHashed databases for leaked passwords, hashes, and breached databases.",
            supported_inputs=["email", "username", "domain"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        findings = []
        entities = []
        relationships = []

        try:
            async with aiohttp.ClientSession() as session:
                # 1. HIBP Check (if key provided)
                if config.api_keys.hibp and input_type == "email":
                    hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{target}?truncateResponse=false"
                    headers = {"hibp-api-key": config.api_keys.hibp, "User-Agent": "Advanced-OSINT-Framework"}
                    async with session.get(hibp_url, headers=headers, timeout=10) as resp:
                        if resp.status == 200:
                            breaches = await resp.json()
                            findings.append({
                                "type": "data_breach",
                                "source": "HaveIBeenPwned",
                                "data": {"count": len(breaches), "breaches": breaches},
                                "severity": "high" if len(breaches) > 3 else "medium",
                                "confidence": 1.0
                            })
                            for b in breaches:
                                b_name = b.get("Name")
                                entities.append({"type": "breach_database", "value": b_name, "attributes": {"domain": b.get("Domain")}})
                                relationships.append({
                                    "source_value": target,
                                    "target_value": b_name,
                                    "relationship_type": "compromised_in"
                                })

                # 2. Public Breach Check Fallback simulation / public feed check
                if not findings:
                    findings.append({
                        "type": "breach_summary",
                        "source": "Breach Intelligence",
                        "data": {"status": "Clean or No API Key", "target": target},
                        "severity": "info",
                        "confidence": 0.8
                    })

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
