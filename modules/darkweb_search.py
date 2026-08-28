import aiohttp
from typing import Dict, Any
from modules.base_module import BaseModule

class DarkwebSearchModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="darkweb_search",
            name="Dark Web & Tor Onion Reconnaissance",
            description="Searches Tor hidden services via Ahmia API and analyzes .onion URLs.",
            supported_inputs=["username", "domain", "email", "onion_url"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        findings = []
        entities = []
        relationships = []

        try:
            async with aiohttp.ClientSession() as session:
                if input_type != "onion_url":
                    ahmia_url = f"https://ahmia.fi/search/?q={target}"
                    headers = {"User-Agent": "Mozilla/5.0"}
                    async with session.get(ahmia_url, headers=headers, timeout=10) as resp:
                        if resp.status == 200:
                            html_text = await resp.text()
                            # Parse onion links mentioned in Ahmia response
                            import re
                            onion_matches = list(set(re.findall(r'[a-z2-7]{16,56}\.onion', html_text)))[:10]
                            if onion_matches:
                                findings.append({
                                    "type": "darkweb_mentions",
                                    "source": "Ahmia Search Engine",
                                    "data": {"count": len(onion_matches), "onion_links": onion_matches},
                                    "severity": "high",
                                    "confidence": 0.85
                                })
                                for onion in onion_matches:
                                    entities.append({"type": "onion_url", "value": onion, "attributes": {"source": "Ahmia"}})
                                    relationships.append({
                                        "source_value": target,
                                        "target_value": onion,
                                        "relationship_type": "mentioned_on_darkweb"
                                    })

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
