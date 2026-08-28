import aiohttp
import asyncio
from typing import Dict, Any, List
from modules.base_module import BaseModule

class DNSSubdomainModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="dns_subdomain",
            name="Passive DNS & Subdomain Enumeration",
            description="Performs DNS over HTTPS (DoH) resolution & Certificate Transparency (crt.sh) log analysis.",
            supported_inputs=["domain", "url"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        target_domain = target.replace("https://", "").replace("http://", "").split("/")[0]
        findings = []
        entities = []
        relationships = []

        try:
            async with aiohttp.ClientSession() as session:
                # 1. DoH Lookup via Cloudflare
                doh_url = f"https://cloudflare-dns.com/dns-query?name={target_domain}&type=A"
                headers = {"Accept": "application/dns-json"}
                async with session.get(doh_url, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        answers = data.get("Answer", [])
                        resolved_ips = [a.get("data") for a in answers if a.get("type") == 1]
                        
                        if resolved_ips:
                            findings.append({
                                "type": "dns_records",
                                "source": "Cloudflare DoH",
                                "data": {"domain": target_domain, "a_records": resolved_ips},
                                "severity": "info",
                                "confidence": 1.0
                            })
                            for ip in resolved_ips:
                                entities.append({"type": "ip", "value": ip, "attributes": {"source": "DNS A Record"}})
                                relationships.append({
                                    "source_value": target_domain,
                                    "target_value": ip,
                                    "relationship_type": "resolves_to"
                                })

                # 2. crt.sh Subdomain Discovery
                crt_url = f"https://crt.sh/?q=%.{target_domain}&output=json"
                async with session.get(crt_url, timeout=15) as resp:
                    if resp.status == 200:
                        try:
                            subdata = await resp.json()
                            discovered_subs = set()
                            for item in subdata:
                                name = item.get("name_value")
                                if name:
                                    for sub in name.split("\n"):
                                        sub = sub.strip().lower()
                                        if sub and not sub.startswith("*"):
                                            discovered_subs.add(sub)
                                            
                            sub_list = list(discovered_subs)[:30]  # Cap at top 30
                            if sub_list:
                                findings.append({
                                    "type": "subdomains",
                                    "source": "crt.sh CT Logs",
                                    "data": {"count": len(sub_list), "subdomains": sub_list},
                                    "severity": "info",
                                    "confidence": 0.95
                                })
                                for sub in sub_list:
                                    if sub != target_domain:
                                        entities.append({"type": "domain", "value": sub, "attributes": {"is_subdomain": True}})
                                        relationships.append({
                                            "source_value": target_domain,
                                            "target_value": sub,
                                            "relationship_type": "has_subdomain"
                                        })
                        except Exception:
                            pass

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
