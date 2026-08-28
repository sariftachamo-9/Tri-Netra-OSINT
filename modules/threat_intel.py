import aiohttp
from typing import Dict, Any
from modules.base_module import BaseModule
from core.config import config

class ThreatIntelModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="threat_intel",
            name="AlienVault OTX, VirusTotal & Shodan Threat Intel",
            description="Queries AlienVault OTX open threat intelligence feeds, VirusTotal, and Shodan for real-world malware & threat reports.",
            supported_inputs=["ipv4", "domain", "sha256_hash", "md5_hash", "url"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        findings = []
        entities = []
        relationships = []

        clean_target = target.replace("https://", "").replace("http://", "").split("/")[0]

        try:
            async with aiohttp.ClientSession() as session:
                # 1. AlienVault OTX (Free Live Public API - No Key Needed!)
                otx_type = "IPv4" if input_type == "ipv4" else ("domain" if input_type == "domain" else "file")
                otx_url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{clean_target}/general"
                headers = {"User-Agent": "Mozilla/5.0"}
                async with session.get(otx_url, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        otx_data = await resp.json()
                        pulse_info = otx_data.get("pulse_info", {})
                        pulse_count = pulse_info.get("count", 0)
                        pulses = pulse_info.get("pulses", [])[:5]  # Top 5 threat pulses
                        
                        pulse_titles = [p.get("name") for p in pulses if p.get("name")]
                        tags = list(set([tag for p in pulses for tag in p.get("tags", [])]))[:10]

                        severity = "critical" if pulse_count > 10 else ("high" if pulse_count > 0 else "info")

                        findings.append({
                            "type": "alienvault_otx",
                            "source": "AlienVault OTX Threat Intelligence",
                            "data": {
                                "threat_pulse_count": pulse_count,
                                "associated_threat_pulses": pulse_titles,
                                "threat_tags": tags,
                                "country": otx_data.get("country_name")
                            },
                            "severity": severity,
                            "confidence": 0.95
                        })

                        # Extract threat tags as entities
                        for tag in tags[:5]:
                            entities.append({"type": "threat_tag", "value": tag, "attributes": {"source": "AlienVault OTX"}})
                            relationships.append({
                                "source_value": clean_target,
                                "target_value": tag,
                                "relationship_type": "tagged_as"
                            })

                # 2. VirusTotal (If API Key provided)
                if config.api_keys.virustotal:
                    vt_endpoint = "ip_addresses" if input_type == "ipv4" else ("domains" if input_type == "domain" else "files")
                    vt_url = f"https://www.virustotal.com/api/v3/{vt_endpoint}/{clean_target}"
                    vt_headers = {"x-apikey": config.api_keys.virustotal}
                    async with session.get(vt_url, headers=vt_headers, timeout=10) as resp:
                        if resp.status == 200:
                            vt_res = await resp.json()
                            attrs = vt_res.get("data", {}).get("attributes", {})
                            stats = attrs.get("last_analysis_stats", {})
                            malicious = stats.get("malicious", 0)
                            findings.append({
                                "type": "virustotal_report",
                                "source": "VirusTotal v3",
                                "data": {"stats": stats, "reputation": attrs.get("reputation", 0)},
                                "severity": "critical" if malicious > 5 else ("high" if malicious > 0 else "info"),
                                "confidence": 1.0
                            })

                # 3. Shodan (If API Key provided)
                if config.api_keys.shodan and input_type == "ipv4":
                    shodan_url = f"https://api.shodan.io/shodan/host/{clean_target}?key={config.api_keys.shodan}"
                    async with session.get(shodan_url, timeout=10) as resp:
                        if resp.status == 200:
                            sh_data = await resp.json()
                            ports = sh_data.get("ports", [])
                            vulns = sh_data.get("vulns", [])
                            findings.append({
                                "type": "shodan_host",
                                "source": "Shodan API",
                                "data": {"open_ports": ports, "vulnerabilities": vulns, "org": sh_data.get("org")},
                                "severity": "high" if vulns else "info",
                                "confidence": 1.0
                            })

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
