import aiohttp
from typing import Dict, Any
from modules.base_module import BaseModule
from core.config import config

class WhoisIPModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="whois_ip",
            name="WHOIS, RDAP & GeoIP Intelligence",
            description="Extracts IP geolocation, ASN ownership, RDAP registrar records, and AbuseIPDB threat scores.",
            supported_inputs=["ipv4", "domain", "url"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        findings = []
        entities = []
        relationships = []

        clean_target = target.replace("https://", "").replace("http://", "").split("/")[0]

        try:
            async with aiohttp.ClientSession() as session:
                # 1. GeoIP & ASN via ip-api.com (No API Key Required)
                geo_url = f"http://ip-api.com/json/{clean_target}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query"
                async with session.get(geo_url, timeout=10) as resp:
                    if resp.status == 200:
                        geo_data = await resp.json()
                        if geo_data.get("status") == "success":
                            findings.append({
                                "type": "ip_geolocation",
                                "source": "ip-api",
                                "data": geo_data,
                                "severity": "info",
                                "confidence": 1.0
                            })
                            isp = geo_data.get("isp")
                            if isp:
                                entities.append({"type": "company", "value": isp, "attributes": {"type": "ISP/Hosting"}})
                                relationships.append({
                                    "source_value": clean_target,
                                    "target_value": isp,
                                    "relationship_type": "hosted_by"
                                })

                # 2. Public RDAP WHOIS Lookup (No API Key Required)
                rdap_endpoint = "domain" if input_type == "domain" else "ip"
                rdap_url = f"https://rdap.org/{rdap_endpoint}/{clean_target}"
                headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0"}
                async with session.get(rdap_url, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        rdap_data = await resp.json()
                        events = rdap_data.get("events", [])
                        registrations = [e.get("eventDate") for e in events if e.get("eventAction") == "registration"]
                        expirations = [e.get("eventDate") for e in events if e.get("eventAction") == "expiration"]
                        
                        entities_rdap = rdap_data.get("entities", [])
                        registrar_name = None
                        if entities_rdap and len(entities_rdap) > 0:
                            vcard = entities_rdap[0].get("vcardArray", [])
                            if len(vcard) > 1:
                                for item in vcard[1]:
                                    if item[0] == "fn":
                                        registrar_name = item[3]
                                        break

                        findings.append({
                            "type": "rdap_whois",
                            "source": "RDAP Protocol",
                            "data": {
                                "handle": rdap_data.get("handle"),
                                "registrar": registrar_name,
                                "registration_date": registrations[0] if registrations else None,
                                "expiration_date": expirations[0] if expirations else None,
                                "status": rdap_data.get("status", [])
                            },
                            "severity": "info",
                            "confidence": 1.0
                        })

                        if registrar_name:
                            entities.append({"type": "registrar", "value": registrar_name, "attributes": {"source": "RDAP"}})
                            relationships.append({
                                "source_value": clean_target,
                                "target_value": registrar_name,
                                "relationship_type": "registered_by"
                            })

                # 3. AbuseIPDB API (if key present)
                if config.api_keys.abuseipdb and input_type == "ipv4":
                    abuse_url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={clean_target}"
                    headers = {"Key": config.api_keys.abuseipdb, "Accept": "application/json"}
                    async with session.get(abuse_url, headers=headers, timeout=10) as resp:
                        if resp.status == 200:
                            abuse_res = await resp.json()
                            ab_data = abuse_res.get("data", {})
                            score = ab_data.get("abuseConfidenceScore", 0)
                            severity = "critical" if score > 75 else ("high" if score > 50 else ("medium" if score > 20 else "info"))
                            findings.append({
                                "type": "abuse_report",
                                "source": "AbuseIPDB",
                                "data": ab_data,
                                "severity": severity,
                                "confidence": 0.95
                            })

            return {
                "status": "success",
                "findings": findings,
                "entities": entities,
                "relationships": relationships
            }
        except Exception as e:
            return {"status": "error", "error": str(e), "findings": [], "entities": [], "relationships": []}
