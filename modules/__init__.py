"""
Advanced OSINT Modules Package
"""
from modules.base_module import BaseModule
from modules.dns_subdomain import DNSSubdomainModule
from modules.whois_ip import WhoisIPModule
from modules.social_footprint import SocialFootprintModule
from modules.breach_intel import BreachIntelModule
from modules.threat_intel import ThreatIntelModule
from modules.crypto_tracer import CryptoTracerModule
from modules.darkweb_search import DarkwebSearchModule
from modules.geoint_exif import GeointExifModule
from modules.image_intel import ImageIntelModule

ALL_MODULES = [
    DNSSubdomainModule(),
    WhoisIPModule(),
    SocialFootprintModule(),
    BreachIntelModule(),
    ThreatIntelModule(),
    CryptoTracerModule(),
    DarkwebSearchModule(),
    GeointExifModule(),
    ImageIntelModule()
]

__all__ = [
    "BaseModule",
    "DNSSubdomainModule",
    "WhoisIPModule",
    "SocialFootprintModule",
    "BreachIntelModule",
    "ThreatIntelModule",
    "CryptoTracerModule",
    "DarkwebSearchModule",
    "GeointExifModule",
    "ImageIntelModule",
    "ALL_MODULES"
]

