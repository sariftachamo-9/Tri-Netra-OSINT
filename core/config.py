import os
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

@dataclass
class APIKeysConfig:
    shodan: Optional[str] = field(default_factory=lambda: os.getenv("SHODAN_API_KEY", ""))
    virustotal: Optional[str] = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", ""))
    dehashed_email: Optional[str] = field(default_factory=lambda: os.getenv("DEHASHED_EMAIL", ""))
    dehashed_key: Optional[str] = field(default_factory=lambda: os.getenv("DEHASHED_API_KEY", ""))
    hibp: Optional[str] = field(default_factory=lambda: os.getenv("HIBP_API_KEY", ""))
    abuseipdb: Optional[str] = field(default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY", ""))
    censys_id: Optional[str] = field(default_factory=lambda: os.getenv("CENSYS_API_ID", ""))
    censys_secret: Optional[str] = field(default_factory=lambda: os.getenv("CENSYS_API_SECRET", ""))
    etherscan: Optional[str] = field(default_factory=lambda: os.getenv("ETHERSCAN_API_KEY", ""))

@dataclass
class SecurityConfig:
    secret_key: str = os.getenv("SECRET_KEY", "super-secret-advanced-osint-key-3.0")
    cors_origins: List[str] = field(default_factory=lambda: ["*"])
    max_content_length: int = 32 * 1024 * 1024  # 32MB

@dataclass
class DatabaseConfig:
    uri: str = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR}/data/advanced_osint.db")
    echo: bool = False

@dataclass
class EngineConfig:
    max_concurrent_tasks: int = 15
    investigation_timeout: int = 300  # seconds
    enable_cache: bool = True
    cache_ttl_hours: int = 24
    tor_proxy: Optional[str] = os.getenv("TOR_PROXY", "socks5://127.0.0.1:9050")

@dataclass
class AdvancedConfig:
    app_name: str = "Tri-Netra OSINT — Advanced Platform"
    app_version: str = "3.5.0-PRO"
    base_dir: Path = BASE_DIR
    data_dir: Path = BASE_DIR / "data"
    reports_dir: Path = BASE_DIR / "reports"
    uploads_dir: Path = BASE_DIR / "uploads"
    
    api_keys: APIKeysConfig = field(default_factory=APIKeysConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    db: DatabaseConfig = field(default_factory=DatabaseConfig)
    engine: EngineConfig = field(default_factory=EngineConfig)

    def __post_init__(self):
        self.data_dir.mkdir(exist_ok=True, parents=True)
        self.reports_dir.mkdir(exist_ok=True, parents=True)
        self.uploads_dir.mkdir(exist_ok=True, parents=True)

config = AdvancedConfig()
