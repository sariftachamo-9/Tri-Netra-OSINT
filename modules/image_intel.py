import asyncio
import io
import logging
from typing import Dict, Any, List, Optional
from urllib.parse import quote as url_quote

import aiohttp

from modules.base_module import BaseModule

logger = logging.getLogger(__name__)

# Lazy imports — only loaded if image processing is available
try:
    from PIL import Image, ExifTags
    import imagehash
    IMAGE_PROCESSING_AVAILABLE = True
except ImportError:
    IMAGE_PROCESSING_AVAILABLE = False
    logger.warning("Pillow/imagehash not installed — EXIF and pHash features disabled. Run: pip install Pillow imagehash")


class ImageIntelModule(BaseModule):
    """
    Image Intelligence Module
    ─────────────────────────
    Consumes avatar URLs from social_footprint findings and:
      1. Downloads each profile image.
      2. Extracts EXIF metadata (camera, GPS, timestamps).
      3. Computes perceptual hashes (pHash) for cross-platform identity fingerprinting.
      4. Identifies when the same photo is reused across multiple platforms.
      5. Generates reverse image search links (Google Lens, Yandex, TinEye).
    """

    def __init__(self):
        super().__init__(
            module_id="image_intel",
            name="Profile Image & EXIF Intelligence",
            description="Downloads profile avatars, extracts EXIF metadata, computes perceptual hashes, and generates reverse image search links.",
            supported_inputs=["username", "email"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        """
        Note: This module piggybacks on social_footprint findings stored
        in the database. When called standalone it returns empty results —
        the engine triggers it via cross-module finding injection.
        """
        # Direct standalone run returns empty — data comes from injected avatar_urls
        return {
            "status": "success",
            "findings": [],
            "entities": [],
            "relationships": []
        }

    async def process_avatars(
        self,
        target: str,
        avatar_urls: List[Dict[str, str]]
    ) -> Dict[str, Any]:
        """
        Main entry point called by the engine after social_footprint completes.
        avatar_urls: List of {"platform": str, "url": str}
        """
        if not avatar_urls:
            return {"status": "success", "findings": [], "entities": [], "relationships": []}

        findings = []
        entities = []
        relationships = []

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0.0.0 Safari/537.36"
        }
        semaphore = asyncio.Semaphore(8)
        timeout = aiohttp.ClientTimeout(total=12)

        async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
            tasks = [
                self._analyze_image(session, semaphore, av["platform"], av["url"])
                for av in avatar_urls
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        image_reports = [r for r in results if isinstance(r, dict) and r.get("status") == "success"]

        if not image_reports:
            return {"status": "success", "findings": [], "entities": [], "relationships": []}

        # ── Cross-platform image hash comparison ─────────────────────────────
        hash_groups: Dict[str, List[str]] = {}
        for report in image_reports:
            phash = report.get("phash")
            if phash:
                hash_groups.setdefault(phash, []).append(report["platform"])

        reused_photos = [
            {"platforms": platforms, "phash": h}
            for h, platforms in hash_groups.items()
            if len(platforms) > 1
        ]

        # Build findings
        for report in image_reports:
            img_url = report["image_url"]
            platform = report["platform"]

            # Generate reverse image search links
            encoded_url = url_quote(img_url, safe="")
            reverse_search = {
                "Google Lens": f"https://lens.google.com/uploadbyurl?url={encoded_url}",
                "Yandex Images": f"https://yandex.com/images/search?url={encoded_url}&rpt=imageview",
                "TinEye": f"https://tineye.com/search?url={encoded_url}"
            }

            finding_data = {
                "platform": platform,
                "image_url": img_url,
                "reverse_image_search": reverse_search,
                "exif": report.get("exif", {}),
                "phash": report.get("phash"),
                "image_size": report.get("image_size"),
                "image_format": report.get("image_format")
            }

            severity = "info"
            if report.get("exif", {}).get("GPSInfo"):
                severity = "high"   # GPS data found — location leak!

            findings.append({
                "type": "profile_image",
                "source": f"Image Intel — {platform}",
                "data": finding_data,
                "severity": severity,
                "confidence": 1.0
            })

            entities.append({
                "type": "avatar_image",
                "value": img_url,
                "attributes": {
                    "platform": platform,
                    "phash": report.get("phash"),
                    "has_gps": bool(report.get("exif", {}).get("GPSInfo"))
                }
            })

        # Report reused photos across platforms
        if reused_photos:
            findings.append({
                "type": "image_fingerprint_match",
                "source": "Image Intel — Cross-Platform pHash",
                "data": {
                    "matches": reused_photos,
                    "summary": f"Same profile photo detected across {sum(len(m['platforms']) for m in reused_photos)} platform accounts."
                },
                "severity": "medium",
                "confidence": 0.95
            })

        return {
            "status": "success",
            "findings": findings,
            "entities": entities,
            "relationships": relationships
        }

    # ─────────────────────────────────────────────────────────────────────────
    async def _analyze_image(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        platform: str,
        image_url: str
    ) -> Dict[str, Any]:
        async with semaphore:
            try:
                async with session.get(image_url, allow_redirects=True) as resp:
                    if resp.status != 200:
                        return {"status": "error", "platform": platform}

                    content_type = resp.headers.get("Content-Type", "")
                    if not any(t in content_type for t in ["image/", "jpeg", "png", "webp", "gif"]):
                        return {"status": "error", "platform": platform, "reason": "Not an image"}

                    image_bytes = await resp.read()

                result = {
                    "status": "success",
                    "platform": platform,
                    "image_url": image_url,
                    "exif": {},
                    "phash": None,
                    "image_size": None,
                    "image_format": None
                }

                if IMAGE_PROCESSING_AVAILABLE and image_bytes:
                    try:
                        img = Image.open(io.BytesIO(image_bytes))
                        result["image_size"] = f"{img.width}x{img.height}"
                        result["image_format"] = img.format

                        # Extract EXIF metadata
                        exif_data = {}
                        if hasattr(img, "_getexif") and img._getexif():
                            raw_exif = img._getexif() or {}
                            for tag_id, value in raw_exif.items():
                                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                                if tag in ("GPSInfo", "DateTime", "DateTimeOriginal",
                                           "Make", "Model", "Software", "Artist",
                                           "Copyright", "ImageDescription"):
                                    if tag == "GPSInfo":
                                        exif_data["GPSInfo"] = self._parse_gps(value)
                                    else:
                                        exif_data[tag] = str(value)
                        result["exif"] = exif_data

                        # Compute perceptual hash
                        phash = imagehash.phash(img)
                        result["phash"] = str(phash)

                    except Exception as e:
                        logger.debug(f"[ImageIntel] Image parse error {platform}: {e}")

                return result

            except asyncio.TimeoutError:
                return {"status": "error", "platform": platform, "reason": "timeout"}
            except Exception as e:
                logger.debug(f"[ImageIntel] Download error {platform}: {e}")
                return {"status": "error", "platform": platform}

    @staticmethod
    def _parse_gps(gps_info: dict) -> Optional[Dict[str, Any]]:
        """Convert raw EXIF GPS IFD to human-readable lat/lon."""
        try:
            def to_deg(val):
                d, m, s = val
                return float(d) + float(m) / 60 + float(s) / 3600

            lat = to_deg(gps_info.get(2, (0, 0, 0)))
            lon = to_deg(gps_info.get(4, (0, 0, 0)))
            lat_ref = gps_info.get(1, "N")
            lon_ref = gps_info.get(3, "E")
            if lat_ref == "S":
                lat = -lat
            if lon_ref == "W":
                lon = -lon
            return {
                "latitude": round(lat, 6),
                "longitude": round(lon, 6),
                "maps_url": f"https://maps.google.com/?q={lat},{lon}"
            }
        except Exception:
            return None
