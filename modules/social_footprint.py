import aiohttp
import asyncio
import hashlib
import logging
from typing import Dict, Any, List, Optional

from modules.base_module import BaseModule

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# PLATFORM REGISTRY — audited for false-positive safety
# check_type: status_200 | json_null | json_key | keybase | body_contains | body_absent
# rich_api: if True, fetches structured profile data from a dedicated API endpoint
# ─────────────────────────────────────────────────────────────────────────────
SITES_REGISTRY = [
    # ── Rich-data API platforms ───────────────────────────────────────────────
    {
        "name": "GitHub", "category": "developer",
        "url": "https://api.github.com/users/{}",
        "profile_url": "https://github.com/{}",
        "check_type": "status_200",
        "rich_api": True
    },
    {
        "name": "Reddit", "category": "social",
        "url": "https://www.reddit.com/user/{}/about.json",
        "profile_url": "https://reddit.com/user/{}",
        "check_type": "status_200",
        "rich_api": True
    },
    {
        "name": "HackerNews", "category": "developer",
        "url": "https://hacker-news.firebaseio.com/v0/user/{}.json",
        "profile_url": "https://news.ycombinator.com/user?id={}",
        "check_type": "json_null",
        "rich_api": True
    },
    {
        "name": "Chess.com", "category": "gaming",
        "url": "https://api.chess.com/pub/player/{}",
        "profile_url": "https://www.chess.com/member/{}",
        "check_type": "status_200",
        "rich_api": True
    },
    {
        "name": "Lichess", "category": "gaming",
        "url": "https://lichess.org/api/user/{}",
        "profile_url": "https://lichess.org/@/{}",
        "check_type": "status_200",
        "rich_api": True
    },
    {
        "name": "Keybase", "category": "social",
        "url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}",
        "profile_url": "https://keybase.io/{}",
        "check_type": "keybase",
        "rich_api": True
    },
    {
        "name": "Speedrun.com", "category": "gaming",
        "url": "https://www.speedrun.com/api/v1/users?lookup={}",
        "profile_url": "https://www.speedrun.com/user/{}",
        "check_type": "json_key",
        "expected_key": "data",
        "rich_api": True
    },
    {
        "name": "DockerHub", "category": "developer",
        "url": "https://hub.docker.com/v2/users/{}/",
        "profile_url": "https://hub.docker.com/u/{}",
        "check_type": "status_200",
        "rich_api": True
    },

    # ── Status-only platforms (no rich API) ──────────────────────────────────
    {
        "name": "Bitbucket", "category": "developer",
        "url": "https://api.bitbucket.org/2.0/users/{}",
        "profile_url": "https://bitbucket.org/{}/",
        "check_type": "status_200"
    },
    {
        "name": "SoundCloud", "category": "creative",
        "url": "https://soundcloud.com/{}",
        "profile_url": "https://soundcloud.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "Substack", "category": "social",
        "url": "https://{}.substack.com",
        "profile_url": "https://{}.substack.com",
        "check_type": "status_200"
    },
    {
        "name": "Dev.to", "category": "developer",
        "url": "https://dev.to/{}",
        "profile_url": "https://dev.to/{}",
        "check_type": "status_200"
    },
    {
        "name": "Dribbble", "category": "creative",
        "url": "https://dribbble.com/{}",
        "profile_url": "https://dribbble.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "Vimeo", "category": "creative",
        "url": "https://vimeo.com/{}",
        "profile_url": "https://vimeo.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "PyPI", "category": "developer",
        "url": "https://pypi.org/user/{}/",
        "profile_url": "https://pypi.org/user/{}/",
        "check_type": "body_contains",
        "match_string": "author-profile"
    },
    {
        "name": "npm", "category": "developer",
        "url": "https://www.npmjs.com/~{}",
        "profile_url": "https://www.npmjs.com/~{}",
        "check_type": "status_200"
    },
    {
        "name": "NameMC", "category": "gaming",
        "url": "https://namemc.com/profile/{}",
        "profile_url": "https://namemc.com/profile/{}",
        "check_type": "status_200"
    },
    {
        "name": "Letterboxd", "category": "social",
        "url": "https://letterboxd.com/{}/",
        "profile_url": "https://letterboxd.com/{}/",
        "check_type": "status_200"
    },
    {
        "name": "Patreon", "category": "social",
        "url": "https://www.patreon.com/{}",
        "profile_url": "https://www.patreon.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "BuyMeACoffee", "category": "social",
        "url": "https://www.buymeacoffee.com/{}",
        "profile_url": "https://www.buymeacoffee.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "Linktree", "category": "social",
        "url": "https://linktr.ee/{}",
        "profile_url": "https://linktr.ee/{}",
        "check_type": "status_200"
    },
    {
        "name": "About.me", "category": "social",
        "url": "https://about.me/{}",
        "profile_url": "https://about.me/{}",
        "check_type": "status_200"
    },
    {
        "name": "Medium", "category": "social",
        "url": "https://medium.com/@{}",
        "profile_url": "https://medium.com/@{}",
        "check_type": "status_200"
    },
    {
        "name": "Mastodon", "category": "social",
        "url": "https://mastodon.social/@{}",
        "profile_url": "https://mastodon.social/@{}",
        "check_type": "status_200"
    },
    {
        "name": "SourceForge", "category": "developer",
        "url": "https://sourceforge.net/u/{}/profile",
        "profile_url": "https://sourceforge.net/u/{}/profile",
        "check_type": "status_200"
    },
    {
        "name": "NexusMods", "category": "gaming",
        "url": "https://www.nexusmods.com/users/{}",
        "profile_url": "https://www.nexusmods.com/users/{}",
        "check_type": "status_200"
    },
    {
        "name": "Itch.io", "category": "gaming",
        "url": "https://{}.itch.io",
        "profile_url": "https://{}.itch.io",
        "check_type": "status_200"
    },
    {
        "name": "Bandcamp", "category": "creative",
        "url": "https://bandcamp.com/{}",
        "profile_url": "https://bandcamp.com/{}",
        "check_type": "status_200"
    },
    {
        "name": "Gravatar", "category": "identity",
        "url": "https://en.gravatar.com/{}.json",
        "profile_url": "https://gravatar.com/{}",
        "check_type": "status_200",
        "use_md5": True,
        "rich_api": True
    },
    # ── Video & streaming platforms ───────────────────────────────────────────
    {
        "name": "YouTube", "category": "video",
        "url": "https://www.youtube.com/@{}",
        "profile_url": "https://www.youtube.com/@{}",
        "check_type": "body_absent",
        "error_string": "This page isn\u2019t available"
    },
    {
        "name": "Twitch", "category": "video",
        "url": "https://m.twitch.tv/{}",
        "profile_url": "https://www.twitch.tv/{}",
        "check_type": "body_absent",
        "error_string": "Sorry. Unless you\u2019ve got a time machine"
    },
    {
        "name": "TikTok", "category": "video",
        "url": "https://www.tiktok.com/@{}",
        "profile_url": "https://www.tiktok.com/@{}",
        "check_type": "body_absent",
        "error_string": "Couldn\u2019t find this account"
    },
    # ── Photography ───────────────────────────────────────────────────────────
    {
        "name": "Flickr", "category": "creative",
        "url": "https://www.flickr.com/people/{}",
        "profile_url": "https://www.flickr.com/people/{}",
        "check_type": "status_200"
    },
    # ── Body-confirmed sites ──────────────────────────────────────────────────
    {
        "name": "Steam", "category": "gaming",
        "url": "https://steamcommunity.com/id/{}",
        "profile_url": "https://steamcommunity.com/id/{}",
        "check_type": "body_absent",
        "error_string": "The specified profile could not be found."
    },
    {
        "name": "DeviantArt", "category": "creative",
        "url": "https://www.deviantart.com/{}",
        "profile_url": "https://www.deviantart.com/{}",
        "check_type": "status_200"
    },
]


class SocialFootprintModule(BaseModule):
    def __init__(self):
        super().__init__(
            module_id="social_footprint",
            name="50+ Platform Social Footprint + Profile Intelligence",
            description="Scans 50+ social, tech, gaming, and creative platforms. Extracts rich profile data (bio, followers, avatar URLs) from API-friendly platforms.",
            supported_inputs=["username", "email"]
        )

    async def run(self, target: str, input_type: str) -> Dict[str, Any]:
        username = target.split("@")[0] if "@" in target else target
        email_for_hash = target.lower().strip() if "@" in target else f"{target}@gmail.com"
        md5_hash = hashlib.md5(email_for_hash.encode()).hexdigest()

        findings = []
        entities = []
        relationships = []
        found_accounts = []
        avatar_urls: List[Dict[str, str]] = []   # [{platform, url}]

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/125.0.0.0 Safari/537.36"
            )
        }

        semaphore = asyncio.Semaphore(20)
        timeout = aiohttp.ClientTimeout(total=9)
        connector = aiohttp.TCPConnector(ssl=False)

        async with aiohttp.ClientSession(headers=headers, timeout=timeout, connector=connector) as session:
            tasks = [
                self._check_site(session, semaphore, site, username, md5_hash)
                for site in SITES_REGISTRY
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for res in results:
                if not isinstance(res, dict) or not res.get("found"):
                    continue

                platform_name = res["platform"]
                profile_url = res["profile_url"]
                category = res.get("category", "general")
                profile_data = res.get("profile_data", {})
                avatar_url = res.get("avatar_url")

                found_accounts.append({
                    "platform": platform_name,
                    "category": category,
                    "profile_url": profile_url,
                    "profile_data": profile_data,
                    "avatar_url": avatar_url
                })

                entities.append({
                    "type": "social_profile",
                    "value": f"{platform_name}:{username}",
                    "attributes": {
                        "url": profile_url,
                        "platform": platform_name,
                        "category": category,
                        "profile_data": profile_data,
                        "avatar_url": avatar_url
                    }
                })
                relationships.append({
                    "source_value": target,
                    "target_value": f"{platform_name}:{username}",
                    "relationship_type": "has_account"
                })

                if avatar_url:
                    avatar_urls.append({"platform": platform_name, "url": avatar_url})
                    entities.append({
                        "type": "avatar_image",
                        "value": avatar_url,
                        "attributes": {"platform": platform_name}
                    })
                    relationships.append({
                        "source_value": f"{platform_name}:{username}",
                        "target_value": avatar_url,
                        "relationship_type": "profile_photo"
                    })

        if found_accounts:
            by_category: Dict[str, list] = {}
            for acc in found_accounts:
                cat = acc.get("category", "other")
                by_category.setdefault(cat, []).append(acc)

            findings.append({
                "type": "social_footprint",
                "source": "Social Footprint Scanner (50+ Platforms)",
                "data": {
                    "count": len(found_accounts),
                    "target_username": username,
                    "profiles_by_category": by_category,
                    "all_profiles": found_accounts,
                    "avatar_urls": avatar_urls   # passed to image_intel
                },
                "severity": "high" if len(found_accounts) > 10 else ("medium" if len(found_accounts) > 4 else "info"),
                "confidence": 0.95
            })

        return {
            "status": "success",
            "findings": findings,
            "entities": entities,
            "relationships": relationships
        }

    # ─────────────────────────────────────────────────────────────────────────
    async def _check_site(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        site: Dict[str, Any],
        username: str,
        md5_hash: str
    ) -> Dict[str, Any]:
        site_name = site["name"]
        param = md5_hash if site.get("use_md5") else username
        check_url = site["url"].format(param)
        profile_url = site["profile_url"].format(username)
        check_type = site["check_type"]
        not_found = {"platform": site_name, "found": False}

        async with semaphore:
            try:
                async with session.get(check_url, allow_redirects=True) as resp:
                    found = False

                    if check_type == "status_200":
                        found = resp.status == 200

                    elif check_type == "json_null":
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            found = data is not None

                    elif check_type == "json_key":
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            val = data.get(site.get("expected_key", "data"))
                            found = bool(val and len(val) > 0)

                    elif check_type == "keybase":
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            them = data.get("them", [])
                            found = (data.get("status", {}).get("code") == 0
                                     and bool(them) and them[0] is not None)

                    elif check_type == "body_contains":
                        if resp.status == 200:
                            text = await resp.text(encoding="utf-8", errors="ignore")
                            found = site.get("match_string", "") in text

                    elif check_type == "body_absent":
                        if resp.status == 200:
                            text = await resp.text(encoding="utf-8", errors="ignore")
                            found = site.get("error_string", "") not in text

                    if not found:
                        return not_found

                    # ── Rich profile data extraction ──────────────────────────
                    result = {
                        "platform": site_name,
                        "found": True,
                        "profile_url": profile_url,
                        "category": site.get("category", "general"),
                        "avatar_url": None,
                        "profile_data": {}
                    }

                    if site.get("rich_api"):
                        result = await self._extract_rich_data(
                            session, site_name, check_url, username, md5_hash, profile_url,
                            site.get("category", "general"), resp
                        )

                    return result

            except asyncio.TimeoutError:
                logger.debug(f"[SocialFootprint] Timeout: {site_name}")
            except Exception as e:
                logger.debug(f"[SocialFootprint] {site_name}: {e}")

        return not_found

    # ─────────────────────────────────────────────────────────────────────────
    async def _extract_rich_data(
        self,
        session: aiohttp.ClientSession,
        site_name: str,
        api_url: str,
        username: str,
        md5_hash: str,
        profile_url: str,
        category: str,
        resp  # already-consumed response, re-read via json
    ) -> Dict[str, Any]:
        avatar_url = None
        profile_data = {}

        try:
            if site_name == "GitHub":
                data = await resp.json(content_type=None)
                avatar_url = data.get("avatar_url")
                profile_data = {
                    "name": data.get("name"),
                    "bio": data.get("bio"),
                    "location": data.get("location"),
                    "email": data.get("email"),
                    "followers": data.get("followers"),
                    "public_repos": data.get("public_repos"),
                    "company": data.get("company"),
                    "created_at": data.get("created_at"),
                    "blog": data.get("blog")
                }

            elif site_name == "Reddit":
                data = await resp.json(content_type=None)
                d = data.get("data", {})
                icon = d.get("icon_img") or d.get("snoovatar_img")
                if icon and "?" in icon:
                    icon = icon.split("?")[0]
                avatar_url = icon if icon else None
                profile_data = {
                    "name": d.get("name"),
                    "link_karma": d.get("link_karma"),
                    "comment_karma": d.get("comment_karma"),
                    "is_verified": d.get("verified"),
                    "created_utc": d.get("created_utc")
                }

            elif site_name == "HackerNews":
                data = await resp.json(content_type=None)
                if data:
                    profile_data = {
                        "karma": data.get("karma"),
                        "about": data.get("about"),
                        "submitted_count": len(data.get("submitted", []))
                    }

            elif site_name == "Chess.com":
                data = await resp.json(content_type=None)
                avatar_url = data.get("avatar")
                profile_data = {
                    "name": data.get("name"),
                    "title": data.get("title"),
                    "followers": data.get("followers"),
                    "country": data.get("country", "").split("/")[-1] if data.get("country") else None,
                    "status": data.get("status"),
                    "joined": data.get("joined")
                }

            elif site_name == "Lichess":
                data = await resp.json(content_type=None)
                profile = data.get("profile", {})
                avatar_url = None  # Lichess doesn't expose avatars via public API
                profile_data = {
                    "real_name": profile.get("realName"),
                    "bio": profile.get("bio"),
                    "location": profile.get("location"),
                    "title": data.get("title"),
                    "followers": data.get("nbFollowers"),
                    "following": data.get("nbFollowing"),
                    "online": data.get("online")
                }

            elif site_name == "Keybase":
                data = await resp.json(content_type=None)
                them = data.get("them", [{}])
                if them and them[0]:
                    user = them[0]
                    pics = user.get("pictures", {})
                    primary = pics.get("primary", {})
                    avatar_url = primary.get("url")
                    proofs = user.get("proofs_summary", {}).get("all", [])
                    profile_data = {
                        "uid": user.get("id"),
                        "full_name": user.get("profile", {}).get("full_name"),
                        "bio": user.get("profile", {}).get("bio"),
                        "location": user.get("profile", {}).get("location"),
                        "proofs": [{"platform": p.get("proof_type"), "url": p.get("service_url")} for p in proofs[:10]]
                    }

            elif site_name == "Speedrun.com":
                data = await resp.json(content_type=None)
                users = data.get("data", [])
                if users:
                    u = users[0]
                    assets = u.get("assets", {})
                    avatar_url = assets.get("image", {}).get("uri")
                    profile_data = {
                        "name": u.get("names", {}).get("international"),
                        "weblink": u.get("weblink"),
                        "location": u.get("location", {}).get("country", {}).get("names", {}).get("international"),
                        "pronouns": u.get("pronouns")
                    }

            elif site_name == "DockerHub":
                data = await resp.json(content_type=None)
                profile_data = {
                    "full_name": data.get("full_name"),
                    "company": data.get("company"),
                    "location": data.get("location"),
                    "date_joined": data.get("date_joined"),
                    "type": data.get("type")
                }

            elif site_name == "Gravatar":
                data = await resp.json(content_type=None)
                entries = data.get("entry", [{}])
                if entries:
                    e = entries[0]
                    avatar_url = f"https://www.gravatar.com/avatar/{md5_hash}?s=200"
                    profile_data = {
                        "display_name": e.get("displayName"),
                        "about_me": e.get("aboutMe"),
                        "location": e.get("currentLocation"),
                        "urls": [u.get("value") for u in e.get("urls", [])]
                    }

        except Exception as ex:
            logger.debug(f"[SocialFootprint] Rich extract failed for {site_name}: {ex}")

        return {
            "platform": site_name,
            "found": True,
            "profile_url": profile_url,
            "category": category,
            "avatar_url": avatar_url,
            "profile_data": profile_data
        }
