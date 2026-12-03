from __future__ import annotations
import os, re, time
from .db import connect_db
from pathlib import Path
from domain_blocklist import DomainBlocklist
from .config import load_env as load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

BLOCKLIST = DomainBlocklist.from_json_file(
    str(BASE_DIR / "config" / "blocklist.json"),
    db_path=str(BASE_DIR / "data" / "scraper_cooldowns.sqlite"),
)
load_dotenv(BASE_DIR / ".env")

DB_PATH = Path(os.getenv("LEADS_DB_PATH", BASE_DIR / "leads.db"))
LOG_PATH = Path(os.getenv("SCRAPER_LOG_PATH", BASE_DIR / "scraper.log"))
PROSPECTS_FILE = Path(os.getenv("PROSPECTS_FILE", BASE_DIR / "prospects.json"))
AUTO_DISCOVER = os.getenv("AUTO_DISCOVER", "1").strip().lower() in {"1", "true", "yes"}
SKIP_SEARCH_QUERIES = os.getenv("SKIP_SEARCH_QUERIES", "0").strip().lower() in {"1", "true", "yes"}
VERIFY_DNS = os.getenv("VERIFY_DNS", "1").strip().lower() in {"1", "true", "yes"}
REQUIRE_VERIFIED_EMAIL = os.getenv("REQUIRE_VERIFIED_EMAIL", "1").strip().lower() in {"1", "true", "yes"}
MAX_NEW_LEADS = int(os.getenv("MAX_NEW_LEADS", "110"))
ENRICH_WORKERS = int(os.getenv("ENRICH_WORKERS", "12"))
TARGET_PROFILE = os.getenv("TARGET_PROFILE", "smb").strip().lower()

DEFAULT_DISCOVERY_KEYWORDS = (
    "denverroofing,denverhvac,denverplumbing,denverelectric,coloradoroofing,coloradohvac,"
    "denverdental,denverlaw,coloradoplumbing,coloradoelectric,frontrangeroofing,frontrangehvac,"
    "boulderroofing,boulderhvac,boulderdental,auroraroofing,aurorahvac,lakewoodroofing,"
    "lakewoodplumbing,littletondental,littletonroofing,arvadaplumbing,arvadaroofing,"
    "thorntonhvac,westminsterplumbing,centennialdental,englewoodauto,coloradospringsroofing,"
    "coloradospringshvac,fortcollinsroofing,fortcollinshvac,lovelandplumbing,greeleyhvac,"
    "denverlandscaping,denverremodeling,denverauto,denveraccounting,denvercpa,coloradosolar,"
    "denverchiropractic,coloradoveterinary,denverinsurance,denverrealty,coloradoconstruction"
)

AI_SAAS_DISCOVERY_KEYWORDS = (
    "aiagent,mcpserver,llmops,devtools,aiplatform,saasapi,copilot,vectorsearch,"
    "workflowai,dataapi,agentic,ragpipeline,modelserving,inference,aigateway,cloudapi,"
    "mcpcloud,mcpclient,agentplatform,oauthserver,contextprotocol,aiassistant,llmproxy,"
    "voiceagent,codeagent,enterpriseai,aisdk,mlops,embeddings,knowledgebase,automationai"
)

DEFAULT_SEARCH_QUERIES = [
    '"denver" "roofing" "contact@" OR "info@" OR "office@"',
    '"denver" "hvac" "service@" OR "info@" OR "office@"',
    '"denver" "plumbing" "service@" OR "info@" OR "office@"',
    '"denver" "electrical" OR "electrician" "info@" OR "office@"',
    '"englewood" OR "lakewood" "roofing" OR "hvac" "@"',
    '"aurora" OR "arvada" "plumbing" OR "roofing" "@"',
    '"littleton" OR "centennial" "hvac" OR "dental" "@"',
    '"boulder" OR "longmont" "roofing" OR "plumbing" "@"',
    '"colorado springs" "roofing" OR "hvac" "info@" OR "contact@"',
    '"fort collins" "roofing" OR "plumbing" "info@" OR "office@"',
    '"denver" "dental" "office@" OR "info@"',
    '"denver" "chiropractic" OR "physical therapy" "info@" OR "office@"',
    '"denver" "law firm" OR "attorney" "info@" OR "contact@"',
    '"denver" "cpa" OR "accounting" "info@" OR "contact@"',
    '"denver" "auto repair" OR "collision" "service@" OR "info@"',
    '"denver" "landscaping" OR "tree service" "info@" OR "office@"',
    '"denver" "remodeling" OR "general contractor" "info@" OR "contact@"',
    '"denver" "garage door" OR "locksmith" "service@" OR "info@"',
    '"denver" "pest control" OR "cleaning" "info@" OR "office@"',
    '"denver" "property management" "info@" OR "leasing@"',
    '"colorado" "commercial roofing" "info@" OR "estimating@"',
    '"colorado" "mechanical" OR "heating and cooling" "service@"',
    '"colorado" "veterinary" OR "animal hospital" "info@" OR "office@"',
    '"colorado" "orthodontics" OR "optometry" "office@" OR "info@"',
    '"colorado" "real estate" "info@" OR "contact@"',
    '"colorado" "insurance agency" "info@" OR "contact@"',
    '"colorado" "it services" OR "managed services" "info@" OR "support@"',
    '"colorado" "solar" "info@" OR "sales@"',
    '"westminster" OR "thornton" "roofing" OR "hvac" "info@" OR "office@"',
    '"broomfield" OR "louisville" "dental" OR "plumbing" "info@" OR "office@"',
    '"parker" OR "castle rock" "roofing" OR "landscaping" "info@" OR "contact@"',
    '"golden" OR "wheat ridge" "auto repair" OR "contractor" "info@" OR "service@"',
    '"loveland" OR "greeley" "hvac" OR "electrical" "info@" OR "office@"',
    '"pueblo" OR "grand junction" "roofing" OR "plumbing" "info@" OR "contact@"',
    '"colorado" "custom home builder" OR "architect" "info@" OR "contact@"',
    '"colorado" "flooring" OR "painting contractor" "info@" OR "estimates@"',
]

AI_SAAS_SEARCH_QUERIES = [
    '"model context protocol" OR "mcp server" "contact@" OR "hello@" OR "support@"',
    '"mcp server" "oauth" OR "authentication" "docs" "hello@" OR "support@"',
    '"well-known/oauth-protected-resource" OR "oauth-authorization-server" "mcp"',
    '"well-known/mcp.json" OR "mcp-server" "api" "support@" OR "hello@"',
    '"streamable http" OR "sse" "mcp server" "api" "contact@" OR "hello@"',
    '"claude desktop" OR "cursor" "mcp server" "api key" "support@" OR "hello@"',
    '"ai agent" "api" "hello@" OR "contact@" OR "support@"',
    '"llm" "platform" "openapi" "contact@" OR "hello@"',
    '"developer tools" "api" "support@" OR "hello@"',
    '"workflow automation" "ai" "contact@" OR "hello@"',
    '"vector database" OR "rag" "ai" "contact@" OR "hello@"',
    '"b2b saas" "api documentation" "hello@" OR "support@"',
    '"ai copilot" "enterprise" "contact@" OR "hello@"',
    '"agentic workflow" OR "ai sdk" "documentation" "hello@" OR "team@"',
    '"ai gateway" OR "llm proxy" "enterprise" "contact@" OR "support@"',
    '"voice ai" OR "conversational ai" "api" "hello@" OR "contact@"',
]


AUTO_SEED_METROS = (
    "denver", "aurora", "lakewood", "littleton", "arvada", "boulder", "coloradosprings", "fortcollins",
    "austin", "dallas", "houston", "sanantonio", "phoenix", "scottsdale", "tucson", "saltlakecity",
    "seattle", "bellevue", "portland", "sandiego", "irvine", "losangeles", "sanjose", "sacramento",
    "lasvegas", "albuquerque", "kansascity", "omaha", "minneapolis", "chicago", "indianapolis",
    "columbus", "nashville", "charlotte", "raleigh", "atlanta", "tampa", "orlando", "miami",
    "jacksonville", "boston", "philadelphia", "pittsburgh", "richmond", "baltimore", "oklahomacity",
    "tulsa", "boise", "spokane", "reno", "henderson", "plano", "frisco", "chandler", "gilbert"
)
AUTO_SEED_VERTICALS = (
    ("roofing", "roofing"), ("hvac", "hvac"), ("plumbing", "plumbing"), ("electric", "electrical contractor"),
    ("dental", "dental clinic"), ("law", "law firm"), ("cpa", "cpa firm"), ("accounting", "accounting firm"),
    ("solar", "solar installer"), ("medspa", "med spa"), ("chiropractic", "chiropractic"),
    ("veterinary", "veterinary hospital"), ("insurance", "insurance agency"), ("realty", "commercial real estate"),
    ("mortgage", "mortgage lender"), ("title", "title company"), ("logistics", "freight logistics"),
    ("manufacturing", "precision manufacturing"), ("construction", "commercial construction"),
    ("propertymanagement", "property management"), ("managedit", "managed it services"),
    ("orthodontics", "orthodontics"), ("optometry", "optometry"), ("auto", "auto repair")
)


def _next_seed_offset(namespace: str, total: int, step: int) -> int:
    if total <= step:
        return 0
    try:
        state_db = BASE_DIR / "data" / "scraper_cooldowns.sqlite"
        state_db.parent.mkdir(parents=True, exist_ok=True)
        conn = connect_db(state_db)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS auto_seeder_state (ns TEXT PRIMARY KEY, offset INTEGER NOT NULL);"
        )
        row = conn.execute("SELECT offset FROM auto_seeder_state WHERE ns = ?;", (namespace,)).fetchone()
        cur = int(row[0]) if row else 0
        nxt = (cur + step) % total
        conn.execute(
            "INSERT INTO auto_seeder_state (ns, offset) VALUES (?, ?) "
            "ON CONFLICT(ns) DO UPDATE SET offset = excluded.offset;",
            (namespace, nxt),
        )
        conn.commit()
        conn.close()
        return cur
    except Exception:
        return int(time.time() // 1800) % total


def _generate_dynamic_smb_seeds() -> tuple[list[str], list[str]]:
    kw_pool: list[str] = []
    sq_pool: list[str] = []
    for metro in AUTO_SEED_METROS:
        for slug, label in AUTO_SEED_VERTICALS:
            kw_pool.append(f"{metro}{slug}")
            sq_pool.append(f'"{metro}" "{label}" "founder@" OR "ceo@" OR "owner@" OR "president@"')
    kw_batch = int(os.getenv("AUTO_SEED_KW_BATCH", "28"))
    sq_batch = int(os.getenv("AUTO_SEED_SQ_BATCH", "24"))
    kw_off = _next_seed_offset("smb_kw", len(kw_pool), kw_batch)
    sq_off = _next_seed_offset("smb_sq", len(sq_pool), sq_batch)
    kws = [kw_pool[(kw_off + i) % len(kw_pool)] for i in range(min(kw_batch, len(kw_pool)))]
    sqs = [sq_pool[(sq_off + i) % len(sq_pool)] for i in range(min(sq_batch, len(sq_pool)))]
    return kws, sqs


def _resolve_discovery_keywords() -> list[str]:
    env_kw = os.getenv("DISCOVERY_KEYWORDS", "").strip()
    if env_kw:
        return [q.strip() for q in env_kw.split(",") if q.strip()]
    if TARGET_PROFILE in {"ai", "ai_saas", "mcp", "saas"}:
        return [q.strip() for q in AI_SAAS_DISCOVERY_KEYWORDS.split(",") if q.strip()]
    kws, _ = _generate_dynamic_smb_seeds()
    return kws


def _resolve_search_queries() -> list[str]:
    env_sq = os.getenv("SEARCH_QUERIES", "").strip()
    if env_sq:
        return [q.strip() for q in env_sq.split("|") if q.strip()]
    if TARGET_PROFILE in {"ai", "ai_saas", "mcp", "saas"}:
        return list(AI_SAAS_SEARCH_QUERIES)
    _, sqs = _generate_dynamic_smb_seeds()
    return sqs


DISCOVERY_KEYWORDS = _resolve_discovery_keywords()
SEARCH_QUERIES = _resolve_search_queries()

EXCLUDED_DOMAINS = {
    "abc15.com",
    "actualdomaina.com",
    "actualdomainb.com",
    "amazon.com",
    "ameritas.com",
    "angi.com",
    "apple.com",
    "assetliving.com",
    "aurorasolar.com",
    "avvo.com",
    "banfield.com",
    "bbb.org",
    "bestlawyers.com",
    "bing.com",
    "bitwarden.com",
    "boulderchamber.com",
    "capitalbankmd.com",
    "care.com",
    "ceoworld.biz",
    "chamberofcommerce.com",
    "cloudflare.com",
    "collegefootballnetwork.com",
    "companydata.com",
    "cpadirectory.com",
    "dailykos.com",
    "downeybrand.com",
    "duckduckgo.com",
    "echo.com",
    "example.com",
    "example.net",
    "example.org",
    "facebook.com",
    "findlaw.com",
    "freemanspogli.com",
    "future.loans",
    "github.com",
    "glassdoor.com",
    "godaddy.com",
    "google.com",
    "hauteliving.com",
    "healthgrades.com",
    "homeadvisor.com",
    "homeriver.com",
    "huffpost.com",
    "huggingface.co",
    "indeed.com",
    "instagram.com",
    "ipropertymanagement.com",
    "journalstar.com",
    "justia.com",
    "labusinessjournal.com",
    "ledcor.com",
    "legalzoom.com",
    "linkedin.com",
    "localhost",
    "mapquest.com",
    "mcdonaldhopkins.com",
    "mclaneco.com",
    "medium.com",
    "medvet.com",
    "microsoft.com",
    "newsweek.com",
    "nextdoor.com",
    "nomadik.site",
    "npmjs.com",
    "nypost.com",
    "oldrepublictitle.com",
    "palmetto.com",
    "pets.care",
    "pinterest.com",
    "pitchbook.com",
    "pypi.org",
    "realtor.com",
    "reddit.com",
    "runpod.io",
    "rxo.com",
    "saundersinc.com",
    "squarespace.com",
    "stewart.com",
    "substack.com",
    "superlawyers.com",
    "swinerton.com",
    "targetcompany1.com",
    "targetcompany2.com",
    "targetcompany3.com",
    "theorg.com",
    "thumbtack.com",
    "tiktok.com",
    "transwestern.com",
    "twitter.com",
    "upcounsel.com",
    "verily.com",
    "wealthofgeeks.com",
    "wellnessliving.com",
    "wikimedia.org",
    "wikipedia.org",
    "wix.com",
    "wordpress.com",
    "www.nomadik.site",
    "wyff4.com",
    "x.com",
    "yahoo.com",
    "yellowpages.com",
    "yelp.com",
    "youtube.com",
    "zillow.com",
    "zocdoc.com",
    "zoominfo.com",
}

NON_PROD_LABELS = {"staging", "stage", "dev", "test", "qa", "uat", "sandbox"}
PREFERRED_PREFIXES = ("founder@", "ceo@", "cto@", "ciso@", "owner@", "president@", "ops@", "it@", "admin@", "hello@", "contact@", "support@", "team@", "info@")
EXCLUDED_EMAIL_PREFIXES = ("security@", "abuse@", "postmaster@", "hostmaster@", "noc@", "noreply@", "no-reply@")
GENERIC_TITLES = {
    "welcome",
    "welcome!",
    "home",
    "home page",
    "homepage",
    "index",
    "main",
    "about",
    "about us",
    "contact",
    "contact us",
    "untitled",
    "default",
    "coming soon",
    "under construction",
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
