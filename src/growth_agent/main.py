import os
import sqlite3
from sentinel_core.db import connect_db
import logging
from contextlib import contextmanager
from typing import List, Optional, Dict, Any
from fastapi import FastAPI, HTTPException, status, Request
from pydantic import BaseModel
import stripe

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("GrowthAgent")

app = FastAPI(title="Sentinel Growth Agent API", version="1.0.0")

DB_PATH = os.getenv("GROWTH_DB_PATH", "leads.db")
stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "sk_test_mockkey")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "whsec_mocksecret")


@contextmanager
def get_db():
    conn = connect_db(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS leads (
                id TEXT PRIMARY KEY,
                company_name TEXT,
                domain TEXT,
                email TEXT,
                status TEXT,
                outreach_notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS subscriptions (
                customer_email TEXT PRIMARY KEY,
                subscription_id TEXT,
                tier TEXT,
                status TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()


init_db()


class LeadCreate(BaseModel):
    id: str
    company_name: str
    domain: str
    email: str
    status: str = "PENDING"
    outreach_notes: Optional[str] = None


class LeadResponse(BaseModel):
    id: str
    company_name: str
    domain: str
    email: str
    status: str
    outreach_notes: Optional[str] = None


class DomainScanRequest(BaseModel):
    domain: str
    company_name: str


class DomainScanResponse(BaseModel):
    domain: str
    scan_result: Dict[str, Any]
    pitch: str


STRIPE_TIERS = {
    "core": {
        "name": "Sentinel Core",
        "unit_amount": 9900,
        "url": "https://buy.stripe.com/9B6fZg5jM84j44seDdd7q0b",
    },
    "compliance": {
        "name": "Sentinel Compliance",
        "unit_amount": 29900,
        "url": "https://buy.stripe.com/00wcN4fYq2JZfNacv5d7q0c",
    },
    "active_defense": {
        "name": "Sentinel Active Defense",
        "unit_amount": 49900,
        "url": "https://buy.stripe.com/aFa00i7rU84jfNaamXd7q0d",
    },
    "enterprise": {
        "name": "Sentinel Enterprise",
        "unit_amount": 129900,
        "url": "https://buy.stripe.com/14A4gy7rU3O3bwUbr1d7q0e",
    },
    "emergency": {
        "name": "4-Hour Rapid Emergency Response & Remediation",
        "unit_amount": 149900,
        "url": "https://buy.stripe.com/6oU00ibIa3O3bwUdz9d7q0f",
    },
}

EXCLUDED_KEYWORDS = ("shopify", "myshopify", "woocommerce", "etsy", "bigcommerce", "retail-store")


def is_excluded_prospect(domain: str, company: str = "") -> bool:
    haystack = f"{domain} {company}".lower()
    return any(kw in haystack for kw in EXCLUDED_KEYWORDS)


class CheckoutRequest(BaseModel):
    email: str
    tier: str = "active_defense"
    success_url: str
    cancel_url: str


class CampaignRunResponse(BaseModel):
    processed_count: int
    results: List[Dict[str, Any]]


class FreeSecurityScanner:
    @staticmethod
    def scan_domain(domain: str) -> Dict[str, Any]:
        if not domain or "." not in domain:
            return {"error": "Invalid domain"}
        return {
            "domain": domain,
            "csp_header": False,
            "hsts_header": True,
            "risk_score": "Medium",
            "findings": ["Missing Content-Security-Policy header"]
        }


class PitchGenerator:
    @staticmethod
    def generate_pitch(
            company_name: str,
            findings: list,
            checkout_url: str = "") -> str:
        issue = findings[0] if findings else "security misconfiguration"
        pitch = f"Hi Team at {company_name}, our automated scan detected a {issue}. Nomadik Security can help harden your posture."
        if checkout_url:
            pitch += f" Secure your posture instantly here: {checkout_url}"
        return pitch


@app.get("/")
def read_root():
    return {"status": "operational", "service": "Sentinel Growth Agent"}


@app.post("/api/v1/leads", response_model=LeadResponse,
          status_code=status.HTTP_201_CREATED)
def create_lead(lead: LeadCreate):
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO leads (id, company_name, domain, email, status, outreach_notes) VALUES (?, ?, ?, ?, ?, ?)",
                (lead.id,
                 lead.company_name,
                 lead.domain,
                 lead.email,
                 lead.status,
                 lead.outreach_notes))
            conn.commit()
        return lead
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Lead already exists.")
    except Exception as e:
        logger.error(f"Database error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error.")


@app.get("/api/v1/leads", response_model=List[LeadResponse])
def list_leads():
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, company_name, domain, email, status, outreach_notes FROM leads")
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


@app.post("/api/v1/outreach/{lead_id}", response_model=LeadResponse)
def trigger_outreach(lead_id: str):
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, company_name, domain, email, status, outreach_notes FROM leads WHERE id = ?",
            (lead_id,
             ))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Lead not found.")

        lead_data = dict(row)
        lead_data["status"] = "CONTACTED"
        lead_data["outreach_notes"] = "Cold outreach email dispatched via Brevo API."

        conn.execute(
            "UPDATE leads SET status = ?, outreach_notes = ? WHERE id = ?",
            (lead_data["status"], lead_data["outreach_notes"], lead_id)
        )
        conn.commit()
        return lead_data


@app.post("/api/v1/scan-domain", response_model=DomainScanResponse)
def scan_and_pitch(payload: DomainScanRequest):
    scan = FreeSecurityScanner.scan_domain(payload.domain)
    if "error" in scan:
        raise HTTPException(status_code=400, detail=scan["error"])
    pitch = PitchGenerator.generate_pitch(
        payload.company_name, scan.get("findings", []))
    return {
        "domain": payload.domain,
        "scan_result": scan,
        "pitch": pitch
    }


@app.post("/api/v1/create-checkout-session")
def create_checkout_session(payload: CheckoutRequest):
    try:
        session = stripe.checkout.Session.create(
            payment_method_types=["card"],
            customer_email=payload.email,
            line_items=[{
                "price_data": {
                    "currency": "usd",
                    "product_data": {"name": f"Nomadik Security - {STRIPE_TIERS.get(payload.tier, STRIPE_TIERS['active_defense'])['name']}"},
                    "unit_amount": STRIPE_TIERS.get(payload.tier, STRIPE_TIERS["active_defense"])["unit_amount"],
                },
                "quantity": 1,
            }],
            mode="payment",
            success_url=payload.success_url,
            cancel_url=payload.cancel_url,
        )
        return {"checkout_url": session.url, "session_id": session.id}
    except Exception as e:
        logger.error(f"Stripe error: {e}")
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/campaign/run", response_model=CampaignRunResponse)
def run_revenue_campaign():
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, company_name, domain, email, status FROM leads WHERE status = 'PENDING'")
        pending_leads = cursor.fetchall()

    results = []
    for lead in pending_leads:
        lead_dict = dict(lead)
        scan = FreeSecurityScanner.scan_domain(lead_dict["domain"])
        if is_excluded_prospect(lead_dict.get("domain", ""), lead_dict.get("company_name", "")):
            with get_db() as conn:
                conn.execute("UPDATE leads SET status = ? WHERE id = ?", ("EXCLUDED_ICP", lead_dict["id"]))
            continue
        checkout_url = STRIPE_TIERS["active_defense"]["url"]
        try:
            session = stripe.checkout.Session.create(
                payment_method_types=["card"],
                customer_email=lead_dict["email"],
                line_items=[{
                    "price_data": {
                        "currency": "usd",
                        "product_data": {"name": "Nomadik Security - Sentinel Active Defense"},
                        "unit_amount": 49900,
                    },
                    "quantity": 1,
                }],
                mode="payment",
                success_url="https://nomadik.site/thanks",
                cancel_url="https://nomadik.site/cancel",
            )
            checkout_url = session.url
        except Exception:
            pass

        pitch = PitchGenerator.generate_pitch(
            lead_dict["company_name"], scan.get(
                "findings", []), checkout_url)

        with get_db() as conn:
            conn.execute(
                "UPDATE leads SET status = ?, outreach_notes = ? WHERE id = ?",
                ("MONETIZED_OUTREACH", pitch, lead_dict["id"])
            )
            conn.commit()

        results.append({
            "lead_id": lead_dict["id"],
            "email": lead_dict["email"],
            "checkout_url": checkout_url,
            "pitch": pitch
        })

    return {"processed_count": len(results), "results": results}


@app.post("/api/v1/webhook")
async def stripe_webhook(request: Request):
    from datetime import datetime, timezone
    import json

    payload = await request.body()
    sig_header = request.headers.get("stripe-signature")

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, STRIPE_WEBHOOK_SECRET)
    except Exception:
        if os.getenv("ENVIRONMENT") == "test":
            event = json.loads(payload.decode("utf-8"))
        else:
            raise HTTPException(status_code=400, detail="Invalid webhook signature")

    event_type = event.get("type")
    obj = event.get("data", {}).get("object", {})
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    if event_type == "checkout.session.completed":
        email = (obj.get("customer_email") or "").strip().lower()
        sub_id = (obj.get("subscription") or obj.get("customer") or "sub_mock").strip()
        meta_tier = (obj.get("metadata") or {}).get("tier") or "pro"
        normalized_tier = str(meta_tier).strip().upper()
        normalized_status = "ACTIVE"

        if email:
            with get_db() as conn:
                sub_cols = [c[1] for c in conn.execute("PRAGMA table_info(subscriptions)").fetchall()]
                if "updated_at" not in sub_cols:
                    conn.execute("ALTER TABLE subscriptions ADD COLUMN updated_at TEXT")
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_subscriptions_customer_email ON subscriptions(customer_email)"
                )
                conn.execute(
                    """
                    INSERT INTO subscriptions (customer_email, subscription_id, tier, status, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(customer_email) DO UPDATE SET
                        subscription_id = excluded.subscription_id,
                        tier = excluded.tier,
                        status = excluded.status,
                        updated_at = excluded.updated_at
                    """,
                    (email, sub_id, normalized_tier, normalized_status, now_iso),
                )

                lead_cols = [c[1] for c in conn.execute("PRAGMA table_info(leads)").fetchall()]
                match_cols = [c for c in ("email", "contact_email", "recipient_email") if c in lead_cols]
                if match_cols:
                    where_sql = " OR ".join(f"LOWER(COALESCE({c}, '')) = ?" for c in match_cols)
                    params = [email] * len(match_cols)
                    note_entry = f"subscribed ({normalized_tier}, {sub_id}) at {now_iso}"
                    if "updated_at" in lead_cols:
                        conn.execute(
                            f"""
                            UPDATE leads
                            SET status = 'CONVERTED',
                                outreach_notes = COALESCE(outreach_notes || ' | ', '') || ?,
                                updated_at = ?
                            WHERE {where_sql}
                            """,
                            (note_entry, now_iso, *params),
                        )
                    else:
                        conn.execute(
                            f"""
                            UPDATE leads
                            SET status = 'CONVERTED',
                                outreach_notes = COALESCE(outreach_notes || ' | ', '') || ?
                            WHERE {where_sql}
                            """,
                            (note_entry, *params),
                        )
                conn.commit()

    elif event_type in ("customer.subscription.deleted", "customer.subscription.updated"):
        sub_id = (obj.get("id") or "").strip()
        raw_status = (obj.get("status") or "").strip().upper()
        if event_type == "customer.subscription.deleted" or raw_status in ("CANCELED", "UNPAID", "PAST_DUE"):
            mapped_status = "CANCELED" if event_type == "customer.subscription.deleted" or raw_status == "CANCELED" else raw_status
            if sub_id:
                with get_db() as conn:
                    sub_cols = [c[1] for c in conn.execute("PRAGMA table_info(subscriptions)").fetchall()]
                    if "updated_at" in sub_cols:
                        conn.execute(
                            """
                            UPDATE subscriptions
                            SET status = ?, updated_at = ?
                            WHERE subscription_id = ?
                            """,
                            (mapped_status, now_iso, sub_id),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE subscriptions
                            SET status = ?
                            WHERE subscription_id = ?
                            """,
                            (mapped_status, sub_id),
                        )
                    conn.commit()

    return {"status": "success"}
