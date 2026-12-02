from __future__ import annotations

import asyncio
import shutil
import subprocess
import httpx


def query_txt_records(qname: str) -> list[str]:
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        resolver.timeout = 3.0
        resolver.lifetime = 4.0
        answers = resolver.resolve(qname, "TXT")
        return ["".join(part.decode("utf-8", errors="ignore") for part in rdata.strings) for rdata in answers]
    except Exception:
        pass

    dig_bin = shutil.which("dig")
    if dig_bin:
        try:
            proc = subprocess.run(
                [dig_bin, "+short", "+time=3", "+tries=1", "TXT", qname],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            lines = [line.strip().strip('"') for line in proc.stdout.splitlines() if line.strip()]
            return [line for line in lines if not line.startswith(";")]
        except Exception:
            return []
    return []


async def check_perimeter_posture(domain: str, client: httpx.AsyncClient) -> list[str]:
    findings: list[str] = []
    loop = asyncio.get_running_loop()
    root_txt, dmarc_txt = await asyncio.gather(
        loop.run_in_executor(None, query_txt_records, domain),
        loop.run_in_executor(None, query_txt_records, f"_dmarc.{domain}"),
    )

    has_spf = any(rec.lower().startswith("v=spf1") for rec in root_txt)
    dmarc_records = [rec for rec in dmarc_txt if rec.lower().startswith("v=dmarc1")]

    if not dmarc_records:
        findings.append("No DMARC record published (_dmarc), leaving the domain open to email spoofing")
    elif any("p=none" in rec.lower() for rec in dmarc_records):
        findings.append("DMARC policy is set to monitoring-only (p=none) rather than p=reject")

    if not has_spf:
        findings.append("Missing SPF (v=spf1) sender authorization record in DNS")

    try:
        resp = await client.get(f"https://{domain}", follow_redirects=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        if "strict-transport-security" not in headers:
            findings.append("Missing HTTP Strict-Transport-Security (HSTS) header on HTTPS endpoint")
        if "content-security-policy" not in headers:
            findings.append("Missing Content-Security-Policy (CSP) header on primary web root")
    except Exception:
        pass

    return findings
