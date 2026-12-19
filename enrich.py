"""Per-domain enrichment: cached RDAP/WHOIS age, Cloudflare check, streaming page analysis."""
import asyncio
import hashlib
import html as html_lib
import logging
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import whois

import intel

socket.setdefaulttimeout(5)
logging.getLogger('whois').setLevel(logging.CRITICAL)
logging.getLogger('whois.whois').setLevel(logging.CRITICAL)

MAX_HTML_BYTES = 262_144
BINARY_TYPES = ('image/', 'video/', 'audio/', 'application/pdf', 'application/zip', 'application/octet-stream')

LOGIN_RE = re.compile(r'<input\b[^>]*\btype\s*=\s*["\']?password\b', re.I)
CRED_INPUT_RE = re.compile(
    r'<input\b[^>]*(?:\btype\s*=\s*["\']?(?:email|tel)\b|'
    r'\b(?:name|id|placeholder|autocomplete)\s*=\s*["\'][^"\']*?'
    r'(?:email|e-mail|user|uname|login|userid|phone|otp|passcode|pin|card|cvv|ssn|account))',
    re.I,
)
AUTH_ACTION_RE = re.compile(
    r'(?:<(?:button|input)\b[^>]*(?:sign\s*in|log\s*in|verify|continue|next|unlock|authenticate|confirm)|'
    r'>\s*(?:sign\s*in|log\s*in|verify\s*(?:now|account|identity)?|unlock\s*account|continue)\s*<)',
    re.I,
)
TITLE_RE = re.compile(r'<title[^>]*>(.*?)</title>', re.I | re.S)
FORM_RE = re.compile(r'<form\b[^>]*\baction\s*=\s*["\']?([^"\'\s>]+)', re.I)
STRIP_NOISE_RE = re.compile(r'<(?:script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)>|<!--.*?-->', re.I | re.S)
TAG_RE = re.compile(r'<[^>]+>')
ICON_RE = re.compile(
    r'<link\b(?=[^>]*\brel\s*=\s*["\'][^"\']*?\bicon\b)(?=[^>]*\bhref\s*=\s*["\']?([^"\'\s>]+))[^>]*>',
    re.I,
)
META_REFRESH_RE = re.compile(
    r'<meta\b(?=[^>]*http-equiv\s*=\s*["\']?refresh\b)(?=[^>]*content\s*=\s*["\'][^"\']*?\burl\s*=\s*([^"\'\s;>]+))[^>]*>',
    re.I,
)

_pool = None
_whois_inflight = {}


def _get_pool():
    global _pool
    if _pool is None:
        _pool = ThreadPoolExecutor(max_workers=32)
    return _pool


def _whois(reg_dom):
    try:
        w = whois.whois(reg_dom)
        c = w.creation_date
        c = c[0] if isinstance(c, list) else c
        age = None
        if isinstance(c, datetime):
            if c.tzinfo is None:
                c = c.replace(tzinfo=timezone.utc)
            age = max(0, (datetime.now(timezone.utc) - c).days)
        return age, str(w.registrar or '').strip()
    except Exception:
        return None, ''


async def _classic_whois(reg_dom):
    fut = _whois_inflight.get(reg_dom)
    if fut is None:
        async def _run():
            try:
                loop = asyncio.get_running_loop()
                return await asyncio.wait_for(loop.run_in_executor(_get_pool(), _whois, reg_dom), 6)
            except Exception:
                return None, ''
        fut = asyncio.ensure_future(_run())
        _whois_inflight[reg_dom] = fut
    return await fut


async def whois_age(domain, client):
    """Cached RDAP first; deduplicated classic WHOIS fallback."""
    reg_dom = intel.registered_domain(domain)
    age, registrar = await intel.rdap(reg_dom, client)
    if age is None or not registrar:
        age2, reg2 = await _classic_whois(reg_dom)
        if age is None:
            age = age2
        if not registrar:
            registrar = reg2
    return age, registrar


async def favicon_hash(domain, client, page_url='', html=''):
    urls = []
    if html and page_url:
        m = ICON_RE.search(html)
        if m and not m.group(1).startswith('data:'):
            urls.append(urljoin(page_url, html_lib.unescape(m.group(1))))
    if page_url:
        urls.append(urljoin(page_url, '/favicon.ico'))
    else:
        urls.append(f'https://{domain}/favicon.ico')

    seen = set()
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        try:
            r = await client.get(url, timeout=4)
            ctype = r.headers.get('content-type', '').lower()
            body = r.content
            if r.status_code != 200 or not (16 <= len(body) <= 250_000) or 'text/html' in ctype:
                continue
            head = body.lstrip()[:32].lower()
            if head.startswith((b'<!doctype', b'<html', b'<head', b'<script', b'<body')):
                continue
            return hashlib.md5(body).hexdigest()
        except Exception:
            continue
    return None


def _external_form(html, page_url):
    """True if a form posts to a different registered domain than the page."""
    page_reg = intel.registered_domain(urlparse(page_url).hostname or '')
    for raw_action in FORM_RE.findall(html):
        action = html_lib.unescape(raw_action).strip()
        if not action or action.lower().startswith(('javascript:', '#', 'mailto:', 'tel:', 'about:')):
            continue
        host = urlparse(urljoin(page_url, action)).hostname
        if host and intel.registered_domain(host) != page_reg:
            return True
    return False


def _visible_brand(html, brand):
    cleaned = STRIP_NOISE_RE.sub(' ', html)
    text = html_lib.unescape(TAG_RE.sub(' ', cleaned)).lower()
    if len(brand) <= 3:
        return bool(re.search(rf'\b{re.escape(brand.lower())}\b', text))
    return brand.lower() in text


async def _get_html(url, client):
    async with client.stream('GET', url, timeout=6) as r:
        ctype = r.headers.get('content-type', '').lower()
        if any(ctype.startswith(b) for b in BINARY_TYPES):
            return r.status_code, str(r.url), ''
        chunks, size = [], 0
        async for chunk in r.aiter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_HTML_BYTES:
                break
        raw = b''.join(chunks)[:MAX_HTML_BYTES]
        enc = r.encoding or 'utf-8'
        return r.status_code, str(r.url), raw.decode(enc, errors='ignore')


async def fetch(domain, client, brand, has_ip=True):
    info = {
        'http_status': None, 'title': '', 'login_form': False, 'login_prompt': False,
        'brand_in_title': False, 'brand_in_page': False, 'external_form': False,
        'final_url': '', 'favicon': None,
    }
    if not has_ip:
        return info

    html = ''
    for scheme in ('https', 'http'):
        try:
            status, final_url, html = await _get_html(f'{scheme}://{domain}', client)
            # Follow at most 1 HTML meta-refresh hop
            m = META_REFRESH_RE.search(html[:16384])
            if m:
                nxt = urljoin(final_url, html_lib.unescape(m.group(1).strip('"\'')))
                if nxt != final_url and nxt.startswith(('http://', 'https://')):
                    try:
                        status, final_url, html = await _get_html(nxt, client)
                    except Exception:
                        pass
            t = TITLE_RE.search(html)
            title = html_lib.unescape(' '.join(t.group(1).split()))[:120] if t else ''
            has_pw = bool(LOGIN_RE.search(html))
            has_prompt = (not has_pw) and bool(CRED_INPUT_RE.search(html)) and bool(AUTH_ACTION_RE.search(html))
            b_title = brand.lower() in title.lower()
            info.update(
                http_status=status, final_url=final_url, title=title,
                login_form=has_pw, login_prompt=has_prompt,
                brand_in_title=b_title, brand_in_page=b_title or _visible_brand(html, brand),
                external_form=_external_form(html, final_url),
            )
            break
        except Exception:
            continue

    if info['http_status']:
        info['favicon'] = await favicon_hash(domain, client, info['final_url'], html)
    return info


async def enrich(rec, client, brand, sem):
    has_ip = bool(rec.get('a') or rec.get('aaaa'))
    web_host = rec.get('web_host') or rec['domain']
    async with sem:
        (age, registrar), blocked, page = await asyncio.gather(
            whois_age(rec['domain'], client),
            intel.cf_blocked(rec['domain']),
            fetch(web_host, client, brand, has_ip=has_ip),
        )
    rec.update(page, age_days=age, registrar=registrar, cf_blocked=blocked)
    return rec


def shutdown():
    global _pool
    _whois_inflight.clear()
    intel.reset_cache()
    if _pool is not None:
        _pool.shutdown(wait=False, cancel_futures=True)
        _pool = None
