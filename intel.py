"""Live lookups only (no file downloads): domain parsing, Cloudflare 1.1.1.2 check, cached RDAP."""
import asyncio
from datetime import datetime, timezone

import dns.asyncresolver

SECOND_LEVEL = {
    'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'mil', 'nic',
    'sch', 'nhs', 'police', 'mod', 'asn', 'id', 'biz', 'info', 'pro', 'nom', 'asso', 'presse',
}
# Direct authoritative RDAP endpoints avoid rdap.org 302 redirects and rate limits
RDAP_DIRECT = {
    'com': 'https://rdap.verisign.com/com/v1/domain/',
    'net': 'https://rdap.verisign.com/net/v1/domain/',
    'org': 'https://rdap.publicinterestregistry.org/rdap/domain/',
    'xyz': 'https://rdap.centralnic.com/xyz/domain/',
    'online': 'https://rdap.centralnic.com/online/domain/',
    'site': 'https://rdap.centralnic.com/site/domain/',
    'top': 'https://rdap.zdnsgtld.com/top/domain/',
    'info': 'https://rdap.afilias-srs.net/rdap/info/domain/',
    'io': 'https://rdap.nic.io/domain/',
    'me': 'https://rdap.nic.me/domain/',
    'co': 'https://rdap.nic.co/domain/',
    'app': 'https://pubapi.registry.google/rdap/domain/',
    'dev': 'https://pubapi.registry.google/rdap/domain/',
    'page': 'https://pubapi.registry.google/rdap/domain/',
}

_cf = dns.asyncresolver.Resolver(configure=False)
_cf.nameservers = ['1.1.1.2', '1.0.0.2']   # Cloudflare malware-blocking DNS
_cf.timeout = 2.0
_cf.lifetime = 3.0

_rdap_sem = None
_rdap_inflight = {}


def _get_rdap_sem():
    global _rdap_sem
    if _rdap_sem is None:
        _rdap_sem = asyncio.Semaphore(15)
    return _rdap_sem


def split_domain(host):
    """Split 'a.b.sbi.co.in' -> ('a.b', 'sbi', 'co.in'); 'paypal.com' -> ('', 'paypal', 'com')."""
    parts = [p for p in host.lower().strip('.').split('.') if p]
    if len(parts) < 2:
        return '', (parts[0] if parts else ''), ''
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        tld = f'{parts[-2]}.{parts[-1]}'
        sld = parts[-3]
        sub = '.'.join(parts[:-3])
    else:
        tld = parts[-1]
        sld = parts[-2]
        sub = '.'.join(parts[:-2])
    return sub, sld, tld


_VISUAL_TRANS = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '@': 'a', '$': 's'})


def visual_skeleton(text):
    """Map common ASCII homoglyphs ('rnicrosoft', 'v1sa', 'paypa1') closer to plain letters."""
    s = text.lower().replace('rn', 'm').replace('vv', 'w')
    return s.translate(_VISUAL_TRANS)


def registered_domain(host):
    """Return registrable eTLD+1: 'a.b.example.co.uk' -> 'example.co.uk'."""
    _, sld, tld = split_domain(host)
    return f'{sld}.{tld}' if sld and tld else host.lower().strip('.')


async def cf_blocked(domain):
    """True if Cloudflare 1.1.1.2 blocks the domain as known malware/phishing (0.0.0.0)."""
    try:
        ans = await _cf.resolve(domain, 'A')
        return any(a.to_text() == '0.0.0.0' for a in ans)
    except Exception:
        return False


def _vcard_name(entity):
    try:
        for item in entity['vcardArray'][1]:
            if item[0] in ('fn', 'org') and item[3]:
                val = item[3]
                return str(val[0] if isinstance(val, list) else val).strip()
    except Exception:
        pass
    for sub in entity.get('entities', []):
        name = _vcard_name(sub)
        if name:
            return name
    return ''


async def _rdap_fetch(reg_dom, client):
    _, _, tld = split_domain(reg_dom)
    base = RDAP_DIRECT.get(tld, 'https://rdap.org/domain/')
    urls = [f'{base}{reg_dom}']
    if base != 'https://rdap.org/domain/':
        urls.append(f'https://rdap.org/domain/{reg_dom}')
    headers = {'Accept': 'application/rdap+json, application/json'}
    async with _get_rdap_sem():
        for url in urls:
            try:
                r = await client.get(url, timeout=6, headers=headers)
                if r.status_code == 429:
                    await asyncio.sleep(0.8)
                    r = await client.get(url, timeout=6, headers=headers)
                if r.status_code != 200:
                    continue
                j = r.json()
                age = None
                for ev in j.get('events', []):
                    if ev.get('eventAction') in ('registration', 'registered') and ev.get('eventDate'):
                        d = datetime.fromisoformat(ev['eventDate'].replace('Z', '+00:00'))
                        if d.tzinfo is None:
                            d = d.replace(tzinfo=timezone.utc)
                        age = max(0, (datetime.now(timezone.utc) - d).days)
                        break
                registrar = ''
                for ent in j.get('entities', []):
                    if 'registrar' in ent.get('roles', []):
                        registrar = _vcard_name(ent)
                        if registrar:
                            break
                if age is not None or registrar:
                    return age, registrar
            except Exception:
                continue
    return None, ''


async def rdap(domain, client):
    """Deduplicated RDAP lookup cached per registered domain."""
    reg_dom = registered_domain(domain)
    fut = _rdap_inflight.get(reg_dom)
    if fut is None:
        fut = asyncio.ensure_future(_rdap_fetch(reg_dom, client))
        _rdap_inflight[reg_dom] = fut
    return await fut


def reset_cache():
    global _rdap_sem
    _rdap_inflight.clear()
    _rdap_sem = None
