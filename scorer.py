"""Graded risk scoring 0-100 with low false-positive brand filtering and clear verdicts."""
import math
from urllib.parse import urlparse

from rapidfuzz.distance import Levenshtein

import intel

STRICT_CORP_REGISTRARS = (
    'markmonitor', 'csc corporate', 'cscglobal', 'com laude', 'safenames',
    'brandsight', 'corsearch', 'clarivate', 'nom-iq', 'ebrand', 'lexsynergy', '码恪御标',
)
SHARED_NS = (
    'cloudflare.', 'awsdns-', 'domaincontrol.', 'registrar-servers.', 'digitalocean.',
    'vercel-dns.', 'netlify.', 'linode.', 'hetzner.', 'ovh.', 'dns-parking.',
    'googledomains.', 'nsone.', 'azure-dns.', 'porkbun.', 'dyna-ns.', 'name.com',
    'name-services.', 'gandi.', 'ionos.', 'wixdns.', 'squarespacedns.', 'wordpress.',
    'he.net', 'hichina.', 'dnspod.', 'aliyun.', 'ultradns.', 'hostgator.', 'bluehost.',
    'dreamhost.',
)
PARK_NS = (
    'parkingcrew', 'abovedomains', 'above.com', 'afternic', 'sedoparking', 'bodis',
    'parklogic', 'domainmx', 'sawsells', 'dnsowl', 'rentondc', 'dan.com', 'undeveloped',
    'huge-domains', 'hugedomains', 'ztomy', 'parked', 'cashparking', 'rookdns',
    'kirklanddc', 'torresdns', 'wombatdns',
)
PARK_HOSTS = (
    'dan.com', 'afternic.com', 'sedo.com', 'hugedomains.com', 'forsale.ddot.in',
    'adscheaper.com', 'sav.com', 'squadhelp.com', 'atom.com', 'parkingcrew.net',
)
PARK_WORDS = (
    'for sale', 'buy this domain', 'domain is for sale', 'coming soon', 'parked',
    'domain name registration', 'domain registered', 'hugedomains', 'sedo',
)
PARK_MX = ('park-mx', '0 .', '300 ~.', 'mail.h-email.net', 'hostedmxserver.com')
CHALLENGE_WORDS = ('just a moment', 'attention required', 'access denied', 'checking your browser')

RISKY_TLDS = {
    'xyz', 'top', 'icu', 'buzz', 'online', 'site', 'live', 'click', 'link', 'shop',
    'support', 'pw', 'cc', 'club', 'work', 'info', 'tk', 'ml', 'ga', 'cf', 'gq',
    'sbs', 'cfd', 'rest',
}
LURE_WORDS = {
    'login', 'signin', 'verify', 'verification', 'secure', 'security', 'update',
    'account', 'auth', 'confirm', 'wallet', 'unlock', 'alert', 'recover', 'billing',
    'support', 'helpdesk', 'portal', 'official', 'webscr',
}

VERDICTS = ((70, 'PHISHING-LIKELY'), (45, 'SUSPICIOUS'), (22, 'WATCH'), (0, 'LOW'))


def _host(url):
    try:
        return (urlparse(url).hostname or '').lower().strip('.')
    except Exception:
        return ''


def _decay(days, max_pts, horizon):
    """Sliding points: day 0 = max_pts, falls smoothly on a log curve to 0 at `horizon` days."""
    if days is None:
        return 0
    return round(max_pts * max(0.0, 1 - math.log10(days + 1) / math.log10(horizon + 1)))


def _owned(rec, target, brand, tinfo):
    """Return ownership reason ONLY when non-spoofable signals prove brand control."""
    ns_list = [n.lower().strip('.') for n in rec.get('ns', [])]
    if any(n == target or n.endswith('.' + target) or n.endswith(f'.{brand}corp.com') for n in ns_list):
        return 'brand-dns'

    private_target_ns = {
        n.lower().strip('.') for n in tinfo.get('ns', ())
        if not any(s in n.lower() for s in SHARED_NS)
    }
    if len(set(ns_list) & private_target_ns) >= 2:
        return 'same-private-ns-as-brand'

    reg = (rec.get('registrar') or '').lower()
    title = (rec.get('title') or '').lower()
    if reg and any(p in reg for p in STRICT_CORP_REGISTRARS):
        return 'brand-protection-registrar'
    if 'registered & protected by markmonitor' in title and any('markmonitor' in n for n in ns_list):
        return 'brand-protection-registrar'

    host = _host(rec.get('final_url', ''))
    if host == target or host.endswith('.' + target):
        age = rec.get('age_days')
        # Newly registered domain redirecting '/' to target can be a cloaked phishing kit
        if age is None or age >= 90:
            return 'redirects-to-official'
    return None


def _name_and_structure(domain, brand):
    sub, sld, tld = intel.split_domain(domain)
    labels = [l for l in ([sld] + sub.split('.')) if l]
    tokens = set(labels)
    for l in labels:
        tokens.update(l.replace('_', '-').split('-'))
    tokens.discard('')

    b_skel = intel.visual_skeleton(brand)
    best = max(
        (max(Levenshtein.normalized_similarity(brand, t),
             Levenshtein.normalized_similarity(b_skel, intel.visual_skeleton(t)))
         for t in tokens),
        default=0,
    )
    s, why = 0, []

    if sld == brand and not sub:
        s += 18; why.append('exact-brand-tld')
    elif brand in tokens:
        s += 15; why.append('brand-combo')
    elif best >= 0.75:
        s += round(14 + (best - 0.75) * 40); why.append(f'typo({best:.2f})')
    elif brand in domain:
        s += 11; why.append('brand-embedded')

    if 'xn--' in domain:
        s += 6; why.append('punycode')
    s = min(s, 26)

    struct = 0
    if tld in RISKY_TLDS:
        struct += 6; why.append('risky-tld')
    if tokens & LURE_WORDS or any(any(w in l for w in ('login', 'signin', 'verify', 'secure', 'account', 'update')) for l in labels if l != brand):
        struct += 6; why.append('lure-keyword')
    if sub and (brand in sub or any(Levenshtein.normalized_similarity(brand, t) >= 0.8 for t in sub.replace('-', '.').split('.'))):
        struct += 6; why.append('subdomain-lure')

    return s + min(struct, 14), why


def score(rec, target, tinfo):
    _, brand, _ = intel.split_domain(target)
    title = (rec.get('title') or '').lower()
    ns = ' '.join(rec.get('ns', [])).lower()
    mx = ' '.join(rec.get('mx', [])).lower()
    final_host = _host(rec.get('final_url', ''))

    owner = _owned(rec, target, brand, tinfo)
    if owner and not rec.get('cf_blocked'):
        rec.update(score=0, status='brand-owned', verdict='BRAND-OWNED', reasons=owner)
        return rec

    # 1. Name closeness & structure (0-40)
    s, why = _name_and_structure(rec['domain'], brand)

    # 2. Domain age (-8 to +26) and certificate age (0 to +12)
    age = rec.get('age_days')
    if age is not None and age >= 1825:
        s -= 8; why.append('established-5y+')
    else:
        da = _decay(age, 26, 1825)
        if da:
            s += da; why.append(f'domain-age({age}d)+{da}')
    ca = _decay(rec.get('cert_age'), 12, 365)
    if ca:
        s += ca; why.append(f'cert-age({rec["cert_age"]}d)+{ca}')

    # 3. Classify website status
    redirects_official = (final_host == target or final_host.endswith('.' + target))
    is_parked = (
        any(p in ns for p in PARK_NS)
        or any(final_host == h or final_host.endswith('.' + h) for h in PARK_HOSTS)
        or any(x in title for x in PARK_WORDS)
        or (not rec.get('http_status') and any(p in mx for p in PARK_MX))
    )

    if redirects_official:
        status = 'redirect'; why.append('new-redirect-to-official')
    elif any(x in title for x in CHALLENGE_WORDS):
        status = 'unverified'; why.append('bot-challenge')
    elif is_parked:
        status = 'parked'
    elif not rec.get('http_status'):
        status = 'no-website'
    else:
        status = 'active'

    # 4. Page content signals (0-42), active sites only
    if status == 'active':
        c = 0
        has_auth = False
        has_brand = False
        if rec.get('login_form'):
            c += 15; has_auth = True; why.append('login-form')
        elif rec.get('login_prompt'):
            c += 9; has_auth = True; why.append('login-prompt')

        if rec.get('brand_in_title'):
            c += 8; has_brand = True; why.append('brand-in-title')
        elif rec.get('brand_in_page'):
            c += 5; has_brand = True; why.append('brand-in-page')

        if tinfo.get('favicon') and rec.get('favicon') == tinfo['favicon']:
            c += 12; has_brand = True; why.append('favicon-copied')
        if rec.get('external_form'):
            c += 9; why.append('form-posts-elsewhere')
        if has_auth and has_brand:
            c += 10; why.append('credential-harvest-page')
        s += min(c, 46)
    elif status == 'parked':
        if age is not None and age < 45:
            s = min(s, 32); why.append('newly-registered-parked')
        else:
            s = min(max(s, 5), 16); why.append('parked')
    elif status == 'redirect':
        s = min(s, 35)
    elif status == 'no-website' and rec.get('mx') and not any(p in mx for p in PARK_MX):
        s += 6; why.append('mail-only')

    # 5. Cloudflare malware-blocking DNS overrides everything
    if rec.get('cf_blocked'):
        s = max(s, 92); why.append('CLOUDFLARE-BLOCKED')

    s = max(0, min(int(s), 100))
    verdict = next(v for t, v in VERDICTS if s >= t)
    if status == 'parked' and s < 22:
        verdict = 'PARKED'
    rec.update(score=s, status=status, verdict=verdict, reasons=','.join(why))
    return rec
