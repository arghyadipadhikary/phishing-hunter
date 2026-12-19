"""Search Certificate Transparency logs via crt.sh with relevance filtering and fallback."""
from datetime import datetime, timezone

from rapidfuzz.distance import Levenshtein

import generator
import intel

MAX_CT_RESULTS = 800


def _age(s):
    try:
        d = datetime.fromisoformat(s.replace('Z', '+00:00'))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - d).days)
    except Exception:
        return None


def _relevant(domain, brand):
    """Filter out unrelated substring matches (e.g. 'visa' inside 'tripadvisor.com')."""
    sub, sld, _ = intel.split_domain(domain)
    labels = [l for l in ([sld] + sub.split('.')) if l]
    tokens = set(labels)
    for l in labels:
        tokens.update(l.replace('_', '-').split('-'))
    tokens.discard('')

    if brand in tokens:
        return True
    b_skel = intel.visual_skeleton(brand)
    if any(intel.visual_skeleton(t) == b_skel for t in tokens):
        return True
    if len(brand) >= 4 and any(Levenshtein.normalized_similarity(brand, t) >= 0.75 for t in tokens):
        return True
    if len(brand) >= 5 and any(brand in l for l in labels):
        return True
    if len(brand) >= 3 and any((t.startswith(brand) or t.endswith(brand)) and len(t) <= len(brand) + 4 for t in tokens):
        return True
    return False


async def search(brand, target, client):
    queries = [f'%{brand}%', brand] if len(brand) >= 4 else [brand]
    rows = None
    last_err = None
    for q in queries:
        try:
            r = await client.get('https://crt.sh/', params={'q': q, 'output': 'json'}, timeout=25)
            r.raise_for_status()
            rows = r.json()
            break
        except Exception as e:
            last_err = e
            continue

    if rows is None:
        print(f'    [!] crt.sh unavailable ({type(last_err).__name__}), continuing without CT logs')
        return {}

    names = {}
    target_suffix = '.' + target
    for row in rows:
        age = _age(row.get('not_before', ''))
        for raw in row.get('name_value', '').split('\n'):
            n = raw.strip().lower().lstrip('*.')
            if n.startswith('www.'):
                n = n[4:]
            if not n or ' ' in n or '@' in n or n == target or n.endswith(target_suffix):
                continue
            n = generator.to_ascii(n)
            if not n or n == target or n.endswith(target_suffix) or not _relevant(n, brand):
                continue
            old = names.get(n)
            if old is None or (age is not None and age < old):
                names[n] = age

    if len(names) > MAX_CT_RESULTS:
        ranked = sorted(names.items(), key=lambda kv: (kv[1] if kv[1] is not None else 99999, len(kv[0])))
        return dict(ranked[:MAX_CT_RESULTS])
    return names
