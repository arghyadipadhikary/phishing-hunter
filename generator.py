"""Generate high-probability look-alike phishing domain permutations."""
import re

import intel

KEYBOARD = {
    'q': 'wa', 'w': 'qes', 'e': 'wrd', 'r': 'etf', 't': 'ryg', 'y': 'tuh', 'u': 'yij', 'i': 'uok',
    'o': 'ipl', 'p': 'ol', 'a': 'qsz', 's': 'awdz', 'd': 'sefx', 'f': 'drgc', 'g': 'fthv',
    'h': 'gyjb', 'j': 'hukn', 'k': 'jilm', 'l': 'kop', 'z': 'asx', 'x': 'zsdc', 'c': 'xdfv',
    'v': 'cfgb', 'b': 'vghn', 'n': 'bhjm', 'm': 'njk',
}
HOMOGLYPHS = {
    'a': ['а', '4'], 'e': ['е', '3'], 'o': ['о', '0'], 'i': ['і', '1', 'l'], 'l': ['1', 'i'],
    'c': ['с'], 'p': ['р'], 's': ['ѕ', '5'], 'x': ['х'], 'y': ['у'], 'm': ['rn', 'nn'],
    'w': ['vv'], 'g': ['q'], 'b': ['d'], 'd': ['b', 'cl'], 'n': ['m'], 'u': ['v'], 'v': ['u'],
    '0': ['o'], '1': ['l', 'i'],
}
MULTI_SWAP = (('rn', 'm'), ('vv', 'w'), ('cl', 'd'), ('nn', 'm'), ('oo', '00'), ('ll', '11'))
VOWELS = 'aeiou'

TLDS = [
    'com', 'net', 'org', 'co', 'io', 'info', 'xyz', 'online', 'site', 'top', 'shop', 'app',
    'icu', 'live', 'click', 'link', 'club', 'support', 'tech', 'store', 'me', 'cc', 'pw',
    'in', 'co.in', 'us', 'co.uk', 'de', 'ca', 'au',
]
PHISH_TLDS = ('com', 'net', 'org', 'xyz', 'top', 'online', 'site', 'shop', 'info', 'live', 'app', 'co')
KEYWORDS = (
    'login', 'signin', 'secure', 'verify', 'account', 'update', 'auth',
    'support', 'help', 'pay', 'portal', 'confirm', 'alert', 'official',
)
LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def to_ascii(domain):
    try:
        out = domain.strip('.').encode('idna').decode('ascii').lower()
        labels = out.split('.')
        if len(labels) >= 2 and len(out) <= 253 and all(LABEL_RE.match(l) for l in labels):
            return out
    except UnicodeError:
        pass
    return None


def _typo_variants(n):
    out = set()
    for i in range(len(n)):
        if len(n) > 3:
            out.add(n[:i] + n[i + 1:])                         # omission
        out.add(n[:i] + n[i] + n[i:])                          # repetition
        if i < len(n) - 1:
            if n[i] != n[i + 1]:
                out.add(n[:i] + n[i + 1] + n[i] + n[i + 2:])   # transposition
            if n[i] != '-' and n[i + 1] != '-':
                out.add(n[:i + 1] + '-' + n[i + 1:])           # hyphenation
        for k in KEYBOARD.get(n[i], ''):
            out.add(n[:i] + k + n[i + 1:])                     # adjacent-key typo
            out.add(n[:i] + k + n[i:])                         # adjacent-key insertion
        for h in HOMOGLYPHS.get(n[i], ()):
            out.add(n[:i] + h + n[i + 1:])                     # homoglyph
        if n[i] in VOWELS:
            for v in VOWELS:
                if v != n[i]:
                    out.add(n[:i] + v + n[i + 1:])             # vowel swap
    for src, dst in MULTI_SWAP:
        if src in n:
            out.add(n.replace(src, dst, 1))
    out.discard(n)
    return {v for v in out if v and not v.startswith('-') and not v.endswith('-')}


def generate(domain):
    _, name, tld = intel.split_domain(domain)
    if not name or not tld:
        return set()
    reg_target = f'{name}.{tld}'

    typos = _typo_variants(name)
    base_tlds = {tld, 'com'}
    result = {f'{v}.{t}' for v in typos for t in base_tlds}

    # Exact brand across common & high-abuse TLDs
    result |= {f'{name}.{t}' for t in TLDS if t != tld}

    # Brand + phishing lure keywords across target TLD and top phishing TLDs
    combo_tlds = set(PHISH_TLDS) | {tld}
    for k in KEYWORDS:
        for combo in (f'{name}-{k}', f'{k}-{name}', f'{name}{k}'):
            for t in combo_tlds:
                result.add(f'{combo}.{t}')

    # Fake-TLD combos e.g. paypal-com.xyz, paypal-co-in.online
    flat_tld = tld.replace('.', '-')
    for t in ('xyz', 'top', 'online', 'site', 'live', 'info', 'com'):
        result.add(f'{name}-{flat_tld}.{t}')

    cleaned = {to_ascii(d) for d in result}
    cleaned.discard(None)
    cleaned.discard(domain.lower())
    cleaned.discard(reg_target)
    return cleaned
