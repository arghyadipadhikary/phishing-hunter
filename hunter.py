"""Phishing Hunter CLI.
Usage:  python hunter.py                  (asks for the website)
        python hunter.py amazon.com --out report.csv
"""
import argparse
import asyncio
import csv
import json
import os
import re
import sys
import time
import traceback
import warnings

from datetime import datetime
import httpx

import banner
import ctlogs
import db
import enrich
import generator
import intel
import resolver
import scorer

HEADERS = {
    'User-Agent': (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    ),
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
}
ROW = '{flag:<3}{prog:<11}{score:<6}{verdict:<17}{domain:<42}{reasons}'
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')


def normalize(raw):
    """Normalize URL/hostname/brand ('https://login.sbi.co.in/x' -> 'sbi.co.in', 'netflix' -> 'netflix.com')."""
    d = (raw or '').strip().lower()
    d = re.sub(r'^[a-z][a-z0-9+.-]*://', '', d)
    d = re.split(r'[/?#:]', d)[0].strip('.')
    if d.startswith('www.'):
        d = d[4:]
    if d and '.' not in d:
        d += '.com'
    d = generator.to_ascii(d) or ''
    if not d:
        raise SystemExit(f'[!] Invalid website: {raw}')
    return intel.registered_domain(d)


async def target_info(target, client):
    _, brand, _ = intel.split_domain(target)
    rec_task = resolver.check(target, asyncio.Semaphore(1))
    whois_task = enrich.whois_age(target, client)
    page_task = enrich.fetch(target, client, brand, has_ip=True)
    rec, (_, registrar), page = await asyncio.gather(rec_task, whois_task, page_task)
    rec = rec or {'ns': [], 'mx': []}
    fav = page.get('favicon') or await enrich.favicon_hash(target, client)
    return {'ns': set(rec['ns']), 'registrar': (registrar or '').lower(), 'favicon': fav}


async def run(target, use_ct):
    _, brand, _ = intel.split_domain(target)
    candidates = generator.generate(target)
    print(f'[+] Target: {target} (brand: {brand})')
    print(f'[+] Generated {len(candidates)} look-alike candidates')

    limits = httpx.Limits(max_connections=120, max_keepalive_connections=40)
    async with httpx.AsyncClient(headers=HEADERS, limits=limits, follow_redirects=True, verify=False) as client:
        tinfo_task = asyncio.create_task(target_info(target, client))

        cert_ages = {}
        if use_ct:
            print('[+] Searching certificate logs (crt.sh)...')
            cert_ages = await ctlogs.search(brand, target, client)
            print(f'    {len(cert_ages)} relevant certificate domains')
            candidates |= set(cert_ages)

        def dns_progress(i, total, r):
            if r:
                print(f'\r    [DNS {i}/{total}] LIVE  {r["domain"]:<55}')
            elif i == total or i % 15 == 0:
                print(f'\r    [DNS {i}/{total}] checking...{" " * 35}', end='', flush=True)

        print(f'[+] Step 1/2: checking which of {len(candidates)} domains exist')
        live = await resolver.resolve_all(candidates, on_result=dns_progress)
        print(f'\r[+] {len(live)} live domains found{" " * 45}')
        if not live:
            await tinfo_task
            enrich.shutdown()
            return []

        tinfo = await tinfo_task
        for r in live:
            r['cert_age'] = cert_ages.get(r['domain'])

        print('[+] Step 2/2: inspecting live websites & ownership\n')
        print(ROW.format(flag='', prog='PROGRESS', score='SCORE', verdict='VERDICT', domain='DOMAIN', reasons='REASONS'))
        sem = asyncio.Semaphore(50)
        tasks = [enrich.enrich(r, client, brand, sem) for r in live]
        results = []
        for i, fut in enumerate(asyncio.as_completed(tasks), 1):
            r = scorer.score(await fut, target, tinfo)
            results.append(r)
            print(ROW.format(
                flag='!!' if r['score'] >= 45 else '',
                prog=f'[{i}/{len(tasks)}]',
                score=r['score'],
                verdict=r['verdict'],
                domain=r['domain'][:41],
                reasons=r['reasons'],
            ))
        enrich.shutdown()

    results.sort(key=lambda r: (-r['score'], r['domain']))
    db.save(results, target)
    return results


def _default_report_path(target):
    os.makedirs(REPORTS_DIR, exist_ok=True)
    safe = re.sub(r'[^a-z0-9.-]', '_', target.lower())
    stamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    return os.path.join(REPORTS_DIR, f'{safe}_{stamp}.csv')


def _write_report(path, rows):
    target_path = path
    for attempt in range(2):
        try:
            parent = os.path.dirname(os.path.abspath(target_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            if target_path.lower().endswith('.json'):
                with open(target_path, 'w', encoding='utf-8') as f:
                    json.dump(rows, f, indent=2, default=str)
            else:
                with open(target_path, 'w', newline='', encoding='utf-8') as f:
                    w = csv.DictWriter(f, fieldnames=db.COLS, extrasaction='ignore')
                    w.writeheader()
                    w.writerows(rows)
            print(f'\n[+] Report saved ({len(rows)} rows): {target_path}')
            return target_path
        except PermissionError:
            if attempt == 0:
                base, ext = os.path.splitext(path)
                target_path = f'{base}_{int(time.time())}{ext or ".csv"}'
                print(f'\n[!] {path} is open in another program; saving to {target_path} instead')
            else:
                raise


def main():
    p = argparse.ArgumentParser(description='Find look-alike phishing domains for any website')
    p.add_argument('target', nargs='?', help='website, e.g. amazon.com or sbi.co.in')
    p.add_argument('--out', help='optional custom output path (default: auto-saved in reports/)')
    p.add_argument('--no-ct', action='store_true', help='skip crt.sh lookup')
    p.add_argument('--min-score', type=int, default=None, help='filter report by min score (terminal highlights >= 20)')
    p.add_argument('--show-owned', action='store_true', help='include brand-owned domains in report')
    a = p.parse_args()

    banner.show()
    target = normalize(a.target or input('\nEnter website to protect (e.g. amazon.com): '))
    res = asyncio.run(run(target, not a.no_ct))

    counts = {}
    for r in res:
        counts[r['verdict']] = counts.get(r['verdict'], 0) + 1
    if not a.show_owned:
        res = [r for r in res if r['verdict'] != 'BRAND-OWNED']

    summary_min = 20 if a.min_score is None else a.min_score
    top = [r for r in res if r['score'] >= summary_min]
    report_rows = res if a.min_score is None else top

    print(f'\n===== SUMMARY for {target} =====')
    for v in ('PHISHING-LIKELY', 'SUSPICIOUS', 'WATCH', 'LOW', 'PARKED', 'BRAND-OWNED'):
        print(f'  {v:<17}{counts.get(v, 0)}')
    print(f'\n===== TOP SUSPECTS (score >= {summary_min}) =====')
    print(f'{"SCORE":<6}{"VERDICT":<17}{"DOMAIN":<42}{"AGE":<7}REASONS')
    for r in top[:30]:
        age = r.get('age_days')
        print(f'{r["score"]:<6}{r["verdict"]:<17}{r["domain"][:41]:<42}{"-" if age is None else age:<7}{r["reasons"]}')
    if not top:
        print('  none')

    out_path = a.out or _default_report_path(target)
    _write_report(out_path, report_rows)


if __name__ == '__main__':
    warnings.filterwarnings('ignore')
    code = 0
    try:
        main()
    except KeyboardInterrupt:
        print('\n[!] Stopped')
        code = 130
    except SystemExit as e:
        if isinstance(e.code, int):
            code = e.code
        elif e.code:
            print(e.code)
            code = 1
    except Exception as e:
        print(f'\n[!] Unexpected error: {e}', file=sys.stderr)
        traceback.print_exc()
        code = 1
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
