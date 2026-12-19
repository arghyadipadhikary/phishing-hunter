"""Fast two-stage async DNS resolution with NXDOMAIN short-circuit and parent-NS inheritance."""
import asyncio

import dns.asyncresolver
import dns.resolver

import intel

PUBLIC_NS = ['1.1.1.1', '8.8.8.8', '1.0.0.1', '8.8.4.4']
_res = None
_parent_ns_cache = {}


async def _get_resolver():
    """Prefer fast public DNS (no ISP NXDOMAIN hijacking); fall back to system DNS if blocked."""
    global _res
    if _res is not None:
        return _res
    pub = dns.asyncresolver.Resolver(configure=False)
    pub.nameservers = PUBLIC_NS
    pub.timeout = 2.0
    pub.lifetime = 3.0
    try:
        await pub.resolve('example.com', 'A')
        _res = pub
    except Exception:
        sys_res = dns.asyncresolver.Resolver()
        sys_res.timeout = 2.0
        sys_res.lifetime = 3.0
        _res = sys_res
    return _res


async def _q(res, domain, rtype):
    """Return (records_list, is_nxdomain)."""
    try:
        ans = await res.resolve(domain, rtype)
        return [a.to_text() for a in ans], False
    except dns.resolver.NXDOMAIN:
        return [], True
    except Exception:
        return [], False


async def _parent_ns(res, reg_dom):
    fut = _parent_ns_cache.get(reg_dom)
    if fut is None:
        fut = asyncio.ensure_future(_q(res, reg_dom, 'NS'))
        _parent_ns_cache[reg_dom] = fut
    ns, _ = await fut
    return ns


async def check(domain, sem, res=None):
    res = res or await _get_resolver()
    async with sem:
        # Stage 1: A query alone eliminates ~85% of non-existent candidates in 1 packet
        a, nx = await _q(res, domain, 'A')
        if nx:
            return None
        # Stage 2: domain exists in DNS -> fetch IPv6, mail, and nameservers in parallel
        (aaaa, _), (mx, _), (ns, _) = await asyncio.gather(
            _q(res, domain, 'AAAA'), _q(res, domain, 'MX'), _q(res, domain, 'NS'))

    if not (a or aaaa or mx or ns):
        return None

    reg_dom = intel.registered_domain(domain)
    web_host = domain
    if not (a or aaaa) and reg_dom == domain:
        async with sem:
            www_a, _ = await _q(res, f'www.{domain}', 'A')
        if www_a:
            a = www_a
            web_host = f'www.{domain}'

    if not ns and reg_dom != domain:
        async with sem:
            ns = await _parent_ns(res, reg_dom)

    return {'domain': domain, 'web_host': web_host, 'a': a, 'aaaa': aaaa, 'mx': mx, 'ns': ns}


async def resolve_all(domains, concurrency=200, on_result=None):
    _parent_ns_cache.clear()
    res = await _get_resolver()
    sem = asyncio.Semaphore(concurrency)
    out = []
    tasks = [check(d, sem, res) for d in domains]
    total = len(tasks)
    for i, fut in enumerate(asyncio.as_completed(tasks), 1):
        r = await fut
        if r:
            out.append(r)
        if on_result:
            on_result(i, total, r)
    return out
