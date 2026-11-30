"""combosquat engine: a brand name reused on an unofficial domain (paypal-login.com, google.ca),
or put in a URL's userinfo so the link reads as the brand (https://paypal.com@evil.com/)."""
from __future__ import annotations

from ..context import Context, registrable, userinfo_domain
from ..unicode_data import domain_skeleton
from .base import MIN_FUZZY_LEN, EngineResult, is_official


def combosquat_engine(ctx: Context, brands: list[dict]) -> EngineResult:
    result = EngineResult("combosquat")
    host = ctx.resolved or ctx.text
    if ctx.input_type == "name" or not ctx.host:
        return result.noisy_or()
    owner = None if ctx.ip else next((b for b in brands if is_official(host, [b])), None)
    rd, label = (ctx.ip, "") if ctx.ip else registrable(host)
    fake = userinfo_domain(ctx.userinfo)
    if fake:
        fake_label = domain_skeleton(registrable(fake)[1])
        brand = next((b for b in brands if is_official(fake, [b])
                      or any(domain_skeleton(kw) == fake_label for kw in b["keywords"])), None)
        if brand and owner and brand["id"] != owner["id"]:
            # P2: the allowlist clears the destination only; the link still reads as another brand
            result.add("brand_in_userinfo", "medium",
                       f"URL starts with '{fake}' ({brand['name']}) but goes to '{rd}', an official "
                       f"{owner['name']} domain: the part before '@' is only a user name",
                       brand=brand["name"], brand_id=brand["id"], shown=fake, basis="name",
                       destination_brand=owner["name"])
        elif brand and not owner:
            result.add("brand_in_userinfo", "high",
                       f"URL starts with '{fake}' ({brand['name']}) but goes to '{rd}': the part before '@' is "
                       "only a user name", brand=brand["name"], brand_id=brand["id"], shown=fake, basis="name")
    if owner or ctx.ip:   # an official host is not a squat of itself; an address carries no brand name
        return result.noisy_or()
    plain = host.replace(".", "").replace("-", "")   # also 'am.azon.com', 'pay-pal-login'
    squashed = domain_skeleton(plain)
    for brand in brands:
        for kw in brand["keywords"]:
            if label == kw:
                result.add("brand_unofficial", "medium", f"Uses the {brand['name']} name on an unofficial domain '{rd}'",
                           brand=brand["name"], basis="name")
                break
            kw_skel = domain_skeleton(kw)
            if len(kw) >= MIN_FUZZY_LEN and kw_skel in squashed and domain_skeleton(label) != kw_skel:
                result.add("brand_in_host", "medium",
                           f"Contains {brand['name']} keyword '{kw}' on unofficial domain '{rd}'",
                           brand=brand["name"], keyword=kw,
                           basis="name" if kw in plain else "visual")   # 'rnicrosoft-login' only via rn ~ m
                break
    return result.noisy_or()
