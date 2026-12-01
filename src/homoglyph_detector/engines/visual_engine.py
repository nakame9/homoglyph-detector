"""visual engine: ASCII / accent look-alikes of brand keywords (5hopee, vvhatsapp), continuous score."""
from __future__ import annotations

from ..context import Context, registrable
from ..unicode_data import domain_skeleton
from ..visual import MAX_VISUAL_DISTANCE, can_score_visually, visual_similarity
from .base import MIN_FUZZY_LEN, EngineResult, is_official

_DIGIT_LETTERS = str.maketrans("03457", "oeast")


def visual_engine(ctx: Context, brands: list[dict]) -> EngineResult:
    """Score = best (1 - weighted visual distance) to any brand keyword; a finding when it is a look-alike."""
    result = EngineResult("visual")
    sub_parts: list[str] = []
    if ctx.input_type == "name":
        parts = [word.lower() for word in ctx.text.split()]
    elif ctx.host and not ctx.ip and not is_official(ctx.resolved or ctx.text, brands):
        host = ctx.resolved or ctx.text
        rd, label = registrable(host)
        parts = [label, *label.split("-")]   # also 'paypai-login': each hyphen-separated part
        # labels left of the registrable domain ('paypai.example.org'); a private-PSL tenant such as
        # 'x.github.io' is its own registrable domain, so only names inside one tenant are read here
        for sub in host[: -len(rd)].rstrip(".").split(".") if host != rd else []:
            sub_parts += [sub, *sub.split("-")]
    else:
        return result
    best = 0.0
    scored = [(p, False) for p in dict.fromkeys(parts) if p]
    scored += [(p, True) for p in dict.fromkeys(sub_parts) if p and p not in parts]
    for part, in_subdomain in scored:
        # ponytail: compare full tokens on the registrable label; widen only after checking false alerts.
        digit_skeleton = (domain_skeleton(part.translate(_DIGIT_LETTERS))
                          if not in_subdomain and any(ch in part for ch in "347") else None)
        for brand in brands:
            if brand.get("whole_token_only", False):
                continue
            for kw in brand["keywords"]:
                if digit_skeleton is not None and len(kw) >= MIN_FUZZY_LEN and digit_skeleton == domain_skeleton(kw):
                    best = max(best, 0.75)
                    result.add("brand_visual", "high", f"'{part}' resembles {brand['name']} keyword '{kw}' after digit substitutions",
                               brand=brand["name"], keyword=kw, visual_similarity=0.75, edits=[])
                if in_subdomain and len(kw) < MIN_FUZZY_LEN:   # short keywords: too many ordinary words
                    continue
                if not can_score_visually(part, kw):
                    continue
                match = visual_similarity(part, kw)
                if not match.edits:      # identical text is not a look-alike
                    continue
                best = max(best, 1 - match.distance)
                if match.distance <= MAX_VISUAL_DISTANCE:
                    result.add("brand_visual", "high", f"'{part}' looks like {brand['name']} keyword '{kw}' "
                               f"(visual similarity {match.score:.2f}: {', '.join(match.edits)})",
                               brand=brand["name"], keyword=kw, visual_similarity=match.score, edits=match.edits)
    result.score = round(best, 4)
    return result
