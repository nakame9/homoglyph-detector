"""brand engine: identity look-alikes of protected brands (skeleton homographs, one-edit typosquats)."""
from __future__ import annotations

from ..context import Context, registrable
from ..unicode_data import confusable_type, domain_skeleton
from ..visual import MAX_VISUAL_DISTANCE, visual_similarity
from .base import MIN_FUZZY_LEN, EngineResult, is_official, resemblance_basis, typed

# Brand keywords made of a short brand prefix and a plain word: 'i' + 'cloud', 'g' + 'mail', 'ku' + 'coin'. A spelling edit that
# replaces or drops that prefix with letters only ('cloud', 'xcloud', 'email') makes another ordinary word, not a
# look-alike. The rule keeps every typo that still carries the prefix ('cicloud', 'g-mail'), a digit or separator
# ('4cloud', 'i-cloud') or a visual change ('lcloud', 'qmail').
# ponytail: reviewed from CrUX false positives (KE-HOACH-PHAT-TRIEN.md, 0.17); a curated word list if more appear.
COMMON_WORD_CORES = frozenset({"cloud", "mail", "coin"})


def _common_word_respelling(label: str, kw: str) -> bool:
    for word in COMMON_WORD_CORES:
        if label.endswith(word) and kw.endswith(word) and kw != word:
            prefix, brand_prefix = label[:-len(word)], kw[:-len(word)]
            return (prefix.isalpha() or not prefix) and brand_prefix not in prefix
    return False


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment: insert, delete, substitute, or swap two adjacent characters."""
    d = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _domain_names(brand: dict) -> list[str]:
    """The name part of each official domain, except where the brand is the suffix itself: in 'cloud.microsoft'
    the brand is the '.microsoft' TLD and 'cloud' is a plain word, so 'clouds.com' is no typosquat of Microsoft."""
    names = []
    for domain in brand["domains"]:
        rd, label = registrable(domain)
        if rd[len(label) + 1:] not in brand["keywords"]:
            names.append(label)
    return names


def _brands_host(host: str, brands: list[dict], result: EngineResult) -> None:
    rd, label = registrable(host)
    if is_official(host, brands):
        result.add("allowlisted", "info", f"'{rd}' is an official brand domain")
        return
    rd_skel, label_skel = domain_skeleton(rd), domain_skeleton(label)
    for brand in brands:
        name = brand["name"]
        hit = next((d for d in brand["domains"] if domain_skeleton(d) == rd_skel), None)
        if hit:
            kind = confusable_type(label, registrable(hit)[1])
            result.add("brand_homograph", "critical", f"Impersonates {name}: renders like '{hit}'{typed(kind)}",
                       brand=name, official=hit, confusable_type=kind, basis=resemblance_basis(label))
            continue
        # keywords plus the names of the official domains ('office' from office.com)
        token_only = brand.get("whole_token_only", False)
        keywords = brand["keywords"] if token_only else [*brand["keywords"], *_domain_names(brand)]
        for kw in dict.fromkeys(keywords):
            kw_skel = domain_skeleton(kw)
            if label_skel == kw_skel and label != kw:
                kind = confusable_type(label, kw)
                result.add("brand_homograph", "high", f"Name '{label}' renders like {name} keyword '{kw}'{typed(kind)}",
                           brand=name, keyword=kw, confusable_type=kind, basis=resemblance_basis(label))
                break
            # raw and skeleton forms: the skeleton alone turns 'amazon' into 'arnazon' and hides 'aazon'
            pairs = ((label, kw), (label_skel, kw_skel))
            if not token_only and len(kw) >= MIN_FUZZY_LEN and min(
                (edit_distance(a, b) for a, b in pairs if abs(len(a) - len(b)) <= 1), default=2,
            ) == 1:
                # '5hopee' is one edit from 'shopee' only because 5 looks like s: that typo is visual evidence
                visual = visual_similarity(label, kw).distance <= MAX_VISUAL_DISTANCE
                if not visual and _common_word_respelling(label, kw):
                    continue
                result.add("brand_typosquat", "medium", f"'{label}' is one edit away from {name} keyword '{kw}'",
                           brand=name, keyword=kw, basis="visual" if visual else "spelling")
                break


def _brands_name(name: str, brands: list[dict], result: EngineResult) -> None:
    for word in name.split():
        word_skel = domain_skeleton(word)
        for brand in brands:
            for kw in brand["keywords"]:
                if word.lower() != kw and word_skel == domain_skeleton(kw):
                    kind = confusable_type(word, kw)
                    result.add("brand_homograph", "high",
                               f"'{word}' renders like {brand['name']} keyword '{kw}'{typed(kind)}",
                               brand=brand["name"], keyword=kw, confusable_type=kind, basis=resemblance_basis(word))


def brand_engine(ctx: Context, brands: list[dict]) -> EngineResult:
    result = EngineResult("brand")
    if ctx.input_type == "name":
        _brands_name(ctx.text, brands, result)
    elif ctx.host and not ctx.ip:
        _brands_host(ctx.resolved or ctx.text, brands, result)   # match what is actually visited
    return result.noisy_or()
