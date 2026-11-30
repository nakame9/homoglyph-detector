"""Compatibility checks for the bundled Unicode data.

Run after scripts/update_unicode_data.py: they fail if a new Unicode release changes a
file format, renames a script, or leaves the data files on different versions.
"""
import unicodedata

from homoglyph_detector.unicode_data import (AUGMENT, IGNORED_SCRIPTS, RECOMMENDED, _confusables, _ranges,
                                             _script_names, data_versions, domain_skeleton, is_bidi_control,
                                             is_default_ignorable, skeleton)


def test_all_files_are_one_unicode_version():
    versions = data_versions()
    assert len(versions) == 7 and None not in versions.values(), versions
    assert len(set(versions.values())) == 1, versions


def test_confusable_prototypes_map_to_themselves():
    # UTS #39 builds the mapping so a prototype is never remapped; skeleton relies on it.
    table = _confusables()
    assert len(table) > 6000
    assert not [src for src, target in table.items() if any(table.get(ch, ch) != ch for ch in target)]


def test_every_script_code_has_a_name():
    codes = {code for value in _ranges("ScriptExtensions.txt")[2] for code in value.split()}
    assert codes <= set(_script_names())


def test_script_names_used_by_the_spec_exist():
    assert set(AUGMENT) | RECOMMENDED | IGNORED_SCRIPTS <= set(_ranges("Scripts.txt")[2])


def test_identifier_profile_parsed():
    statuses = set(_ranges("IdentifierStatus.txt")[2])
    assert statuses == {"Allowed"}


def test_property_files():
    for ch in "\u200b\u00ad\ufe0f\u115f\u2060":   # ZWSP, soft hyphen, VS16, Hangul filler, word joiner
        assert is_default_ignorable(ch)
    assert not is_default_ignorable("a") and not is_bidi_control("a")
    bidi = [chr(cp) for cp in range(0x110000) if is_bidi_control(chr(cp))]
    assert "\u202e" in bidi and "\u2066" in bidi
    assert all(is_default_ignorable(ch) for ch in bidi)   # bidi controls are invisible too


def test_known_skeletons():
    # Well-known confusables that must survive any data update.
    assert skeleton("p\u0430ypal") == skeleton("paypal")
    assert skeleton("\u0441\u0440\u0430") == skeleton("cpa")   # Cyrillic сра vs Latin cpa
    assert skeleton("rn") == skeleton("m")


def test_skeleton_is_the_uts39_transform():
    # No case folding: 'M' has no prototype of its own, so the spec leaves it alone.
    assert skeleton("M") == "M" and skeleton("0") == "O" and skeleton("I") == "l"
    table = _confusables()
    assert not [ch for ch in table if skeleton(skeleton(ch)) != skeleton(ch)]


# (look-alike, reference): pairs a domain reader confuses, so domain_skeleton must keep them equal
DOMAIN_COLLISIONS = [("0", "o"), ("1", "l"), ("m", "rn"), ("M", "rn"), ("I", "l"), ("PAYPAL", "paypal"),
                     ("ΑΡΡLΕ", "apple"),   # Greek capitals ΑΡΡLΕ
                     ("аррӏе", "apple"),   # Cyrillic аррӏе
                     ("g00gle", "google"), ("Ｍ", "m"), ("㏎", "km")]


def test_domain_skeleton_keeps_reader_collisions():
    for lookalike, reference in DOMAIN_COLLISIONS:
        assert domain_skeleton(lookalike) == domain_skeleton(reference), (lookalike, reference)
    assert domain_skeleton("i") != domain_skeleton("l")   # lower-case i stays distinct


def test_domain_skeleton_is_idempotent_and_lower_case():
    table = _confusables()
    for ch in {*table, *(c.upper() for c in table), *(c.lower() for c in table)}:
        once = domain_skeleton(ch)
        assert domain_skeleton(once) == once and once.lower() == once, (ch, once)


def test_domain_skeleton_ignores_case_without_a_prototype():
    # An upper-case letter with no prototype of its own reads as its lower-case form ('M' as 'm' -> 'rn').
    for ch in map(chr, range(0x10000)):
        # 'Í' is I + accent, and I has a prototype ('l'), so it is not such a letter
        if ch.isupper() and len(ch.lower()) == 1 and skeleton(ch) == unicodedata.normalize("NFD", ch):
            assert domain_skeleton(ch) == domain_skeleton(ch.lower()), ch


def test_idna_tables_match_bundled_unicode_data():
    import idna
    (data_version,) = set(data_versions().values())
    assert idna.idnadata.__version__.split(".")[:2] == data_version.split(".")[:2], (
        f"idna uses Unicode {idna.idnadata.__version__}, bundled data is {data_version}: upgrade one of them")
