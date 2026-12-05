"""Detect homoglyph / IDN homograph look-alikes in domains, emails, URLs and names."""
from .analyzer import Finding, Report, analyze
from .unicode_data import confusable_type, domain_skeleton, restriction_level, script_of, skeleton
from .visual import visual_similarity

__all__ = ["analyze", "Report", "Finding", "skeleton", "domain_skeleton", "script_of", "confusable_type",
           "restriction_level", "visual_similarity"]
__version__ = "0.16.0"
