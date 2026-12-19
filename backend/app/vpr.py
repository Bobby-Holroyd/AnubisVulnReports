"""VPR severity banding.

Confirmed boundaries (decimal VPR 0.0–10.0):
    0.0–3.9  Low
    4.0–6.9  Medium
    7.0–8.9  High
    9.0–10.0 Critical
Missing or out-of-range values are explicitly ``Unknown``.
"""
from __future__ import annotations

import math

VPR_BANDS = ("Low", "Medium", "High", "Critical", "Unknown")


def vpr_band(score: float | int | None) -> str:
    if score is None:
        return "Unknown"
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    if math.isnan(numeric) or math.isinf(numeric) or numeric < 0.0 or numeric > 10.0:
        return "Unknown"
    if numeric < 4.0:
        return "Low"
    if numeric < 7.0:
        return "Medium"
    if numeric < 9.0:
        return "High"
    return "Critical"


def severity_label(severity: int | None) -> str:
    return {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}.get(severity or 0, "Unknown")
