# SPDX-License-Identifier: Apache-2.0
"""Compact bit-packed KASI official Korean lunar calendar engine (1900-2050 KST, 321 bytes, zero external deps)."""
from __future__ import annotations

import base64
import datetime as dt

KASI_TABLE_REV = "kasi-2026.1"
MIN_YEAR = 1900
MAX_YEAR = 2050
_BASE_SOLAR = dt.date(1900, 1, 31)  # 1900-01-01 Lunar anchor in KST

# 151 years (1900..2050) x 17 bits/year = 2,567 bits packed big-endian into 321 bytes:
# bits 0..11 (12 - month): regular month 1..12 length (1=30d, 0=29d)
# bits 12..15: leap month index (0=none, 1..12=leap month)
# bit 16: leap month length (1=30d, 0=29d)
_KASI_PACKED_B64 = (
    "IS9AlcClcqpoNJgbK0ZVArUCa0SroErjUtgpNBpKXakFqoFahVtAldOl2BJsFJZbSwNUgrUJdqAr"
    "YErYlNwJLmZWByUDqWrVIFtQFbTiuBJdfI0GSoNSrbFAtpArbQlsBLoJLRaVgqVPqqC0oFqtVVQJ"
    "tgJbnCuBStFTYGlQNVGrqBVqBLYlVwKVwKTjcmBsqdrUCtQJrSpugSuBScTU0GkqNWQWqA1qtK0CV"
    "sCTZKmwUlqsnA1KBtQ1uoCtgStlS3AkuBksbpQOpUNsgWtAVsWW4ElwMlidKg1KBtKJ1UCth6uwEu"
    "gktLlWCpUFpU7SgWqpVdAl0Clsqq4FKwVKkuVA1UCtUTWoEtjU3ApXApOVqYGyYFqh21AltWleBK"
    "4FJttDQaSg1SLuoC2oEtolWwJNnpXBSWCyWtkoG1AVtTi2"
)


def _unpack_table() -> tuple[list[int], list[int]]:
    raw = base64.b64decode(_KASI_PACKED_B64)
    val = int.from_bytes(raw, "big")
    words = [0] * (MAX_YEAR - MIN_YEAR + 1)
    for idx in range(MAX_YEAR - MIN_YEAR, -1, -1):
        words[idx] = val & 0x1FFFF
        val >>= 17
    # Precompute cumulative solar day offsets from 1900-01-31
    offsets = [0] * len(words)
    acc = 0
    for idx, w in enumerate(words):
        offsets[idx] = acc
        leap_m = (w >> 12) & 0xF
        leap_long = (w >> 16) & 1
        mask = w & 0xFFF
        y_days = sum(30 if ((mask >> (12 - m)) & 1) else 29 for m in range(1, 13))
        if leap_m:
            y_days += 30 if leap_long else 29
        acc += y_days
    return words, offsets


_WORDS, _OFFSETS = _unpack_table()


def leap_month_of(year: int) -> int:
    if not (MIN_YEAR <= year <= MAX_YEAR):
        raise ValueError(f"Lunar year {year} out of supported range {MIN_YEAR}..{MAX_YEAR}")
    return (_WORDS[year - MIN_YEAR] >> 12) & 0xF


def month_days(year: int, month: int, is_leap: bool = False) -> int:
    if not (MIN_YEAR <= year <= MAX_YEAR) or not (1 <= month <= 12):
        raise ValueError(f"Invalid lunar year/month: {year}-{month}")
    w = _WORDS[year - MIN_YEAR]
    leap_m = (w >> 12) & 0xF
    if is_leap:
        if leap_m != month:
            raise ValueError(f"Year {year} does not have leap month {month}")
        return 30 if ((w >> 16) & 1) else 29
    return 30 if ((w >> (12 - month)) & 1) else 29


def _year_segments(year: int) -> list[tuple[int, bool, int]]:
    leap_m = leap_month_of(year)
    segs: list[tuple[int, bool, int]] = []
    for m in range(1, 13):
        segs.append((m, False, month_days(year, m, False)))
        if leap_m == m:
            segs.append((m, True, month_days(year, m, True)))
    return segs


def lunar_to_solar(
    year: int,
    month: int,
    day: int,
    is_leap: bool = False,
    *,
    leap_policy: str = "regular_month",
    short_month_policy: str = "clamp_to_29",
) -> tuple[dt.date, dict[str, str | bool]]:
    """Convert KST Korean lunar date to Gregorian date with explicit leap/29-day fallback policies."""
    if not (MIN_YEAR <= year <= MAX_YEAR):
        raise ValueError(f"Lunar year {year} out of range {MIN_YEAR}..{MAX_YEAR}")
    actual_leap = is_leap
    fallback_applied = False
    if is_leap and leap_month_of(year) != month:
        if leap_policy in ("regular_month", "leap_else_regular"):
            actual_leap = False
            fallback_applied = True
        else:
            raise ValueError(f"Year {year} has no leap month {month}")

    max_d = month_days(year, month, actual_leap)
    actual_day = day
    offset_extra = 0
    if day > max_d:
        if short_month_policy == "clamp_to_29":
            actual_day = max_d
            fallback_applied = True
        elif short_month_policy == "roll_next_day":
            actual_day = max_d
            offset_extra = day - max_d
            fallback_applied = True
        else:
            raise ValueError(f"Lunar {year}-{month:02d} only has {max_d} days, got {day}")

    delta = _OFFSETS[year - MIN_YEAR]
    for m, lp, dcnt in _year_segments(year):
        if m == month and lp == actual_leap:
            delta += (actual_day - 1) + offset_extra
            break
        delta += dcnt

    return _BASE_SOLAR + dt.timedelta(days=delta), {
        "kasi_table_rev": KASI_TABLE_REV,
        "fallback_applied": fallback_applied,
        "resolved_is_leap": actual_leap,
        "resolved_day": str(actual_day),
    }


def solar_to_lunar(solar_date: dt.date) -> tuple[int, int, int, bool]:
    """Convert Gregorian date (1900-01-31 .. 2051-02-10) to KST Korean lunar (year, month, day, is_leap)."""
    delta = (solar_date - _BASE_SOLAR).days
    if delta < 0:
        raise ValueError(f"Solar date {solar_date} precedes {MIN_YEAR}-01-01L")
    # Binary search year index
    lo, hi = 0, len(_OFFSETS) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _OFFSETS[mid] <= delta:
            lo = mid
        else:
            hi = mid - 1
    year = MIN_YEAR + lo
    rem = delta - _OFFSETS[lo]
    for m, lp, dcnt in _year_segments(year):
        if rem < dcnt:
            return year, m, rem + 1, lp
        rem -= dcnt
    raise ValueError(f"Solar date {solar_date} exceeds {MAX_YEAR} lunar range")


def resolve_lunar_occurrences_in_window(
    month: int,
    day: int,
    is_leap_event: bool,
    start_date: dt.date,
    window_days: int,
    *,
    leap_policy: str = "regular_month",
    short_month_policy: str = "clamp_to_29",
) -> list[tuple[dt.date, int, dict[str, str | bool]]]:
    """Scan [Y-1, Y, Y+1] lunar years so 0-occurrence or 2-occurrence Gregorian years work identically."""
    end_date = start_date + dt.timedelta(days=window_days)
    years = range(max(MIN_YEAR, start_date.year - 1), min(MAX_YEAR, end_date.year + 1) + 1)
    hits: list[tuple[dt.date, int, dict[str, str | bool]]] = []
    seen_dates: set[dt.date] = set()
    for ly in years:
        # Both-regular-and-leap option when requested
        candidates = [(is_leap_event)]
        if is_leap_event and leap_policy == "leap_else_regular" and leap_month_of(ly) != month:
            candidates = [False]
        elif not is_leap_event and leap_policy == "both_if_leap" and leap_month_of(ly) == month:
            candidates = [False, True]
        for lp in candidates:
            try:
                gdate, meta = lunar_to_solar(
                    ly, month, day, lp,
                    leap_policy=leap_policy,
                    short_month_policy=short_month_policy,
                )
            except ValueError:
                continue
            if start_date <= gdate <= end_date and gdate not in seen_dates:
                seen_dates.add(gdate)
                hits.append((gdate, ly, meta))
    hits.sort(key=lambda x: x[0])
    return hits
