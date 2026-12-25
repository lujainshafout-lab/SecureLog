"""Local working hours by country, using the offline IANA time zone database."""

from __future__ import annotations

from functools import lru_cache
from importlib.resources import files

import pandas as pd


@lru_cache(maxsize=1)
def _zones_by_country() -> dict[str, tuple[str, ...]]:
    """Map ISO country codes to their time zones."""
    table = (files("tzdata") / "zoneinfo" / "zone.tab").read_text(encoding="utf-8")
    zones: dict[str, list[str]] = {}
    for line in table.splitlines():
        if line and not line.startswith("#"):
            country, _, zone = line.split("\t")[:3]
            zones.setdefault(country, []).append(zone)
    return {country: tuple(names) for country, names in zones.items()}


def off_hours_mask(
    timestamps_utc: pd.Series,
    countries: pd.Series,
    start_hour: int = 7,
    end_hour: int = 19,
) -> pd.Series:
    """Mark events outside local working hours in the country they came from.

    In a country with several time zones an event counts only when it is outside
    working hours in all of them. Unknown country codes fall back to UTC.
    """
    result = pd.Series(True, index=timestamps_utc.index)
    for country, times in timestamps_utc.groupby(countries):
        for zone in _zones_by_country().get(str(country), ("UTC",)):
            hours = times.dt.tz_convert(zone).dt.hour
            working = (hours >= start_hour) & (hours < end_hour)
            result.loc[working.index[working]] = False
    return result
