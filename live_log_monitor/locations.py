"""Explicitly simulated location metadata and coordinates.

Coordinates are mapped strictly from explicit simulated location labels in
synthetic logs. IP addresses are NEVER used to infer physical locations.
"""

from __future__ import annotations

from dataclasses import dataclass

UNKNOWN_LOCATION = "Unknown"


@dataclass(frozen=True)
class SimulatedLocation:
    """Simulated location metadata for offline map visualization."""

    label: str
    city: str
    region: str
    lat: float
    lon: float


# Keyed exclusively on explicit simulated location labels, never on IP addresses.
SIMULATED_LOCATIONS: dict[str, SimulatedLocation] = {
    "Simulated: Coimbatore, IN": SimulatedLocation(
        label="Simulated: Coimbatore, IN",
        city="Coimbatore",
        region="Tamil Nadu, IN",
        lat=11.0168,
        lon=76.9558,
    ),
    "Simulated: Bengaluru, IN": SimulatedLocation(
        label="Simulated: Bengaluru, IN",
        city="Bengaluru",
        region="Karnataka, IN",
        lat=12.9716,
        lon=77.5946,
    ),
    "Simulated: Chennai, IN": SimulatedLocation(
        label="Simulated: Chennai, IN",
        city="Chennai",
        region="Tamil Nadu, IN",
        lat=13.0827,
        lon=80.2707,
    ),
    "Simulated: Mumbai, IN": SimulatedLocation(
        label="Simulated: Mumbai, IN",
        city="Mumbai",
        region="Maharashtra, IN",
        lat=19.0760,
        lon=72.8777,
    ),
    "Simulated: Hyderabad, IN": SimulatedLocation(
        label="Simulated: Hyderabad, IN",
        city="Hyderabad",
        region="Telangana, IN",
        lat=17.3850,
        lon=78.4867,
    ),
    "Simulated: Pune, IN": SimulatedLocation(
        label="Simulated: Pune, IN",
        city="Pune",
        region="Maharashtra, IN",
        lat=18.5204,
        lon=73.8567,
    ),
    "Simulated: Kolkata, IN": SimulatedLocation(
        label="Simulated: Kolkata, IN",
        city="Kolkata",
        region="West Bengal, IN",
        lat=22.5726,
        lon=88.3639,
    ),
    "Simulated: New Delhi, IN": SimulatedLocation(
        label="Simulated: New Delhi, IN",
        city="New Delhi",
        region="Delhi, IN",
        lat=28.6139,
        lon=77.2090,
    ),
    "Simulated: Ahmedabad, IN": SimulatedLocation(
        label="Simulated: Ahmedabad, IN",
        city="Ahmedabad",
        region="Gujarat, IN",
        lat=23.0225,
        lon=72.5714,
    ),
    "Simulated: Jaipur, IN": SimulatedLocation(
        label="Simulated: Jaipur, IN",
        city="Jaipur",
        region="Rajasthan, IN",
        lat=26.9124,
        lon=75.7873,
    ),
}


# Simplified offline landmass coastline/border outline (lon, lat) for regional map rendering
# without external map tiles or CDN GeoJSON downloads.
OFFLINE_REGION_OUTLINE_LON: tuple[float, ...] = (
    68.2, 69.0, 69.0, 70.5, 72.2, 72.7, 72.75, 73.2, 73.8, 74.8, 76.1, 77.55,
    78.15, 79.85, 80.35, 80.25, 82.3, 83.35, 85.85, 87.55, 88.55, 88.95, 88.25,
    89.8, 92.5, 93.0, 94.5, 95.5, 97.2, 95.0, 92.0, 89.0, 88.1, 85.0, 81.0,
    79.0, 78.5, 77.5, 74.5, 73.8, 74.0, 75.0, 74.4, 72.5, 70.2, 70.5, 68.5, 68.2,
)
OFFLINE_REGION_OUTLINE_LAT: tuple[float, ...] = (
    23.7, 22.5, 22.0, 20.9, 21.6, 21.0, 19.0, 17.5, 15.4, 12.9, 10.0, 8.08,
    8.8, 10.3, 13.1, 15.8, 17.0, 17.7, 19.8, 21.5, 21.7, 22.8, 24.5,
    25.8, 24.0, 22.0, 24.2, 26.5, 28.0, 29.0, 27.8, 27.0, 27.8, 27.3, 28.5,
    31.0, 32.5, 35.2, 36.8, 34.0, 32.5, 32.0, 31.0, 29.5, 27.5, 25.0, 24.2, 23.7,
)


import math


def normalize_location_label(raw_location: str | None) -> str:
    """Normalize missing or blank locations to 'Unknown'."""
    if raw_location is None:
        return UNKNOWN_LOCATION
    text = str(raw_location).strip()
    if not text or text.lower() in {"unknown", "none", "null", "n/a", "-"}:
        return UNKNOWN_LOCATION
    return text


def parse_valid_coordinates(
    raw_lat: object, raw_lon: object
) -> tuple[float, float] | None:
    """Validate explicit numeric coordinates; never infer from IP addresses."""
    if raw_lat is None or raw_lon is None:
        return None
    if isinstance(raw_lat, bool) or isinstance(raw_lon, bool):
        return None
    try:
        lat = float(raw_lat)  # type: ignore[arg-type]
        lon = float(raw_lon)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(lat) and math.isfinite(lon)):
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


def get_simulated_coordinates(location_label: str | None) -> SimulatedLocation | None:
    """Return simulated map coordinates only for known simulated labels."""
    normalized = normalize_location_label(location_label)
    if normalized == UNKNOWN_LOCATION:
        return None
    if normalized in SIMULATED_LOCATIONS:
        return SIMULATED_LOCATIONS[normalized]
    # Support short city matching across known simulated definitions (never IP-based).
    lowered = normalized.lower()
    for loc in SIMULATED_LOCATIONS.values():
        if loc.city.lower() in lowered:
            return SimulatedLocation(
                label=normalized,
                city=loc.city,
                region=loc.region,
                lat=loc.lat,
                lon=loc.lon,
            )
    return None


