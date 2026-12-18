"""Environment-driven configuration. No secrets live in code; see .env.example."""
import os
import warnings
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        v = int(os.environ.get(name, default))
    except ValueError:
        v = default
    return max(lo, min(hi, v))  # clamp so a bad env value cannot disable limits


@dataclass(frozen=True)
class Config:
    db_path: str = str(ROOT / "data" / "internshield.db")
    host: str = "127.0.0.1"          # loopback by default: least exposure
    port: int = 5000
    max_body_chars: int = 20000
    demo_mode: bool = True           # enables /api/demo/* endpoints
    medium_threshold: int = 30
    high_threshold: int = 60
    samples_path: str = str(ROOT / "data" / "samples" / "emails.json")

    @classmethod
    def from_env(cls) -> "Config":
        d = cls()
        medium = _int("INTERNSHIELD_MEDIUM", d.medium_threshold, 1, 99)
        high = _int("INTERNSHIELD_HIGH", d.high_threshold, 2, 100)
        # Guard: medium must be strictly less than high; if misconfigured, clamp high
        # so it is at least medium+1.  This prevents every email being misclassified.
        if high <= medium:
            warnings.warn(
                f"INTERNSHIELD_HIGH ({high}) must be greater than INTERNSHIELD_MEDIUM ({medium}). "
                f"Resetting high to {medium + 1}.",
                stacklevel=2,
            )
            high = medium + 1
        return cls(
            db_path=os.environ.get("INTERNSHIELD_DB", d.db_path),
            host=os.environ.get("INTERNSHIELD_HOST", d.host),
            port=_int("INTERNSHIELD_PORT", d.port, 1, 65535),
            max_body_chars=_int("INTERNSHIELD_MAX_BODY", d.max_body_chars, 100, 100000),
            demo_mode=_bool("INTERNSHIELD_DEMO", d.demo_mode),
            medium_threshold=medium,
            high_threshold=high,
            samples_path=os.environ.get("INTERNSHIELD_SAMPLES", d.samples_path),
        )
