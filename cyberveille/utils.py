"""Petites fonctions utilitaires partagées (dates, texte, pluriels)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from .i18n import tr


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def to_iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def format_datetime(value: str | None, fmt: str = "%d/%m/%Y %H:%M") -> str:
    dt = parse_iso(value)
    if dt is None:
        return "—"
    return dt.astimezone().strftime(fmt)


def format_date(value: str | None, fmt: str = "%d/%m/%Y") -> str:
    return format_datetime(value, fmt)


def relative_time(value: str | None) -> str:
    dt = parse_iso(value)
    if dt is None:
        return "—"
    delta = (utc_now() - dt).total_seconds()
    if delta < 60:
        return tr("à l'instant")
    if delta < 3600:
        return tr("il y a {n} min", n=int(delta // 60))
    if delta < 86400:
        return tr("il y a {n} h", n=int(delta // 3600))
    if delta < 172800:
        return tr("hier")
    if delta < 30 * 86400:
        return tr("il y a {n} j", n=int(delta // 86400))
    return dt.astimezone().strftime("%d/%m/%Y")


def plural(count: int, singular: str, plural_form: str | None = None, with_number: bool = True) -> str:
    word = singular if abs(count) < 2 else (plural_form or singular + "s")
    return f"{count} {word}" if with_number else word


def truncate(text: str, length: int = 120, suffix: str = "…") -> str:
    text = " ".join((text or "").split())
    if len(text) <= length:
        return text
    return text[: max(0, length - len(suffix))].rstrip() + suffix


def unique_preserve(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
