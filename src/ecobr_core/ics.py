"""Geração de calendários ``.ics`` RFC 5545 com paridade byte-a-byte com ``ecobr-kit``."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

DEFAULT_PROD_ID = "-//Ecossistema Aberto BR//Agenda Offline//PT"
DEFAULT_CAL_NAME = "Agenda Cívica"
DEFAULT_DTSTAMP = "20261215T000000Z"

_CRLF_RE = re.compile(r"[\r\n]+")
_NEWLINE_RE = re.compile(r"\r?\n|\r")


@dataclass(frozen=True, slots=True)
class IcsAlarm:
    """Bloco ``VALARM`` para lembretes RFC 5545."""

    trigger: str
    description: str
    action: str = "DISPLAY"


@dataclass(frozen=True, slots=True)
class IcsEvent:
    """Evento ``VEVENT`` de dia inteiro (``VALUE=DATE``) compatível com ``report-core.js``.

    ``extra_lines`` deve conter apenas linhas de propriedade RFC 5545 confiáveis e já formatadas.
    """

    uid: str
    date_compact: str
    summary: str
    date_end_compact: str | None = None
    description: str = ""
    dt_stamp: str | None = None
    rrule: str | None = None
    categories: str | Sequence[str] | None = None
    status: str | None = None
    alarms: tuple[IcsAlarm, ...] = ()
    extra_lines: tuple[str, ...] = ()


def sanitize_ics_single_line(raw: object) -> str:
    """Remove quebras de linha para evitar injeção CRLF em propriedades de linha única."""
    text = "" if raw is None else str(raw)
    return _CRLF_RE.sub("", text).strip()


def fold_ics_line(line: object, max_octets: int = 75) -> str:
    """Dobra uma linha RFC 5545 pelo limite em octetos UTF-8 sem partir code points."""
    if isinstance(max_octets, bool) or not isinstance(max_octets, int) or max_octets < 2:
        raise ValueError("max_octets deve ser um inteiro >= 2.")
    text = _CRLF_RE.sub("", "" if line is None else str(line))
    chunks: list[str] = []
    current_parts: list[str] = []
    current_bytes = 0
    limit = max_octets
    for ch in text:
        ch_bytes = len(ch.encode("utf-8"))
        if current_parts and current_bytes + ch_bytes > limit:
            chunks.append("".join(current_parts))
            current_parts = [ch]
            current_bytes = ch_bytes
            limit = max_octets - 1
        else:
            current_parts.append(ch)
            current_bytes += ch_bytes
    if current_parts:
        chunks.append("".join(current_parts))
    return "\r\n ".join(chunks)


def escape_ics_text(raw: object, *, escape_newlines: bool = True) -> str:
    """Escapa texto RFC 5545 com ordem idêntica ao ``report-core.js`` do ``ecobr-kit``."""
    normalized = ("" if raw is None else str(raw)).replace("\\", "\\\\")
    with_newlines = _NEWLINE_RE.sub(r"\\n" if escape_newlines else " ", normalized)
    return with_newlines.replace(",", "\\,").replace(";", "\\;")


def build_ics_calendar(
    *,
    prod_id: str = DEFAULT_PROD_ID,
    cal_name: str | None = DEFAULT_CAL_NAME,
    include_method: bool = True,
    fold_lines: bool = False,
    escape_newlines: bool = True,
    events: Sequence[IcsEvent] = (),
    dt_stamp: str = DEFAULT_DTSTAMP,
) -> str:
    """Monta conteúdo ``.ics`` RFC 5545 (CRLF + CRLF final) em paridade com ``report-core.js``."""

    def _esc(raw: object) -> str:
        return escape_ics_text(raw, escape_newlines=escape_newlines)

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        f"PRODID:{_esc(prod_id)}",
        "CALSCALE:GREGORIAN",
    ]
    if include_method:
        lines.append("METHOD:PUBLISH")
    if cal_name is not None and cal_name != "":
        lines.append(f"X-WR-CALNAME:{_esc(cal_name)}")

    for ev in events:
        clean_date = sanitize_ics_single_line(ev.date_compact)
        if not ev.uid or not clean_date or not ev.summary:
            continue
        clean_dtstamp = sanitize_ics_single_line(ev.dt_stamp) if ev.dt_stamp else ""
        if not clean_dtstamp:
            clean_dtstamp = sanitize_ics_single_line(dt_stamp)
        lines.append("BEGIN:VEVENT")
        lines.append(f"UID:{_esc(ev.uid)}")
        lines.append(f"DTSTAMP:{clean_dtstamp}")
        lines.append(f"DTSTART;VALUE=DATE:{clean_date}")
        if ev.date_end_compact:
            clean_date_end = sanitize_ics_single_line(ev.date_end_compact)
            if clean_date_end:
                lines.append(f"DTEND;VALUE=DATE:{clean_date_end}")
        if ev.rrule:
            clean_rrule = sanitize_ics_single_line(ev.rrule)
            if clean_rrule:
                lines.append(f"RRULE:{clean_rrule}")
        lines.append(f"SUMMARY:{_esc(ev.summary)}")
        if ev.description:
            lines.append(f"DESCRIPTION:{_esc(ev.description)}")
        if ev.categories is not None:
            raw_items: Sequence[str]
            if isinstance(ev.categories, str):
                raw_items = ev.categories.split(",")
            else:
                raw_items = ev.categories
            formatted_categories = [
                _esc(str(item).strip())
                for item in raw_items
                if item is not None and str(item).strip()
            ]
            if formatted_categories:
                lines.append(f"CATEGORIES:{','.join(formatted_categories)}")
        if ev.status:
            clean_status = sanitize_ics_single_line(ev.status)
            if clean_status:
                lines.append(f"STATUS:{clean_status}")
        for extra in ev.extra_lines:
            clean_extra = sanitize_ics_single_line(extra)
            if clean_extra:
                lines.append(clean_extra)
        for alarm in ev.alarms:
            if not alarm.trigger or not alarm.description:
                continue
            clean_trigger = sanitize_ics_single_line(alarm.trigger)
            if not clean_trigger:
                continue
            clean_action = sanitize_ics_single_line(alarm.action or "DISPLAY") or "DISPLAY"
            lines.append("BEGIN:VALARM")
            lines.append(f"TRIGGER:{clean_trigger}")
            lines.append(f"ACTION:{clean_action}")
            lines.append(f"DESCRIPTION:{_esc(alarm.description)}")
            lines.append("END:VALARM")
        lines.append("END:VEVENT")

    lines.append("END:VCALENDAR")
    output_lines = [fold_ics_line(line) for line in lines] if fold_lines else lines
    return "\r\n".join(output_lines) + "\r\n"


__all__ = [
    "DEFAULT_CAL_NAME",
    "DEFAULT_DTSTAMP",
    "DEFAULT_PROD_ID",
    "IcsAlarm",
    "IcsEvent",
    "build_ics_calendar",
    "escape_ics_text",
    "fold_ics_line",
    "sanitize_ics_single_line",
]
