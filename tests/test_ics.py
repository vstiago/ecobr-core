"""Testes RFC 5545 e paridade byte-a-byte com ``ecobr-kit/report-core.js``."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from ecobr_core.ics import (
    IcsAlarm,
    IcsEvent,
    build_ics_calendar,
    escape_ics_text,
    fold_ics_line,
    sanitize_ics_single_line,
)

_REPORT_CORE_JS = (
    Path(__file__).resolve().parents[2]
    / "ecobr-kit"
    / "src"
    / "ecobr_kit"
    / "assets"
    / "js"
    / "report-core.js"
)


def test_folding_utf8_and_escaping() -> None:
    line = "DESCRIPTION:" + "ação — saúde público " * 8
    folded = fold_ics_line(line, max_octets=75)
    parts = folded.split("\r\n")
    assert len(parts) > 1
    for idx, part in enumerate(parts):
        assert len(part.encode("utf-8")) <= 75
        if idx > 0:
            assert part.startswith(" ")
    assert folded.replace("\r\n ", "") == line

    with pytest.raises(ValueError):
        fold_ics_line("abc", max_octets=1)

    assert sanitize_ics_single_line("  20270101\r\nX-EVIL:1  ") == "20270101X-EVIL:1"
    assert escape_ics_text("A\\B,C;D\r\nE") == "A\\\\B\\,C\\;D\\nE"
    assert escape_ics_text("A\r\nB\rC\nD", escape_newlines=False) == "A B C D"


def test_categories_options_and_crlf_safety() -> None:
    ics = build_ics_calendar(
        prod_id="-//Teste//PT",
        cal_name=None,
        include_method=False,
        escape_newlines=False,
        events=(
            IcsEvent(
                uid="ev-1@local",
                date_compact="20270301\r\nINJECT:1",
                date_end_compact="20270302",
                rrule="FREQ=WEEKLY;COUNT=4",
                summary="Titulo, com; virgula\nlinha2",
                description="Desc linha 1\r\nlinha 2",
                categories=["Fiscal, MEI", "  Obrigações  ", ""],
                status="CONFIRMED",
                extra_lines=("URL:https://www.gov.br/", "  "),
                alarms=(IcsAlarm(trigger="-P3D", description="Lembrete, teste"),),
            ),
            IcsEvent(
                uid="ev-2@local",
                date_compact="20270401",
                summary="Cat string",
                categories="FISCAL, TRABALHISTA , ",
            ),
        ),
    )
    assert "METHOD:PUBLISH" not in ics
    assert "X-WR-CALNAME:" not in ics
    assert "\r\nINJECT:1" not in ics
    assert "DTSTART;VALUE=DATE:20270301INJECT:1\r\n" in ics
    assert "CATEGORIES:Fiscal\\, MEI,Obrigações\r\n" in ics
    assert "CATEGORIES:FISCAL,TRABALHISTA\r\n" in ics
    assert "STATUS:CONFIRMED\r\n" in ics
    assert "URL:https://www.gov.br/\r\n" in ics
    assert "SUMMARY:Titulo\\, com\\; virgula linha2\r\n" in ics
    assert "BEGIN:VALARM\r\nTRIGGER:-P3D\r\nACTION:DISPLAY\r\n" in ics
    assert ics.endswith("END:VCALENDAR\r\n")


@pytest.mark.skipif(
    not _REPORT_CORE_JS.is_file() or shutil.which("node") is None,
    reason="ecobr-kit sibling report-core.js or node runtime not available",
)
def test_byte_for_byte_parity_with_ecobr_kit_report_core_js() -> None:
    scenarios: list[dict[str, Any]] = [
        {
            "prodId": "-//estudante-br//Cronograma TRI//PT",
            "calName": None,
            "includeMethod": False,
            "foldLines": False,
            "escapeNewlines": True,
            "dtStamp": "20270301T000000Z",
            "events": [
                {
                    "uid": "estudante-br-cron-1@local",
                    "dateCompact": "20270301",
                    "dateEndCompact": "20270302",
                    "rrule": "FREQ=WEEKLY;COUNT=12",
                    "summary": "Estudo Matemática (MT) (6.00h/semana)",
                    "description": (
                        "Bloco offline estudante-br (ROI marginal +5 x pesos + SM-2).\r\n"
                        "Linha 2, com; barra\\."
                    ),
                }
            ],
        },
        {
            "prodId": "-//vstiago//saude-br LME CEAF//PT-BR",
            "calName": "Saúde & Atenção, PT-BR; 2027",
            "includeMethod": True,
            "foldLines": True,
            "escapeNewlines": False,
            "dtStamp": "20261215T000000Z",
            "events": [
                {
                    "uid": "lme-deadbeef@saude-br.invalid",
                    "dtStamp": "20270115T090000Z",
                    "dateCompact": "20270115",
                    "dateEndCompact": "20270116",
                    "summary": "Prazo administrativo: protocolar LME na Farmácia Estadual (CEAF)",
                    "description": (
                        "Lembrete anônimo: prazo de 90 dias corridos\r\n"
                        "com vírgula, ponto-e-vírgula; e barra\\."
                    ),
                    "categories": ["Saúde, SUS", "CEAF", "LME"],
                    "status": "CONFIRMED",
                    "extraLines": ["URL:https://www.gov.br/saude/pt-br"],
                    "alarms": [
                        {
                            "trigger": "-P3D",
                            "action": "DISPLAY",
                            "description": "Lembrete LME: revisão\r\ndocumental",
                        },
                        {
                            "trigger": "-P1D",
                            "action": "DISPLAY",
                            "description": "Véspera LME",
                        },
                    ],
                },
                {
                    "uid": "cat-str@local",
                    "dateCompact": "20270220",
                    "summary": "Categoria como string",
                    "categories": "FISCAL, TRABALHISTA, MEI",
                },
            ],
        },
    ]

    py_outputs = [
        build_ics_calendar(
            prod_id=str(s["prodId"]),
            cal_name=s["calName"],
            include_method=bool(s["includeMethod"]),
            fold_lines=bool(s["foldLines"]),
            escape_newlines=bool(s["escapeNewlines"]),
            dt_stamp=str(s["dtStamp"]),
            events=[
                IcsEvent(
                    uid=ev["uid"],
                    date_compact=ev["dateCompact"],
                    summary=ev["summary"],
                    date_end_compact=ev.get("dateEndCompact"),
                    description=ev.get("description", ""),
                    dt_stamp=ev.get("dtStamp"),
                    rrule=ev.get("rrule"),
                    categories=ev.get("categories"),
                    status=ev.get("status"),
                    extra_lines=tuple(ev.get("extraLines", ())),
                    alarms=tuple(
                        IcsAlarm(
                            trigger=a["trigger"],
                            description=a["description"],
                            action=a.get("action", "DISPLAY"),
                        )
                        for a in ev.get("alarms", ())
                    ),
                )
                for ev in s["events"]
            ],
        )
        for s in scenarios
    ]

    js_script = f"""
import fs from "node:fs";
import {{ buildIcsCalendar }} from {json.dumps(_REPORT_CORE_JS.as_uri())};
const scenarios = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify(scenarios.map((s) => buildIcsCalendar(s))));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_script],
        input=json.dumps(scenarios),
        capture_output=True,
        text=True,
        check=True,
    )
    js_outputs = json.loads(proc.stdout)
    assert js_outputs == py_outputs


def test_fold_ics_line_strips_crlf_and_rejects_crlf_only_dates() -> None:
    assert fold_ics_line("SUMMARY:Ok\r\nX-EVIL:1") == "SUMMARY:OkX-EVIL:1"

    ics = build_ics_calendar(
        dt_stamp="20261215T000000Z",
        events=(
            IcsEvent(
                uid="skip-crlf@local",
                date_compact="\r\n  \n",
                summary="Deve ser ignorado",
            ),
            IcsEvent(
                uid="keep-fallback@local",
                date_compact="20270501",
                date_end_compact="\r\n ",
                dt_stamp="\r\n",
                summary="Data válida",
            ),
        ),
    )
    assert "skip-crlf@local" not in ics
    assert "keep-fallback@local" in ics
    assert "DTSTAMP:20261215T000000Z\r\n" in ics
    assert "DTSTART;VALUE=DATE:20270501\r\n" in ics
    assert "DTEND;VALUE=DATE:" not in ics
