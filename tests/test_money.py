"""Testes de aritmética monetária exata, parsing BR/ISO e dias úteis."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from ecobr_core.money import (
    CEM,
    CENTAVOS,
    ONE,
    PCT_SCALE,
    ZERO,
    first_business_day_of_month,
    format_brl,
    format_brl_from_cents,
    from_cents,
    last_business_day_of_month,
    next_business_day_weekend_only,
    parse_decimal,
    prev_business_day_weekend_only,
    quantize_brl,
    quantize_pct,
    to_cents,
)


def test_constants() -> None:
    assert Decimal("0.00") == ZERO
    assert Decimal("1") == ONE
    assert Decimal("100") == CEM
    assert Decimal("0.01") == CENTAVOS
    assert Decimal("0.01") == PCT_SCALE


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (10, Decimal("10")),
        (Decimal("12.345"), Decimal("12.345")),
        ("1234.56", Decimal("1234.56")),
        ("1.234,56", Decimal("1234.56")),
        ("1,234.56", Decimal("1234.56")),
        ("1234,56", Decimal("1234.56")),
        ("R$ 1.743,00", Decimal("1743.00")),
        ("-R$\u00a01.234,56", Decimal("-1234.56")),
        ("R$ -99,90", Decimal("-99.90")),
        ("+R$ 5,00", Decimal("5.00")),
        (" 1 234,56 ", Decimal("1234.56")),
    ],
)
def test_parse_decimal_valid(raw: Decimal | int | str, expected: Decimal) -> None:
    assert parse_decimal(raw) == expected


@pytest.mark.parametrize("bad_type", [True, False, 1.5, object()])
def test_parse_decimal_rejects_bad_types(bad_type: Any) -> None:
    with pytest.raises(TypeError):
        parse_decimal(bad_type)


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        "R$",
        "1_000.00",
        "--10",
        "-R$ -10",
        "1,2,3",
        "abc",
        "NaN",
        "Infinity",
        Decimal("NaN"),
        Decimal("Infinity"),
    ],
)
def test_parse_decimal_rejects_invalid_values(bad_value: Any) -> None:
    with pytest.raises(ValueError):
        parse_decimal(bad_value)


def test_quantize_round_half_up_and_signed_zero() -> None:
    assert quantize_brl("10.125") == Decimal("10.13")
    assert quantize_brl("-10.125") == Decimal("-10.13")
    neg_zero = quantize_brl("-0.001")
    assert neg_zero == Decimal("0.00")
    assert not neg_zero.is_signed()

    assert quantize_pct("12.345", places=2) == Decimal("12.35")
    assert quantize_pct("12.3455", places=3) == Decimal("12.346")
    assert quantize_pct("-0.0001", places=2) == Decimal("0.00")
    assert not quantize_pct("-0.0001", places=2).is_signed()
    assert quantize_pct("12.5", places=0) == Decimal("13")

    with pytest.raises(ValueError):
        quantize_pct("1.0", places=-1)
    with pytest.raises(ValueError):
        quantize_pct("1.0", places=True)


def test_cents_conversions_and_brl_formatting() -> None:
    assert to_cents("1743.00") == 174300
    assert to_cents("10.125") == 1013
    assert to_cents("-0.001") == 0
    assert from_cents(174300) == Decimal("1743.00")
    assert from_cents(-186) == Decimal("-1.86")
    assert from_cents(0) == Decimal("0.00")
    assert not from_cents(0).is_signed()

    for bad in (True, False, 100.0, "100"):
        bad_any: Any = bad
        with pytest.raises(TypeError):
            from_cents(bad_any)
    for bad_to_cents in (True, 1.25):
        bad_any_tc: Any = bad_to_cents
        with pytest.raises(TypeError):
            to_cents(bad_any_tc)

    assert format_brl("1234.56") == "R$ 1.234,56"
    assert format_brl("-1234.56") == "-R$ 1.234,56"
    assert format_brl("-0.001") == "R$ 0,00"
    assert format_brl_from_cents(162100) == "R$ 1.621,00"
    assert format_brl_from_cents(-186) == "-R$ 1,86"


def test_business_day_rollovers_and_leap_year() -> None:
    # 2027-02-20 is Saturday, 2027-02-21 is Sunday
    assert next_business_day_weekend_only(date(2027, 2, 19)) == date(2027, 2, 19)
    assert next_business_day_weekend_only(date(2027, 2, 20)) == date(2027, 2, 22)
    assert next_business_day_weekend_only(date(2027, 2, 21)) == date(2027, 2, 22)

    assert prev_business_day_weekend_only(date(2027, 2, 20)) == date(2027, 2, 19)
    assert prev_business_day_weekend_only(date(2027, 2, 21)) == date(2027, 2, 19)
    assert prev_business_day_weekend_only(date(2027, 2, 22)) == date(2027, 2, 22)

    # 2028-01-01 is Saturday -> Mon 2028-01-03
    assert first_business_day_of_month(2028, 1) == date(2028, 1, 3)
    # 2028-02-29 (leap year) is Tuesday
    assert last_business_day_of_month(2028, 2) == date(2028, 2, 29)
    # 2027-02-28 is Sunday -> Fri 2027-02-26
    assert last_business_day_of_month(2027, 2) == date(2027, 2, 26)


def test_huge_exponents_and_pct_places_cap() -> None:
    with pytest.raises(ValueError, match="quantizável"):
        quantize_brl("1e9999999")
    with pytest.raises(ValueError, match="quantizável"):
        quantize_pct("1e50000", places=2)
    with pytest.raises(ValueError, match="entre 0 e 18"):
        quantize_pct("1.23", places=19)
    with pytest.raises(ValueError, match="quantizável"):
        from_cents(10**40)
