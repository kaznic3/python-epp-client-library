"""Port of AccountInfoXmlTest: registry amounts are decoded exactly, absurd values are rejected.

Java ``AccountWire.InfoData`` is ``wire.AccountInfoData`` and ``AccountInfoXml.decode`` is
``wire.account_result``; ``EppClientException`` is ``DecodeError``.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from eppclient.errors import DecodeError
from eppclient.profile.v1 import wire


def _data(
    balance: str | None = None,
    credit_limit: str | None = None,
    locked_amount: str | None = None,
    locked_domains: list[wire.LockedDomainData] | None = None,
) -> wire.AccountInfoData:
    return wire.AccountInfoData(balance, credit_limit, locked_amount, locked_domains)


def test_ordinary_amounts_are_decoded_exactly() -> None:
    """AccountInfoXmlTest.ordinaryAmountsAreDecodedExactly"""
    locked = wire.LockedDomainData(" example.kz ", "1", "1E+3")
    data = _data(" 150000.00 ", "0", "-25.5", [locked])

    result = wire.account_result(data)

    assert result.balance == Decimal("150000.00")
    assert str(result.balance) == "150000.00"
    assert result.credit_limit == Decimal(0)
    assert result.locked_amount == Decimal("-25.5")
    assert result.locked_domains[0].domain == "example.kz"
    assert format(result.locked_domains[0].amount, "f") == "1000"


def test_missing_amounts_stay_none() -> None:
    """AccountInfoXmlTest.missingAmountsStayNull"""
    result = wire.account_result(_data())

    assert result.balance is None
    assert result.credit_limit is None
    assert result.locked_amount is None
    assert not result.locked_domains


@pytest.mark.parametrize(
    "balance",
    [
        "1E1000000000",
        "-1E+999999999",
        "1E+2147483648",
        "1E-1000",
        "12345678901234567890123456789012345.5",
        "abc",
    ],
)
def test_absurd_or_invalid_balance_is_rejected(balance: str) -> None:
    """AccountInfoXmlTest.absurdOrInvalidBalanceIsRejected"""
    with pytest.raises(DecodeError):
        wire.account_result(_data(balance=balance))


def test_huge_digit_string_is_rejected_without_echoing_it() -> None:
    """AccountInfoXmlTest.hugeDigitStringIsRejectedWithoutEchoingIt"""
    with pytest.raises(DecodeError) as failure:
        wire.account_result(_data(balance="9" * 1_000_000))

    assert str(failure.value) == "Invalid account amount: 1000000 characters"


def test_absurd_locked_domain_amount_is_rejected() -> None:
    """AccountInfoXmlTest.absurdLockedDomainAmountIsRejected"""
    locked = wire.LockedDomainData("example.kz", None, "1E1000000000")

    with pytest.raises(DecodeError):
        wire.account_result(_data(locked_domains=[locked]))
