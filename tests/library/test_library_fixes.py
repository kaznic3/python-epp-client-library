"""Library fixes found by the Java parity audits.

Expected values come from Java 25 (``Instant``, ``LocalDate``, ``BigDecimal``, ``Integer``,
``Character.isLetter``/``UnicodeScript`` and ``java.net.URI``) and from the Java library sources.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import pytest

import eppclient as eppclient
from eppclient import _compat
from eppclient.client import EppClient, SessionState
from eppclient.command import (
    ContactCreate,
    ContactRules,
    ContactUpdate,
    Poll,
    PostalInfo,
    ResidenceDetails,
)
from eppclient.errors import DecodeError
from eppclient.profile import (
    BaseProfile,
    EppCodec,
    EppGreeting,
    ProfileMatch,
)
from eppclient.profile.v1 import (
    AccountInfo,
    AccountItem,
    DomainChange,
    DomainDeletion,
    Profile,
    identifiers,
    wire,
)
from eppclient.profile.v1 import transliterate as tr
from eppclient.profile.v1.poll import Status
from eppclient.profile.v1.signature import (
    ActionType,
    DigitalSignature,
    DocSpec,
    SignerRole,
)
from eppclient.response import PollResult
from eppclient.standard import StandardProfile
from eppclient.xml.encode import java_instant
from eppclient.xml.names import CONTACT_EXT_NS, CONTACT_NS, DOMAIN_NS, HOST_NS

# ------------------------------------------------------------------ poll notices with opDate

_GREETING = EppGreeting(
    "test",
    frozenset({"1.0"}),
    frozenset({"en"}),
    frozenset({CONTACT_NS, DOMAIN_NS, HOST_NS}),
    frozenset({CONTACT_EXT_NS}),
)


def _poll_reply(payload: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<epp xmlns="urn:ietf:params:xml:ns:epp-1.0">
  <response>
    <result code="1301"><msg>Command completed successfully; ack to dequeue</msg></result>
    <msgQ count="2" id="501"><qDate>2026-11-02T02:59:00.5Z</qDate><msg>Registry notice</msg></msgQ>
    <resData>{payload}</resData>
    <trID><clTRID>epp-1</clTRID><svTRID>sv-1</svTRID></trID>
  </response>
</epp>"""


def _change(op_date: str) -> str:
    return f"""<domain:chgData xmlns:domain="{DOMAIN_NS}">
  <domain:name> example.kz </domain:name>{op_date}
  <domain:op>
    <domain:add><domain:status s="serverHold"> court order </domain:status></domain:add>
    <domain:rem><domain:status s="clientHold"/></domain:rem>
  </domain:op>
</domain:chgData>"""


def _deletion(op_date: str) -> str:
    return f"""<domain:delData xmlns:domain="{DOMAIN_NS}">
  <domain:name>example.kz</domain:name>{op_date}
</domain:delData>"""


def _notice(xml: str) -> object:
    reply = Profile().codec.unmarshal(_poll_reply(xml), Poll.request(), _GREETING)
    assert isinstance(reply.data, PollResult)
    assert reply.data.message_id == "501"
    assert reply.data.queued_at == datetime(2026, 11, 2, 2, 59, 0, 500_000, tzinfo=UTC)
    return reply.data.data


@pytest.mark.parametrize(
    "op_date",
    [
        "<domain:opDate>02.11.2026</domain:opDate>",
        "<domain:opDate>yesterday</domain:opDate>",
        "<domain:opDate>2026-11-02T10:00Z</domain:opDate>",
        "<domain:opDate> </domain:opDate>",
        "",
    ],
)
def test_change_notice_keeps_statuses_without_a_valid_op_date(op_date: str) -> None:
    assert _notice(_change(op_date)) == DomainChange(
        "example.kz",
        None,
        (Status("serverHold", "court order"),),
        (Status("clientHold", ""),),
    )


@pytest.mark.parametrize(
    "op_date",
    [
        "<domain:opDate>02.11.2026</domain:opDate>",
        "<domain:opDate>2026-02-30T00:00:00Z</domain:opDate>",
        "",
    ],
)
def test_deletion_notice_is_kept_without_a_valid_op_date(op_date: str) -> None:
    assert _notice(_deletion(op_date)) == DomainDeletion("example.kz", None)


def test_notice_reads_a_valid_op_date() -> None:
    notice = _notice(_deletion("<domain:opDate> 2026-11-02T08:59:00+05:00 </domain:opDate>"))
    assert notice == DomainDeletion("example.kz", datetime(2026, 11, 2, 3, 59, tzinfo=UTC))


# ------------------------------------------------------------------- Instant.toString()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (datetime(1970, 1, 1, tzinfo=UTC), "1970-01-01T00:00:00Z"),
        (datetime(1970, 1, 1, 0, 0, 0, 500_000, tzinfo=UTC), "1970-01-01T00:00:00.500Z"),
        (datetime(1970, 1, 1, 0, 0, 0, 120_000, tzinfo=UTC), "1970-01-01T00:00:00.120Z"),
        (datetime(1970, 1, 1, 0, 0, 0, 123_456, tzinfo=UTC), "1970-01-01T00:00:00.123456Z"),
        (datetime(1970, 1, 1, 0, 0, 0, 1, tzinfo=UTC), "1970-01-01T00:00:00.000001Z"),
        (datetime(2027, 1, 1, 0, 0, 1, 100, tzinfo=UTC), "2027-01-01T00:00:01.000100Z"),
        (datetime(999, 1, 1, tzinfo=UTC), "0999-01-01T00:00:00Z"),
        (
            datetime(9999, 12, 31, 23, 59, 59, 999_999, tzinfo=UTC),
            "9999-12-31T23:59:59.999999Z",
        ),
        (
            datetime(
                2026, 1, 1, 10, 0, 0, 500_000, tzinfo=timezone(timedelta(hours=-3, minutes=-30))
            ),
            "2026-01-01T13:30:00.500Z",
        ),
    ],
)
def test_format_instant_matches_java_instant_to_string(value: datetime, expected: str) -> None:
    assert _compat.format_instant(value) == expected
    assert eppclient.format_instant(value) == expected
    assert java_instant(value) == expected


# ------------------------------------------------------------------------ Instant.parse


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-01T10:00:00Z", "2026-01-01T10:00:00Z"),
        ("2026-01-01t10:00:00z", "2026-01-01T10:00:00Z"),
        ("2026-01-01T10:00:00z", "2026-01-01T10:00:00Z"),
        ("2026-01-01T10:00:00.Z", "2026-01-01T10:00:00Z"),
        ("2026-01-01T23:59:60Z", "2026-01-01T23:59:59Z"),
        ("2026-01-01T23:59:60.5Z", "2026-01-01T23:59:59.500Z"),
        ("2026-12-31T23:59:60Z", "2026-12-31T23:59:59Z"),
        ("2026-01-01T23:59:60+05:00", "2026-01-01T18:59:59Z"),
        ("2026-01-01T24:00:00Z", "2026-01-02T00:00:00Z"),
        ("2026-01-01T24:00:00.000Z", "2026-01-02T00:00:00Z"),
        ("2026-12-31T24:00:00Z", "2027-01-01T00:00:00Z"),
        ("2026-01-01T10:00:00+05:00", "2026-01-01T05:00:00Z"),
        ("2026-01-01T10:00:00+05:00:30", "2026-01-01T04:59:30Z"),
        ("2026-01-01T10:00:00-00:00", "2026-01-01T10:00:00Z"),
        ("2026-01-01T10:00:00+18:00", "2025-12-31T16:00:00Z"),
        ("2026-01-01T10:00:00-18:00", "2026-01-02T04:00:00Z"),
        ("2026-01-01T10:00:00+17:59:59", "2025-12-31T16:00:01Z"),
        ("2026-01-01T10:00:00.5-03:30", "2026-01-01T13:30:00.500Z"),
        ("0999-01-01T00:00:00Z", "0999-01-01T00:00:00Z"),
        # Python keeps microseconds; Java prints .123456789 here.
        ("2026-01-01T10:00:00.123456789Z", "2026-01-01T10:00:00.123456Z"),
    ],
)
def test_parse_instant_accepts_what_java_accepts(text: str, expected: str) -> None:
    parsed = eppclient.parse_instant(text)
    assert parsed.tzinfo is UTC
    assert _compat.format_instant(parsed) == expected


@pytest.mark.parametrize(
    "text",
    [
        "2026-01-01T10:00Z",
        "2026-01-01T10:00:00.1234567891Z",
        "2026-01-01T10:59:60Z",
        "2026-01-01T24:00:01Z",
        "2026-01-01T25:00:00Z",
        "2026-01-01T10:60:00Z",
        "2026-01-01T10:00:00+05",
        "2026-01-01T10:00:00+0500",
        "2026-01-01T10:00:00+5:00",
        "2026-01-01T10:00:00+18:01",
        "2026-01-01T10:00:00+18:00:01",
        "2026-01-01T10:00:00+19:00",
        "2026-01-01T10:00:00+24:00",
        "2026-01-01T10:00:00+05:60",
        "2026-01-01T10:00:00+05:00:60",
        "2026-01-01T10:00:00+05:00:3",
        "2026-01-01T10:00:00+05:00[Asia/Almaty]",
        "2026-01-01T10:00:00GMT",
        "2026-01-01T10:00:00UTC",
        "2026-01-01T10:00:00,5Z",
        "2026-02-30T10:00:00Z",
        "2026-02-29T10:00:00Z",
        "+2026-01-01T00:00:00Z",
        "2026-1-01T10:00:00Z",
        "2026-01-01 10:00:00Z",
        "١٢٣٤-01-01T00:00:00Z",
        " 2026-01-01T10:00:00Z",
        "2026-01-01T10:00:00Z ",
        # Valid for Java but outside the years datetime can hold.
        "0000-01-01T00:00:00Z",
        "9999-12-31T24:00:00Z",
    ],
)
def test_parse_instant_refuses_what_java_refuses(text: str) -> None:
    with pytest.raises(ValueError, match="Invalid instant"):
        _compat.parse_instant(text)


def test_decoder_still_trims_timestamps_like_java() -> None:
    from eppclient.xml import decode

    assert decode.instant(" 2026-01-01T10:00:00Z\n") == datetime(2026, 1, 1, 10, tzinfo=UTC)
    with pytest.raises(DecodeError, match="Invalid EPP timestamp 2026-01-01T10:00Z"):
        decode.instant("2026-01-01T10:00Z")
    assert decode.lenient_instant("2026-01-01T10:00Z") is None


# ---------------------------------------------------------------------- LocalDate.parse


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-01", date(2026, 1, 1)),
        ("2024-02-29", date(2024, 2, 29)),
        ("0001-01-01", date(1, 1, 1)),
    ],
)
def test_parse_local_date_accepts_iso_dates(text: str, expected: date) -> None:
    assert eppclient.parse_local_date(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "20260101",
        "2026-W01-1",
        "2026-001",
        "2026-02-30",
        "2026-13-01",
        "2026-00-10",
        "2026-01-00",
        "2026-1-1",
        "2026-01-1",
        "2026/01/01",
        "+2026-01-01",
        "10000-01-01",
        " 2026-01-01",
        "2026-01-01 ",
        "2026-01-01T00:00",
        "٢٠٢٦-٠١-٠١",
        # Valid for Java but outside the years date can hold.
        "0000-01-01",
        "-0001-01-01",
        "+10000-01-01",
    ],
)
def test_parse_local_date_refuses_what_java_refuses(text: str) -> None:
    with pytest.raises(ValueError, match="Invalid date"):
        _compat.parse_local_date(text)


# ------------------------------------------------------------- profile priority and rules


def _contact(**changes: Any) -> ContactCreate:
    values: dict[str, Any] = {
        "name": "Ivan Petrov",
        "city": "Almaty",
        "country": "KZ",
        "email": "ivan@example.kz",
        "auth_info": "Secret-123",
    }
    values.update(changes)
    return ContactCreate("ivan1", **values)


_RESIDENCE = ResidenceDetails("KZ", "IIN", "900101300001")


def _traits(profile: BaseProfile) -> tuple[int, ContactRules]:
    """Generic code reads both members through the protocol, without special cases."""
    return profile.priority, profile.contact_rules


def test_priority_and_contact_rules_are_on_every_profile() -> None:
    assert _traits(StandardProfile()) == (0, ContactRules.standard())
    assert _traits(Profile()) == (2026, ContactRules(True, False))


class _CustomProfile(BaseProfile):
    """A profile that only declares its rules; the base applies them."""

    def __init__(self, rules: ContactRules | None = None) -> None:
        self._custom_rules = rules

    @property
    def version(self) -> str:
        return "1"

    @property
    def codec(self) -> EppCodec:
        raise NotImplementedError

    @property
    def supported_operations(self) -> AbstractSet[str]:
        return frozenset({"contact:create"})

    @property
    def contact_rules(self) -> ContactRules:
        return super().contact_rules if self._custom_rules is None else self._custom_rules

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        return ProfileMatch.success()

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        return super().login_object_uris(greeting)


def test_base_profile_defaults_and_applies_its_contact_rules() -> None:
    default = _CustomProfile()
    assert _traits(default) == (0, ContactRules.standard())
    default.validate(_contact())
    with pytest.raises(ValueError, match="^Selected profile does not support residenceDetails$"):
        default.validate(_contact(residence_details=_RESIDENCE))

    required = _CustomProfile(ContactRules(True, True))
    required.validate(_contact(residence_details=_RESIDENCE))
    with pytest.raises(ValueError, match="^Selected profile requires residenceDetails$"):
        required.validate(_contact())


def test_standard_profile_requires_the_rfc_contact_name() -> None:
    profile = StandardProfile()
    profile.validate(_contact())
    profile.validate(_contact(organization="Example LLP"))
    with pytest.raises(ValueError, match=r"^contact name is required \(RFC 5733 postalInfo\)$"):
        profile.validate(_contact(name="", organization="Example LLP"))
    # Java applies the contact rules when the command is built, before the factory validation.
    with pytest.raises(ValueError, match="^Selected profile does not support residenceDetails$"):
        profile.validate(
            _contact(name="", organization="Example LLP", residence_details=_RESIDENCE)
        )


def test_kz_identifier_control_digit_is_not_checked_as_in_java() -> None:
    """IdentifierFormats checks twelve digits only; a wrong IIN control digit is accepted."""
    identifiers.validate(_RESIDENCE)


def test_kz_address_codes_are_optional_as_in_java() -> None:
    """Validation checks sp and pc for Latin letters only; neither one is required."""
    Profile().validate(_contact())
    update = ContactUpdate(
        "ivan1",
        postal_info=(PostalInfo(type="int", name="Ivan Petrov", city="Almaty", country="KZ"),),
    )
    Profile().validate(update)


def test_account_info_requires_a_profile_as_in_java() -> None:
    """Java AccountInfo and its Builder reject a missing profile (requireNonNull)."""
    with pytest.raises(TypeError, match="profile"):
        AccountInfo()  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="^profile$"):
        AccountInfo(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="profile"):
        AccountInfo.all()  # type: ignore[call-arg]
    everything = AccountInfo.all(Profile())
    assert everything.profile == Profile()
    assert everything.ordered_items == tuple(AccountItem)
    assert Profile().account_info() == AccountInfo(Profile())
    assert Profile().account_info().profile.version == "v1"


def test_transliterate_follows_both_java_overloads() -> None:
    """Java transliterate(text) detects the table and rejects null; (text, null) is Russian."""
    kazakh = "Қазақ"
    assert tr.detect(kazakh) is tr.Language.KK
    assert tr.transliterate(kazakh) == tr.transliterate(kazakh, tr.Language.KK)
    assert tr.transliterate(kazakh, None) == tr.transliterate(kazakh, tr.Language.RU)
    assert tr.transliterate(kazakh, None) != tr.transliterate(kazakh)
    assert tr.transliterate("") == ""
    assert tr.transliterate(None, None) == ""
    with pytest.raises(TypeError, match="^text$"):
        tr.transliterate(None)


# ----------------------------------------------------------- transliteration letter test


@pytest.mark.parametrize(
    ("text", "latin", "cyrillic"),
    [
        ("abc\U0001e030", False, True),
        ("\U0001e030", False, True),
        ("Ᲊ", False, True),
        ("ᲊ", False, True),
        ("AꟋ", True, False),
        ("xꟜ", True, False),
        ("\U0001df25", True, False),
        ("\U00010d4a", False, False),
        ("a\U00010d4a", False, False),
        ("ж", False, True),
        ("1- ", True, False),
        ("Zhanna, ул. Абая", False, True),
    ],
)
def test_letter_test_follows_java_25(text: str, latin: bool, cyrillic: bool) -> None:
    assert tr.is_latin(text) is latin
    assert tr.contains_cyrillic(text) is cyrillic


# --------------------------------------------------------------- account amounts and periods


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("١٢", Decimal(12)),
        ("１２", Decimal(12)),
        ("١.٥", Decimal("1.5")),
        ("1e٥", Decimal("1E+5")),
        (" 00012.50 ", Decimal("12.50")),
        (".5", Decimal("0.5")),
        ("5.", Decimal(5)),
        ("1E0000000000000000000005", Decimal("1E+5")),
        ("1E20", Decimal("1E+20")),
        ("1E-20", Decimal("1E-20")),
        ("1" * 34, Decimal("1" * 34)),
        ("1E+" + "0" * 36 + "5", Decimal("1E+5")),
    ],
)
def test_account_amount_follows_big_decimal(text: str, expected: Decimal) -> None:
    amount = wire._amount(text)
    assert amount == expected
    assert str(amount) == str(expected)


@pytest.mark.parametrize(
    "text",
    [
        "1E-2147483648",
        "1E2147483648",
        "1.5E-2147483647",
        "1E-2147483647",
        "1234567890.123E-2147483640",
        "1E-2147483649",
        "1E-0000000000000000000002147483648",
        "1E99999999999",
        "1E" + "9" * 5000,
        "1E21",
        "1E-21",
        "1" * 35,
        "1E+" + "0" * 37 + "5",
        "1_0",
        "0x10",
        "Infinity",
        "NaN",
        "-",
        "1e",
    ],
)
def test_account_amount_refuses_what_big_decimal_refuses(text: str) -> None:
    with pytest.raises(DecodeError, match="^Invalid account amount"):
        wire._amount(text)


def test_account_amount_length_counts_utf16_units() -> None:
    # Each mathematical digit is one code point but two UTF-16 units (Java String.length()).
    fits = "\U0001d7cf" * 20
    assert wire._amount(fits) == Decimal("1" * 20)
    with pytest.raises(DecodeError, match="^Invalid account amount: 41 characters$"):
        wire._amount(fits + "1")


def test_account_period_follows_integer_value_of() -> None:
    assert wire._period("١٢") == 12
    assert wire._period("１２") == 12
    assert wire._period("+5") == 5
    assert wire._period("007") == 7
    assert wire._period("-2147483648") == -(2**31)
    assert wire._period("0" * 5000 + "7") == 7
    for text in ("2147483648", "1_0", "+-1", "1" * 5000):
        with pytest.raises(DecodeError, match="^Invalid period "):
            wire._period(text)


# ------------------------------------------------------------------------ small Java shapes


def test_digital_signature_text_matches_java_to_string() -> None:
    cms = bytes([0x30, 0x0E]) + bytes(range(14))
    signature = DigitalSignature(
        ActionType.REGISTRANT_IDENTITY_VERIFICATION,
        DocSpec.REGISTRANT_IDENTITY_CONFIRMATION_V1,
        SignerRole.REGISTRAR,
        base64.b64encode(cms).decode("ascii"),
    )
    digest = hashlib.sha256(signature.base64_cms.encode("ascii")).hexdigest()
    assert str(signature) == (
        "DigitalSignature[actionType=REGISTRANT-IDENTITY-VERIFICATION, "
        "docSpecAlg=DOC-SPEC-REGISTRANT-IDENTITY-CONFIRMATION-V1, signerRole=REGISTRAR, "
        f"sha256={digest}]"
    )
    assert signature.base64_cms not in repr(signature)


def test_client_state_alias() -> None:
    assert EppClient.State is SessionState
    assert EppClient.State.CLOSED is SessionState.CLOSED
