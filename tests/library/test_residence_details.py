"""Port of ResidenceDetailsTest: the registrant identifier stays out of diagnostic text."""

from __future__ import annotations

from eppclient.command import ResidenceDetails
from eppclient.response import ContactInfoResult
from eppclient.results import EppReply, EppResult

IDENTIFIER = "880101300123"


def test_to_string_masks_the_identifier() -> None:
    """ResidenceDetailsTest.toStringMasksTheIdentifier"""
    residence = ResidenceDetails("kz", "iin", IDENTIFIER)

    assert (
        repr(residence)
        == "ResidenceDetails(country='KZ', external_id_type='IIN', external_id_value=***)"
    )
    assert residence.external_id_value == IDENTIFIER


def test_logged_contact_info_reply_does_not_reveal_the_identifier() -> None:
    """ResidenceDetailsTest.loggedContactInfoReplyDoesNotRevealTheIdentifier"""
    info = ContactInfoResult(
        "contact-1",
        "C1-KZ",
        "Test Registrant",
        "",
        ("Street 1",),
        "Almaty",
        "",
        "050000",
        "KZ",
        "+7.7001234567",
        "",
        "registrant@example.kz",
        ResidenceDetails("KZ", "IIN", IDENTIFIER),
    )
    reply = EppReply(EppResult(1000, "Command completed successfully"), info, "")

    text = str(reply)

    assert IDENTIFIER not in text, text
    assert "external_id_value=***" in text, text
