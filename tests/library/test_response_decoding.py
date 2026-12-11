"""Port of ResponseDecodingTest: RFC 5730 responses decoded by the common codec."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from eppclient.command import DomainDelete, Poll
from eppclient.errors import EppError
from eppclient.profile import EppGreeting
from eppclient.response import EmptyResult, PendingActionResult
from eppclient.results import EppMessageQueue
from eppclient.xml import raw
from eppclient.xml.codec import BaseCodec
from eppclient.xml.names import CONTACT_NS, DOMAIN_NS

PROFILE_VERSION = "1"
GREETING = EppGreeting(
    "test", frozenset({"1.0"}), frozenset({"en"}), frozenset({DOMAIN_NS, CONTACT_NS}), frozenset()
)
POLL_REQUEST = Poll.request()


@pytest.fixture
def codec() -> BaseCodec:
    return BaseCodec(PROFILE_VERSION)


def response(children: str) -> str:
    """An EPP response envelope around the given children of ``<response>``."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><response>'
        + children
        + "<trID><clTRID>cl-1</clTRID><svTRID>sv-1</svTRID></trID></response></epp>"
    )


PENDING_MESSAGE = response(
    '<result code="1301"><msg>Command completed successfully; ack to dequeue</msg></result>'
    '<msgQ count="5" id="12345"><qDate>2026-11-01T10:00:00.0Z</qDate>'
    "<msg>Pending action completed successfully.</msg></msgQ>"
    '<resData><domain:panData xmlns:domain="urn:ietf:params:xml:ns:domain-1.0">'
    '<domain:name paResult="1">example.kz</domain:name>'
    "<domain:paTRID><clTRID>ABC-12345</clTRID><svTRID>54321-XYZ</svTRID></domain:paTRID>"
    "<domain:paDate>2026-11-01T09:59:00.0Z</domain:paDate>"
    "</domain:panData></resData>"
)


def test_poll_request_decodes_queue_state_and_pending_action_payload(codec: BaseCodec) -> None:
    """ResponseDecodingTest.pollRequestDecodesQueueStateAndPendingActionPayload"""
    reply = codec.unmarshal(PENDING_MESSAGE, POLL_REQUEST, GREETING)

    assert reply.result.code == 1301
    poll = reply.data
    assert poll.count == 5
    assert poll.message_id == "12345"
    assert poll.message == "Pending action completed successfully."
    assert poll.queued_at == datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    assert "example.kz" in poll.raw_object_xml
    pending = poll.data
    assert isinstance(pending, PendingActionResult)
    assert pending.name == "example.kz"
    assert pending.success
    assert pending.client_transaction_id == "ABC-12345"
    assert pending.server_transaction_id == "54321-XYZ"

    queue = reply.message_queue
    assert queue == EppMessageQueue(5, "12345", poll.queued_at, poll.message)
    assert queue.has_messages


def test_poll_message_without_count_or_valid_date_stays_usable(codec: BaseCodec) -> None:
    """ResponseDecodingTest.pollMessageWithoutCountOrValidDateStaysUsable"""
    xml = response(
        '<result code="1301"><msg>ack to dequeue</msg></result>'
        '<msgQ id="77"><qDate>yesterday</qDate><msg>Registry notice</msg></msgQ>'
    )

    poll = codec.unmarshal(xml, POLL_REQUEST, GREETING).data

    assert poll.count == 0
    assert poll.message_id == "77"
    assert poll.queued_at is None
    assert poll.data is None


def test_empty_queue_is_not_an_error(codec: BaseCodec) -> None:
    """ResponseDecodingTest.emptyQueueIsNotAnError"""
    xml = response('<result code="1300"><msg>No messages</msg></result>')

    reply = codec.unmarshal(xml, POLL_REQUEST, GREETING)

    assert reply.result.code == 1300
    assert reply.data.count == 0
    assert reply.data.message_id == ""
    assert reply.message_queue is None


def test_pending_message_without_id_cannot_be_acknowledged_and_is_rejected(
    codec: BaseCodec,
) -> None:
    """ResponseDecodingTest.pendingMessageWithoutIdCannotBeAcknowledgedAndIsRejected"""
    xml = response(
        '<result code="1301"><msg>ack to dequeue</msg></result>'
        '<msgQ count="1"><msg>Lost</msg></msgQ>'
    )

    with pytest.raises(EppError):
        codec.unmarshal(xml, POLL_REQUEST, GREETING)


def test_queue_state_of_any_reply_is_exposed(codec: BaseCodec) -> None:
    """ResponseDecodingTest.queueStateOfAnyReplyIsExposed"""
    delete = DomainDelete("example.kz")
    xml = response(
        '<result code="1000"><msg>Command completed successfully</msg></result>'
        '<msgQ count="2" id="900"/>'
    )

    reply = codec.unmarshal(xml, delete, GREETING)

    assert reply.is_success
    assert reply.data is EmptyResult.INSTANCE
    assert reply.message_queue == EppMessageQueue(2, "900", None, "")


def test_session_ending_reply_is_recognised(codec: BaseCodec) -> None:
    """ResponseDecodingTest.sessionEndingReplyIsRecognised"""
    xml = response('<result code="2500"><msg>Command failed; server closing</msg></result>')

    reply = codec.unmarshal_session(xml)

    assert not reply.is_success
    assert reply.ends_session


def test_undecodable_response_is_rejected_but_its_codes_and_queue_stay_readable(
    codec: BaseCodec,
) -> None:
    """ResponseDecodingTest.undecodableResponseIsRejectedButItsCodesAndQueueStayReadable"""
    # A count that is not a number fails strict conversion of the whole reply.
    xml = response(
        '<result code="1301"><msg>ack to dequeue</msg></result>'
        '<msgQ count="many" id="4242"><msg>Notice</msg></msgQ>'
    )

    with pytest.raises(EppError):
        codec.unmarshal(xml, POLL_REQUEST, GREETING)
    assert raw.result_codes(xml) == [1301]
    queue = raw.message_queue(xml)
    assert queue.count == 0
    assert queue.message_id == "4242"
    assert queue.message == "Notice"
    assert queue.has_messages


def test_invalid_result_code_is_rejected(codec: BaseCodec) -> None:
    """ResponseDecodingTest.invalidResultCodeIsRejected"""
    xml = response('<result code="999"><msg>Bogus</msg></result>')

    with pytest.raises(EppError):
        codec.unmarshal_session(xml)


@pytest.mark.parametrize(
    "xml",
    [
        "",
        "not xml",
        '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><response>',
        "<other/>",
    ],
)
def test_raw_reader_never_throws_on_garbage(xml: str) -> None:
    """ResponseDecodingTest.rawReaderNeverThrowsOnGarbage"""
    assert raw.result_codes(xml) == []
    assert raw.message_queue(xml) is None


def test_raw_reader_result_codes_accept_none() -> None:
    """ResponseDecodingTest.rawReaderNeverThrowsOnGarbage (null input)"""
    assert raw.result_codes(None) == []
