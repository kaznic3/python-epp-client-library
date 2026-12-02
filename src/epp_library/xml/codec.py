"""Common EPP codec for contact, domain, host and poll commands (Java ``AbstractEppCodec``).

:class:`BaseCodec` encodes RFC 5730-5733 commands with the standard secDNS (RFC 5910) and RGP
(RFC 3915) extensions and decodes their replies strictly. Profiles contribute registry
extensions, registry-only commands and namespace aliases by overriding the hooks (Java protected
methods in snake_case):

=============================== ==============================================================
``contact_identifiers_ignore_case`` contact handles compared without regard to case
``declared_prefixes``           ordered root namespace declarations of outgoing documents
``create_extension``            extension element for ``contact:create`` (residence details)
``profile_extensions``          extension elements for the non-standard command extensions
``marshal_custom``              encodes a registry-only command into ``<command>``
``bind_value``                  binds a profile type in ``<resData>``/``<extension>``
``residence_details``           residence details of a ``contact:info`` reply
``legal_info``                  legal data of a ``domain:info`` reply
``domain_info_extensions``      further typed ``domain:info`` extension data
``read_custom``                 typed data of a registry-only command reply
``poll_data``                   typed payload of a poll message
``namespace_aliases``           canonical namespace -> server alias namespaces
=============================== ==============================================================

Failures: an unsupported command or an extension the server does not advertise or the profile
cannot encode raises :class:`~epp_library.errors.UnsupportedCommandError` at marshal time; a
standard extension attached to the wrong command raises ``ValueError``. Every decoding failure
raises :class:`~epp_library.errors.DecodeError` (Java ``EppClientException``); an unexpected
exception while reading typed data becomes ``DecodeError("Cannot decode <operation> response")``.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, TypeVar

from lxml import etree

from epp_library._compat import java_trim
from epp_library.commands.base import CommandExtension, EppCommand
from epp_library.commands.contact import (
    ContactCheck,
    ContactCreate,
    ContactDelete,
    ContactInfo,
    ContactTransfer,
    ContactUpdate,
)
from epp_library.commands.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from epp_library.commands.host import HostCheck, HostCreate, HostDelete, HostInfo, HostUpdate
from epp_library.commands.poll import Poll
from epp_library.commands.rgp import RgpRestore
from epp_library.commands.secdns import SecDnsCreate, SecDnsUpdate
from epp_library.commands.values import ResidenceDetails
from epp_library.errors import DecodeError, UnsupportedCommandError
from epp_library.profile import EppGreeting, ProfileId
from epp_library.responses import (
    CreatedResult,
    DomainInfoResult,
    DomainRenewResult,
    EmptyResult,
    PendingActionResult,
    PollResult,
)
from epp_library.results import EppReply
from epp_library.xml import decode, encode
from epp_library.xml.decode import WireContainer, WireResponse
from epp_library.xml.names import EPP_NS, RGP_NS, SECDNS_NS
from epp_library.xml.redact import redact

__all__ = ["BaseCodec"]

T = TypeVar("T")


class BaseCodec:
    """Java ``AbstractEppCodec``: shared marshal/unmarshal with overridable profile hooks."""

    def __init__(self, profile_id: ProfileId) -> None:
        if profile_id is None:
            raise TypeError("profile_id")
        self._profile_id = profile_id

    @property
    def profile_id(self) -> ProfileId:
        """Profile whose commands this codec encodes."""
        return self._profile_id

    # ------------------------------------------------------------------------------- hooks

    def contact_identifiers_ignore_case(self) -> bool:
        """Whether this registry compares contact handles without regard to case."""
        return False

    def declared_prefixes(self) -> encode.Declarations:
        """Root namespace declarations of outgoing documents, in JAXB order.

        The default is the core binding (default EPP, secDNS, domain, contact, host, rgp).
        """
        return encode.STANDARD_DECLARATIONS

    def create_extension(self, command: ContactCreate) -> etree._Element | None:
        """Profile-specific ``contact:create`` extension element, or ``None``."""
        return None

    def residence_details(self, extension_values: Sequence[object]) -> ResidenceDetails | None:
        """Residence details from the ``contact:info`` extension values, or ``None``."""
        return None

    def legal_info(self, extension_values: Sequence[object]) -> DomainInfoResult.LegalInfo | None:
        """Registry legal data of a ``domain:info`` reply; ``None`` without such an extension."""
        return None

    def domain_info_extensions(self, extension_values: Sequence[object]) -> Sequence[object]:
        """Further typed ``domain:info`` data exposed by ``DomainInfoResult.extension``."""
        return ()

    def profile_extensions(
        self,
        command: EppCommand[Any],
        extensions: Sequence[CommandExtension],
        greeting: EppGreeting,
    ) -> list[etree._Element]:
        """Extension elements for values the core did not consume (secDNS and RGP are done).

        Values the profile does not know must be rejected; the default rejects everything with
        :class:`UnsupportedCommandError`.
        """
        if extensions:
            raise UnsupportedCommandError(
                f"Profile {self._profile_id} cannot encode {type(extensions[0]).__name__} "
                f"for {command.operation}"
            )
        return []

    def marshal_custom(
        self, command: EppCommand[Any], target: etree._Element, greeting: EppGreeting
    ) -> bool:
        """Appends a registry-only command's operation element to the EPP ``<command>``.

        ``target`` is still empty; extension and ``clTRID`` are appended afterwards (an
        ``<extension>`` added here is reused). Returns ``False`` for unknown commands.
        """
        return False

    def bind_value(self, element: etree._Element) -> object | None:
        """Typed wire value of a ``resData``/``extension`` child the core does not bind.

        ``None`` keeps the lxml element. Raise :class:`DecodeError` to reject the whole reply,
        as a failed JAXB conversion does.
        """
        return None

    def read_custom(self, response: WireResponse, command: EppCommand[Any], code: int) -> object:
        """Typed data of a successful registry-only command reply."""
        raise DecodeError(f"Unsupported response for {_java_name(command)}")

    def poll_data(self, response: WireResponse) -> object | None:
        """Typed payload of a poll message; profiles add registry notices and call super.

        A failure here only drops the payload: the message ID and raw object XML stay usable.
        """
        if response.res_data is None:
            return None
        domain_transfer = self.value(response.res_data, decode.DomainTransferData)
        if domain_transfer is not None:
            return decode.transfer(domain_transfer)
        contact_transfer = self.value(response.res_data, decode.ContactTransferData)
        if contact_transfer is not None:
            return decode.transfer(contact_transfer)
        domain_pending = self.value(response.res_data, decode.DomainPanData)
        if domain_pending is not None and domain_pending.present:
            return _pending_action(
                domain_pending.name,
                domain_pending.result,
                domain_pending.transaction,
                domain_pending.date,
            )
        contact_pending = self.value(response.res_data, decode.ContactPanData)
        if contact_pending is not None and contact_pending.present:
            return _pending_action(
                contact_pending.id,
                contact_pending.result,
                contact_pending.transaction,
                contact_pending.date,
            )
        renewed = self.value(response.res_data, decode.DomainRenewData)
        if renewed is not None and renewed.name is not None:
            return DomainRenewResult(
                java_trim(renewed.name), decode.lenient_instant(renewed.expires_at)
            )
        return None

    def namespace_aliases(self) -> Mapping[str, Sequence[str]]:
        """Canonical namespace -> accepted server aliases, in preference order."""
        return {}

    # --------------------------------------------------------------------- hook helpers

    @staticmethod
    def value(container: WireContainer | None, kind: type[T]) -> T | None:
        """First value of a type in ``resData``/``extension``, or ``None``."""
        return decode.value(container, kind)

    @staticmethod
    def required_data(response: WireResponse, kind: type[T], java_name: str | None = None) -> T:
        """Required typed ``resData`` value (``Successful response has no ...``)."""
        return decode.required_data(response, kind, java_name)

    @staticmethod
    def require_advertised(
        greeting: EppGreeting, accepted_uris: Sequence[str], extension: str
    ) -> None:
        """Fails early when the server advertises none of the accepted extension URIs."""
        if not any(uri in greeting.extension_uris for uri in accepted_uris):
            raise UnsupportedCommandError(
                f"Server does not advertise the {extension} extension "
                f"({' or '.join(accepted_uris)})"
            )

    @staticmethod
    def instant(raw: str | None) -> datetime | None:
        """Optional timestamp; :class:`DecodeError` when malformed."""
        return decode.instant(raw)

    @staticmethod
    def optional_instant(raw: str | None) -> datetime | None:
        """Informative timestamp: ``None`` when blank or malformed."""
        return decode.lenient_instant(raw)

    @staticmethod
    def text(raw: str | None) -> str:
        """``None`` -> ``""``."""
        return decode.text(raw)

    # ----------------------------------------------------------------------------- marshal

    def marshal(self, command: Any, greeting: EppGreeting) -> str:
        """Encodes a command with a fresh ``epp-<uuid>`` clTRID."""
        root = etree.Element(encode.epp("epp"))
        target = etree.SubElement(root, encode.epp("command"))
        if not encode.encode_standard(command, target) and not self.marshal_custom(
            command, target, greeting
        ):
            raise UnsupportedCommandError(f"Unsupported command {_java_name(command)}")
        extensions: list[etree._Element] = []
        if isinstance(command, ContactCreate):
            residence = self.create_extension(command)
            if residence is not None:
                extensions.append(residence)
            extensions.extend(self._extension_elements(command, command.extensions, greeting))
        elif isinstance(command, ContactUpdate | DomainCreate | DomainUpdate):
            extensions.extend(self._extension_elements(command, command.extensions, greeting))
        if extensions:
            block = next(
                (
                    item
                    for item in target
                    if isinstance(item.tag, str) and item.tag == encode.epp("extension")
                ),
                None,
            )
            if block is None:
                block = etree.SubElement(target, encode.epp("extension"))
            block.extend(extensions)
        encode.add(target, EPP_NS, "clTRID", f"epp-{uuid.uuid4()}")
        return encode.serialize(root, self.declared_prefixes(), self._outbound_aliases(greeting))

    def _extension_elements(
        self,
        command: EppCommand[Any],
        values: Sequence[CommandExtension],
        greeting: EppGreeting,
    ) -> list[etree._Element]:
        elements: list[etree._Element] = []
        remaining: list[CommandExtension] = []
        for item in values:
            if isinstance(item, SecDnsCreate) and isinstance(command, DomainCreate):
                self.require_advertised(greeting, [SECDNS_NS], "secDNS-1.1")
                elements.append(encode.secdns_create(item))
            elif isinstance(item, SecDnsUpdate) and isinstance(command, DomainUpdate):
                self.require_advertised(greeting, [SECDNS_NS], "secDNS-1.1")
                elements.append(encode.secdns_update(item))
            elif isinstance(item, RgpRestore) and isinstance(command, DomainUpdate):
                self.require_advertised(greeting, [RGP_NS], "rgp-1.0")
                elements.append(encode.rgp_update(item))
            elif isinstance(item, SecDnsCreate | SecDnsUpdate | RgpRestore):
                raise ValueError(f"{type(item).__name__} cannot be used with {command.operation}")
            else:
                remaining.append(item)
        elements.extend(self.profile_extensions(command, remaining, greeting))
        return elements

    def _outbound_aliases(self, greeting: EppGreeting) -> dict[str, str]:
        replacements: dict[str, str] = {}
        for canonical, aliases in self.namespace_aliases().items():
            for alias in aliases:
                if alias in greeting.extension_uris:
                    if canonical != alias:
                        replacements[canonical] = alias
                    break
        return replacements

    def _inbound_aliases(self) -> dict[str, str]:
        replacements: dict[str, str] = {}
        for canonical, aliases in self.namespace_aliases().items():
            for alias in aliases:
                if canonical != alias:
                    replacements[alias] = canonical
        return replacements

    # --------------------------------------------------------------------------- unmarshal

    def unmarshal(self, xml: str, command: Any, greeting: EppGreeting) -> EppReply[Any]:
        """Decodes the reply to ``command``; raises :class:`DecodeError`."""
        try:
            response = decode.parse_response(xml, self._inbound_aliases(), self.bind_value)
            results = decode.results(response)
            result = results[0]
            data = self._read_data(response, command, result.code, xml) if result.success else None
            return EppReply(
                result,
                data,
                redact(xml),
                tuple(results[1:]),
                decode.message_queue(response),
            )
        except DecodeError:
            raise
        except Exception as error:
            operation = getattr(command, "operation", type(command).__name__)
            raise DecodeError(f"Cannot decode {operation} response") from error

    def unmarshal_session(self, xml: str) -> EppReply[None]:
        """Decodes a session-level reply (results and queue state only)."""
        response = decode.parse_response(xml, {}, self.bind_value)
        results = decode.results(response)
        return EppReply(
            results[0],
            None,
            redact(xml),
            tuple(results[1:]),
            decode.message_queue(response),
        )

    def _read_data(self, response: WireResponse, command: Any, code: int, xml: str) -> object:
        ignore_case = self.contact_identifiers_ignore_case()
        if isinstance(command, ContactCheck):
            data = self.required_data(response, decode.ContactCheckData, "CheckData")
            return decode.check_result(
                [(item.id, item.available, item.reason) for item in data.items],
                command.ids,
                ignore_case,
                "Missing contact check identifier",
                "contact id",
            )
        if isinstance(command, DomainCheck):
            domains = self.required_data(response, decode.DomainCheckData, "CheckData")
            return decode.check_result(
                [(item.name, item.available, item.reason) for item in domains.items],
                command.names,
                True,
                "Missing domain check identifier",
                "domain name",
            )
        if isinstance(command, HostCheck):
            hosts = self.required_data(response, decode.HostCheckData, "CheckData")
            return decode.check_result(
                [(item.name, item.available, item.reason) for item in hosts.items],
                command.names,
                True,
                "Missing host check identifier",
                "host name",
            )
        if isinstance(command, ContactCreate):
            created = decode.contact_create(response)
            decode.verify_identifier(command.id, created.id, ignore_case)
            return created
        if isinstance(command, ContactInfo):
            contact = decode.contact_info(response, self.residence_details)
            decode.verify_identifier(command.id, contact.id, ignore_case)
            return contact
        if isinstance(command, DomainInfo):
            domain = decode.domain_info(response, self.legal_info, self.domain_info_extensions)
            decode.verify_identifier(command.name, domain.name, True)
            return domain
        if isinstance(command, HostInfo):
            return decode.host_info(response, command.name)
        if isinstance(command, DomainCreate):
            domain_created = self.required_data(response, decode.DomainCreateData, "CreateData")
            decode.verify_identifier(command.name, domain_created.name, True)
            return CreatedResult(
                decode.text(domain_created.name),
                decode.required_instant(domain_created.created_at, "crDate"),
                decode.instant(domain_created.expires_at),
            )
        if isinstance(command, HostCreate):
            host_created = self.required_data(response, decode.HostCreateData, "CreateData")
            decode.verify_identifier(command.name, host_created.name, True)
            return CreatedResult(
                decode.text(host_created.name),
                decode.required_instant(host_created.created_at, "crDate"),
                None,
            )
        if isinstance(command, DomainRenew):
            renewed = self.required_data(response, decode.DomainRenewData, "RenewData")
            decode.verify_identifier(command.name, renewed.name, True)
            return DomainRenewResult(
                decode.text(renewed.name), decode.required_instant(renewed.expires_at, "exDate")
            )
        if isinstance(command, DomainTransfer):
            domain_transfer = self.required_data(
                response, decode.DomainTransferData, "TransferData"
            )
            decode.verify_identifier(command.name, domain_transfer.name, True)
            return decode.transfer(domain_transfer)
        if isinstance(command, ContactTransfer):
            contact_transfer = self.required_data(
                response, decode.ContactTransferData, "TransferData"
            )
            decode.verify_identifier(command.id, contact_transfer.id, False)
            return decode.transfer(contact_transfer)
        if isinstance(command, Poll):
            return self._poll_result(response, code, xml)
        if isinstance(
            command,
            ContactDelete | DomainDelete | HostDelete | ContactUpdate | DomainUpdate | HostUpdate,
        ):
            return EmptyResult.INSTANCE
        return self.read_custom(response, command, code)

    def _poll_result(self, response: WireResponse, code: int, xml: str) -> PollResult:
        """Tolerant poll decoding: only a 1301 without a message ID is rejected."""
        queue = response.msg_q
        if queue is None:
            if code in (1300, 1000):
                return PollResult(0, "", "", None, "", None)
            raise DecodeError("Poll response has no msgQ")
        message_id = java_trim(decode.text(queue.id))
        if code == 1301 and not message_id:
            raise DecodeError("Pending poll message has no ID")
        count = 0 if queue.count is None else max(0, queue.count)
        data: object = None
        if code == 1301:
            try:
                data = self.poll_data(response)
            except Exception:
                # The payload stays readable in raw_object_xml; the message can still be acked.
                data = None
        return PollResult(
            count,
            message_id,
            decode.text(queue.msg),
            decode.lenient_instant(queue.q_date),
            decode.poll_object_xml(xml),
            data,
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._profile_id})"


def _pending_action(
    name: str | None,
    result: str | None,
    transaction: decode.PanTransaction | None,
    date: str | None,
) -> PendingActionResult:
    """RFC 5731/5733 ``panData``; ``paResult`` is an XML boolean."""
    flag = java_trim(decode.text(result))
    return PendingActionResult(
        java_trim(decode.text(name)),
        flag in ("1", "true"),
        java_trim(decode.text(None if transaction is None else transaction.cl_trid)),
        java_trim(decode.text(None if transaction is None else transaction.sv_trid)),
        decode.lenient_instant(date),
    )


def _java_name(command: object) -> str:
    kind = type(command)
    return f"{kind.__module__}.{kind.__qualname__}"
