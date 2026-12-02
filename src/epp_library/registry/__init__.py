"""KazNIC profile ``kaznic:2026`` (label ``v1``): registry extensions, rules and tools.

* :class:`KaznicProfile` and :class:`KaznicCodec` - the profile selected with ``server.profile=v1``;
* command extensions: :class:`RegistrationPurpose`, :class:`ServerLocation`,
  :class:`DigitalSignature` (and :class:`~kaznic_epp.commands.ResidenceDetails` from the core);
* the ``account:info`` command (:class:`AccountInfo`) and its :class:`AccountInfoResult`;
* registry poll notices: :class:`DomainChange` and :class:`DomainDeletion`;
* tools: transliteration (:class:`Transliterator`), the document a registrant signs
  (:class:`RegistrantIdentityDocument`), detached CMS signatures (:class:`DetachedSignature`),
  identifier formats (:class:`IdentifierFormats`) and the registry rules (:class:`KaznicValidation`,
  :class:`KaznicDelegation`).
"""

from kaznic_epp.kaznic.account import AccountInfo, AccountInfoResult, AccountItem, LockedDomain
from kaznic_epp.kaznic.codec import KaznicCodec
from kaznic_epp.kaznic.delegation import KaznicDelegation
from kaznic_epp.kaznic.extensions import RegistrationPurpose, ServerLocation
from kaznic_epp.kaznic.identifiers import IdentifierFormats
from kaznic_epp.kaznic.identity_document import RegistrantIdentityDocument
from kaznic_epp.kaznic.poll import DomainChange, DomainDeletion, RegistryNotice, Status
from kaznic_epp.kaznic.profile import KAZNIC_PROFILE_ID, KaznicProfile
from kaznic_epp.kaznic.signature import (
    ActionType,
    DetachedSignature,
    DigitalSignature,
    DocSpec,
    SignerRole,
)
from kaznic_epp.kaznic.transliterate import Language, Transliterator
from kaznic_epp.kaznic.validation import KaznicValidation

__all__ = [
    "KAZNIC_PROFILE_ID",
    "AccountInfo",
    "AccountInfoResult",
    "AccountItem",
    "ActionType",
    "DetachedSignature",
    "DigitalSignature",
    "DocSpec",
    "DomainChange",
    "DomainDeletion",
    "IdentifierFormats",
    "KaznicCodec",
    "KaznicDelegation",
    "KaznicProfile",
    "KaznicValidation",
    "Language",
    "LockedDomain",
    "RegistrantIdentityDocument",
    "RegistrationPurpose",
    "RegistryNotice",
    "ServerLocation",
    "SignerRole",
    "Status",
    "Transliterator",
]
