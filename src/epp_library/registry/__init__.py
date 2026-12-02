"""Registry profile ``registry:2026`` (label ``v1``): registry extensions, rules and tools.

* :class:`RegistryProfile` and :class:`RegistryCodec` - the profile selected with ``server.profile=v1``;
* command extensions: :class:`RegistrationPurpose`, :class:`ServerLocation`,
  :class:`DigitalSignature` (and :class:`~epp_library.commands.ResidenceDetails` from the core);
* the ``account:info`` command (:class:`AccountInfo`) and its :class:`AccountInfoResult`;
* registry poll notices: :class:`DomainChange` and :class:`DomainDeletion`;
* tools: transliteration (:class:`Transliterator`), the document a registrant signs
  (:class:`RegistrantIdentityDocument`), detached CMS signatures (:class:`DetachedSignature`),
  identifier formats (:class:`IdentifierFormats`) and the registry rules (:class:`RegistryValidation`,
  :class:`RegistryDelegation`).
"""

from epp_library.registry.account import AccountInfo, AccountInfoResult, AccountItem, LockedDomain
from epp_library.registry.codec import RegistryCodec
from epp_library.registry.delegation import RegistryDelegation
from epp_library.registry.extensions import RegistrationPurpose, ServerLocation
from epp_library.registry.identifiers import IdentifierFormats
from epp_library.registry.identity_document import RegistrantIdentityDocument
from epp_library.registry.poll import DomainChange, DomainDeletion, RegistryNotice, Status
from epp_library.registry.profile import REGISTRY_PROFILE_ID, RegistryProfile
from epp_library.registry.signature import (
    ActionType,
    DetachedSignature,
    DigitalSignature,
    DocSpec,
    SignerRole,
)
from epp_library.registry.transliterate import Language, Transliterator
from epp_library.registry.validation import RegistryValidation

__all__ = [
    "REGISTRY_PROFILE_ID",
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
    "RegistryCodec",
    "RegistryDelegation",
    "RegistryProfile",
    "RegistryValidation",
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
