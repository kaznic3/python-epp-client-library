""".KZ registry profile ``v1`` (documentation release 2026): registry extensions, rules and tools.

* :class:`Profile` and :class:`Codec` - the profile selected with ``server.profile=v1``;
* command extensions: :class:`RegistrationPurpose`, :class:`ServerLocation`,
  :class:`DigitalSignature` (and :class:`~eppclient.command.ResidenceDetails` from the
  core);
* the ``account:info`` command (:class:`AccountInfo`) and its :class:`AccountInfoResult`;
* registry poll notices: :class:`DomainChange` and :class:`DomainDeletion`;
* tools: transliteration (:class:`Transliterator`), the document a registrant signs
  (:class:`RegistrantIdentityDocument`), detached CMS signatures (:class:`DetachedSignature`),
  identifier formats (:class:`IdentifierFormats`) and the registry rules (:class:`Validation`,
  :class:`Delegation`).
"""

from eppclient.profile.v1.account import (
    AccountInfo,
    AccountInfoResult,
    AccountItem,
    LockedDomain,
)
from eppclient.profile.v1.codec import Codec
from eppclient.profile.v1.delegation import Delegation
from eppclient.profile.v1.extensions import RegistrationPurpose, ServerLocation
from eppclient.profile.v1.identifiers import IdentifierFormats
from eppclient.profile.v1.identity_document import RegistrantIdentityDocument
from eppclient.profile.v1.poll import (
    DomainChange,
    DomainDeletion,
    RegistryNotice,
    Status,
)
from eppclient.profile.v1.profile import Profile
from eppclient.profile.v1.signature import (
    ActionType,
    DetachedSignature,
    DigitalSignature,
    DocSpec,
    SignerRole,
)
from eppclient.profile.v1.transliterate import Language, Transliterator
from eppclient.profile.v1.validation import Validation

__all__ = [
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
    "Codec",
    "Delegation",
    "Profile",
    "Validation",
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
