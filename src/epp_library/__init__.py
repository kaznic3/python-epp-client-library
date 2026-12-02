"""EPP client library for the .KZ registry.

Synchronous RFC 5730-5734 client with secDNS-1.1 (RFC 5910), RGP (RFC 3915), the registry 2026
profile (contact-ext, kz-law-ext, srvloc, account) and an RDAP client (:mod:`epp_library.rdap`).

A session in brief::

    import os

    from epp_library import DomainCheck, EppClientConfig, ProfilePreference, open_session

    config = EppClientConfig(
        host=os.environ["EPP_HOST"],
        login=os.environ["EPP_LOGIN"],
        password=os.environ["EPP_PASSWORD"],
        profile=ProfilePreference.parse("v1"),
    )
    with open_session(config) as client:
        client.login()
        reply = client.execute(DomainCheck(["example.kz"]))
        client.logout()

Typed commands are immutable values validated on construction (``ValueError``); a refusal by the
registry is returned as data in :class:`EppReply`; transport failures raise
:class:`TransportError` and undecodable replies :class:`DecodeError`.
"""

from epp_library.client import EppClient, SessionState
from epp_library.commands import (
    CommandExtension,
    ContactCheck,
    ContactCreate,
    ContactDelete,
    ContactInfo,
    ContactReference,
    ContactTransfer,
    ContactUpdate,
    Disclose,
    DiscloseField,
    DnssecTools,
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainHostAttribute,
    DomainInfo,
    DomainInfoHosts,
    DomainNames,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
    DsData,
    EppCommand,
    HostAddress,
    HostCheck,
    HostCreate,
    HostDelete,
    HostInfo,
    HostUpdate,
    KeyData,
    Poll,
    PostalInfo,
    ResidenceDetails,
    RgpOperation,
    RgpReport,
    RgpRestore,
    SecDnsCreate,
    SecDnsUpdate,
    StatusCodes,
    TransferAction,
)
from epp_library.config import EppClientConfig, EppConfigFile, TlsConfig, load_config
from epp_library.errors import (
    DecodeError,
    EppError,
    ProfileSelectionError,
    SessionStateError,
    TransportError,
    UnsupportedCommandError,
)
from epp_library.registry import (
    AccountInfo,
    AccountInfoResult,
    AccountItem,
    DigitalSignature,
    DomainChange,
    DomainDeletion,
    RegistryProfile,
    LockedDomain,
    RegistrantIdentityDocument,
    RegistrationPurpose,
    RegistryNotice,
    ServerLocation,
)
from epp_library.profile import (
    EppGreeting,
    EppProfile,
    ProfileId,
    ProfilePreference,
    ProfileRegistry,
)
from epp_library.responses import (
    Availability,
    CheckResult,
    ContactCreateResult,
    ContactInfoResult,
    CreatedResult,
    DomainInfoResult,
    DomainRenewResult,
    EmptyResult,
    HostInfoResult,
    PendingActionResult,
    PollResult,
    TransferResult,
)
from epp_library.results import (
    EppExtendedError,
    EppMessageQueue,
    EppPreparedRequest,
    EppReply,
    EppResult,
    EppWireExchange,
    EppWireGreeting,
)
from epp_library.session import EppSessionFactory, open_session
from epp_library.standard import StandardProfile

__version__ = "0.1.0"

__all__ = [
    "AccountInfo",
    "AccountInfoResult",
    "AccountItem",
    "Availability",
    "CheckResult",
    "CommandExtension",
    "ContactCheck",
    "ContactCreate",
    "ContactCreateResult",
    "ContactDelete",
    "ContactInfo",
    "ContactInfoResult",
    "ContactReference",
    "ContactTransfer",
    "ContactUpdate",
    "CreatedResult",
    "DecodeError",
    "DigitalSignature",
    "Disclose",
    "DiscloseField",
    "DnssecTools",
    "DomainChange",
    "DomainCheck",
    "DomainCreate",
    "DomainDelete",
    "DomainDeletion",
    "DomainHostAttribute",
    "DomainInfo",
    "DomainInfoHosts",
    "DomainInfoResult",
    "DomainNames",
    "DomainRenew",
    "DomainRenewResult",
    "DomainTransfer",
    "DomainUpdate",
    "DsData",
    "EmptyResult",
    "EppClient",
    "EppClientConfig",
    "EppCommand",
    "EppConfigFile",
    "EppError",
    "EppExtendedError",
    "EppGreeting",
    "EppMessageQueue",
    "EppPreparedRequest",
    "EppProfile",
    "EppReply",
    "EppResult",
    "EppSessionFactory",
    "EppWireExchange",
    "EppWireGreeting",
    "HostAddress",
    "HostCheck",
    "HostCreate",
    "HostDelete",
    "HostInfo",
    "HostInfoResult",
    "HostUpdate",
    "RegistryProfile",
    "KeyData",
    "LockedDomain",
    "PendingActionResult",
    "Poll",
    "PollResult",
    "PostalInfo",
    "ProfileId",
    "ProfilePreference",
    "ProfileRegistry",
    "ProfileSelectionError",
    "RegistrantIdentityDocument",
    "RegistrationPurpose",
    "RegistryNotice",
    "ResidenceDetails",
    "RgpOperation",
    "RgpReport",
    "RgpRestore",
    "SecDnsCreate",
    "SecDnsUpdate",
    "ServerLocation",
    "SessionState",
    "SessionStateError",
    "StandardProfile",
    "StatusCodes",
    "TlsConfig",
    "TransferAction",
    "TransferResult",
    "TransportError",
    "UnsupportedCommandError",
    "__version__",
    "load_config",
    "open_session",
]
