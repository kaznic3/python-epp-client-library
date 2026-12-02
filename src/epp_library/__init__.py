"""EPP client library for the .KZ registry (KazNIC).

Synchronous RFC 5730-5734 client with secDNS-1.1 (RFC 5910), RGP (RFC 3915), the KazNIC 2026
profile (contact-ext, kz-law-ext, srvloc, account) and an RDAP client (:mod:`kaznic_epp.rdap`).

A session in brief::

    import os

    from kaznic_epp import DomainCheck, EppClientConfig, ProfilePreference, open_session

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

from kaznic_epp.client import EppClient, SessionState
from kaznic_epp.commands import (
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
from kaznic_epp.config import EppClientConfig, EppConfigFile, TlsConfig, load_config
from kaznic_epp.errors import (
    DecodeError,
    EppError,
    ProfileSelectionError,
    SessionStateError,
    TransportError,
    UnsupportedCommandError,
)
from kaznic_epp.kaznic import (
    AccountInfo,
    AccountInfoResult,
    AccountItem,
    DigitalSignature,
    DomainChange,
    DomainDeletion,
    KaznicProfile,
    LockedDomain,
    RegistrantIdentityDocument,
    RegistrationPurpose,
    RegistryNotice,
    ServerLocation,
)
from kaznic_epp.profile import (
    EppGreeting,
    EppProfile,
    ProfileId,
    ProfilePreference,
    ProfileRegistry,
)
from kaznic_epp.responses import (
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
from kaznic_epp.results import (
    EppExtendedError,
    EppMessageQueue,
    EppPreparedRequest,
    EppReply,
    EppResult,
    EppWireExchange,
    EppWireGreeting,
)
from kaznic_epp.session import EppSessionFactory, open_session
from kaznic_epp.standard import StandardProfile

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
    "KaznicProfile",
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
