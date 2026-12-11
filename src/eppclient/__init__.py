"""EPP client library for the .KZ registry.

Synchronous RFC 5730-5734 EPP client with secDNS-1.1 (RFC 5910), RGP (RFC 3915), the .KZ registry
2026 profile (contact-ext, kz-law-ext, srvloc, account).

A session in brief::

    import os

    from eppclient import DomainCheck, EppClientConfig, open_session
    from eppclient.profile.v1 import Profile

    config = EppClientConfig(
        host=os.environ["EPP_HOST"],
        login=os.environ["EPP_LOGIN"],
        password=os.environ["EPP_PASSWORD"],
        profile=Profile(),
    )
    with open_session(config) as client:
        client.login()
        reply = client.execute(DomainCheck(["example.kz"]))
        client.logout()

Typed commands are immutable values validated on construction (``ValueError``); a refusal by the
registry is returned as data in :class:`EppReply`; transport failures raise
:class:`TransportError` and undecodable replies :class:`DecodeError`.
"""

from eppclient._compat import format_instant, parse_instant, parse_local_date
from eppclient.client import EppClient, SessionState
from eppclient.command import (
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
from eppclient.config import EppClientConfig, EppConfigFile, TlsConfig, load_config
from eppclient.errors import (
    DecodeError,
    EppError,
    ProfileSelectionError,
    SessionStateError,
    TransportError,
    UnsupportedCommandError,
)
from eppclient.profile import (
    EppGreeting,
    Profile,
    ProfileRegistry,
)
from eppclient.profile.v1 import (
    AccountInfo,
    AccountInfoResult,
    AccountItem,
    DigitalSignature,
    DomainChange,
    DomainDeletion,
    LockedDomain,
    RegistrantIdentityDocument,
    RegistrationPurpose,
    RegistryNotice,
    ServerLocation,
)
from eppclient.response import (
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
from eppclient.results import (
    EppExtendedError,
    EppMessageQueue,
    EppPreparedRequest,
    EppReply,
    EppResult,
    EppWireExchange,
    EppWireGreeting,
)
from eppclient.session import EppSessionFactory, open_session
from eppclient.standard import StandardProfile

__version__ = "1.0.0"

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
    "KeyData",
    "LockedDomain",
    "PendingActionResult",
    "Poll",
    "PollResult",
    "PostalInfo",
    "Profile",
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
    "format_instant",
    "load_config",
    "open_session",
    "parse_instant",
    "parse_local_date",
]
