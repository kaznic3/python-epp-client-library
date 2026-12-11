"""Typed, immutable, profile-independent EPP commands (Java package ``command``).

Every command is a frozen dataclass subclassing :class:`EppCommand`; extensions subclass
:class:`CommandExtension`. Validation and normalisation happen on construction and raise
:class:`ValueError` (:class:`TypeError` for values of the wrong type).
"""

from eppclient.command.base import CommandExtension, EppCommand
from eppclient.command.contact import (
    ContactCheck,
    ContactCreate,
    ContactDelete,
    ContactInfo,
    ContactTransfer,
    ContactUpdate,
)
from eppclient.command.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainInfoHosts,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from eppclient.command.host import (
    HostCheck,
    HostCreate,
    HostDelete,
    HostInfo,
    HostUpdate,
)
from eppclient.command.poll import Poll
from eppclient.command.rgp import RgpOperation, RgpReport, RgpRestore
from eppclient.command.rules import ContactRules
from eppclient.command.secdns import DsData, KeyData, SecDnsCreate, SecDnsUpdate
from eppclient.command.statuses import StatusCodes
from eppclient.command.values import (
    ContactReference,
    Disclose,
    DiscloseField,
    DomainHostAttribute,
    HostAddress,
    PostalInfo,
    ResidenceDetails,
    TransferAction,
)
from eppclient.dnssec import DnssecRules, DnssecTools
from eppclient.idn import DomainNames

__all__ = [
    "CommandExtension",
    "ContactCheck",
    "ContactCreate",
    "ContactDelete",
    "ContactInfo",
    "ContactReference",
    "ContactRules",
    "ContactTransfer",
    "ContactUpdate",
    "Disclose",
    "DiscloseField",
    "DnssecRules",
    "DnssecTools",
    "DomainCheck",
    "DomainCreate",
    "DomainDelete",
    "DomainHostAttribute",
    "DomainInfo",
    "DomainInfoHosts",
    "DomainNames",
    "DomainRenew",
    "DomainTransfer",
    "DomainUpdate",
    "DsData",
    "EppCommand",
    "HostAddress",
    "HostCheck",
    "HostCreate",
    "HostDelete",
    "HostInfo",
    "HostUpdate",
    "KeyData",
    "Poll",
    "PostalInfo",
    "ResidenceDetails",
    "RgpOperation",
    "RgpReport",
    "RgpRestore",
    "SecDnsCreate",
    "SecDnsUpdate",
    "StatusCodes",
    "TransferAction",
]
