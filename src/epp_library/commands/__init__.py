"""Typed, immutable, profile-independent EPP commands (Java package ``command``).

Every command is a frozen dataclass subclassing :class:`EppCommand`; extensions subclass
:class:`CommandExtension`. Validation and normalisation happen on construction and raise
:class:`ValueError` (:class:`TypeError` for values of the wrong type).
"""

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
    DomainInfoHosts,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from epp_library.commands.host import HostCheck, HostCreate, HostDelete, HostInfo, HostUpdate
from epp_library.commands.poll import Poll
from epp_library.commands.rgp import RgpOperation, RgpReport, RgpRestore
from epp_library.commands.rules import ContactRules
from epp_library.commands.secdns import DsData, KeyData, SecDnsCreate, SecDnsUpdate
from epp_library.commands.statuses import StatusCodes
from epp_library.commands.values import (
    ContactReference,
    Disclose,
    DiscloseField,
    DomainHostAttribute,
    HostAddress,
    PostalInfo,
    ResidenceDetails,
    TransferAction,
)
from epp_library.dnssec import DnssecRules, DnssecTools
from epp_library.idn import DomainNames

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
