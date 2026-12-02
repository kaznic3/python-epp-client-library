"""Typed, immutable, profile-independent EPP commands (Java package ``command``).

Every command is a frozen dataclass subclassing :class:`EppCommand`; extensions subclass
:class:`CommandExtension`. Validation and normalisation happen on construction and raise
:class:`ValueError` (:class:`TypeError` for values of the wrong type).
"""

from kaznic_epp.commands.base import CommandExtension, EppCommand
from kaznic_epp.commands.contact import (
    ContactCheck,
    ContactCreate,
    ContactDelete,
    ContactInfo,
    ContactTransfer,
    ContactUpdate,
)
from kaznic_epp.commands.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainInfoHosts,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from kaznic_epp.commands.host import HostCheck, HostCreate, HostDelete, HostInfo, HostUpdate
from kaznic_epp.commands.poll import Poll
from kaznic_epp.commands.rgp import RgpOperation, RgpReport, RgpRestore
from kaznic_epp.commands.rules import ContactRules
from kaznic_epp.commands.secdns import DsData, KeyData, SecDnsCreate, SecDnsUpdate
from kaznic_epp.commands.statuses import StatusCodes
from kaznic_epp.commands.values import (
    ContactReference,
    Disclose,
    DiscloseField,
    DomainHostAttribute,
    HostAddress,
    PostalInfo,
    ResidenceDetails,
    TransferAction,
)
from kaznic_epp.dnssec import DnssecRules, DnssecTools
from kaznic_epp.idn import DomainNames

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
