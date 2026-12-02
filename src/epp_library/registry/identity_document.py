"""Registrant identity confirmation document (Java ``RegistrantIdentityDocument``).

Plain-text document of algorithm DOC-SPEC-REGISTRANT-IDENTITY-CONFIRMATION-V1 (registry release
01.06.2026). The registrant signs exactly these UTF-8 bytes (no BOM, LF line breaks, no line break
at the end) with a detached CAdES-T signature; the registry rebuilds the same text from the domain
and registrant data and verifies the signature against it.

The normative template is specified in section 4. The reference example in section 5 differs in
two places: the Russian title ends with "РЕГИСТРАНТА", and one blank line contains two spaces. The
implementation follows the normative template used by the server to reconstruct the text.
"""

from __future__ import annotations

import builtins
import os
from dataclasses import dataclass

from epp_library._compat import is_blank, java_trim
from epp_library.responses import ContactInfoResult, DomainInfoResult

__all__ = ["TEMPLATE", "RegistrantIdentityDocument"]

TEMPLATE = (
    "[KK] ТІРКЕУШІНІҢ ТІРКЕУ ДЕРЕКТЕРІН РАСТАУ ТУРАЛЫ ӨТІНІШ\n"
    "\n"
    "Осы өтініш арқылы мен көрсетілген домендік атаудың тіркеу деректерінің өзектілігі мен "
    "дұрыстығын Қазақстан интернет\n"
    "сегментіндегі домендік атауларды тіркеу, пайдалану және бөлу қағидаларына сәйкес толық "
    "растаймын.\n"
    "\n"
    "ОПЕРАЦИЯ ТУРАЛЫ ДЕРЕКТЕР:\n"
    "---------------------------------------------------------------------------\n"
    "* Домендік атау: {domain-name}\n"
    "* Құрылған күні: {domain-creation-time}\n"
    "* Тіркеуші (Т.А.Ә.): {registrant-name}\n"
    "* Ұйым: {registrant-org}\n"
    "* Ел: {registrant-residencedetails-country}\n"
    "* Құжат түрі: {registrant-residencedetails-externalidtype}\n"
    "* Құжат нөмірі: {registrant-residencedetails-externalidvalue}\n"
    "\n"
    "Бұл құжат Қазақстандық торап ақпарат орталығына (KazNIC) жіберуге арналған.\n"
    "\n"
    "KazNIC. Барлық құқықтар қорғалған.\n"
    "\n"
    "\n"
    "[RU] ЗАЯВЛЕНИЕ НА ПОДТВЕРЖДЕНИЕ РЕГИСТРАЦИОННЫХ ДАННЫХ\n"
    "\n"
    "Настоящим действием я в полной мере подтверждаю актуальность и достоверность "
    "регистрационных данных указанного\n"
    "доменного имени в соответствии с Правилами регистрации, пользования и распределения "
    "доменных имен в пространстве\n"
    "казахстанского сегмента Интернета.\n"
    "\n"
    "ДАННЫЕ ОПЕРАЦИИ:\n"
    "---------------------------------------------------------------------------\n"
    "* Доменное имя: {domain-name}\n"
    "* Дата создания: {domain-creation-time}\n"
    "* Регистрант (ФИО): {registrant-name}\n"
    "* Организация: {registrant-org}\n"
    "* Страна: {registrant-residencedetails-country}\n"
    "* Тип документа: {registrant-residencedetails-externalidtype}\n"
    "* Номер документа: {registrant-residencedetails-externalidvalue}\n"
    "\n"
    "Данный документ предназначен для отправки в Казахстанский центр сетевой информации "
    "(KazNIC).\n"
    "\n"
    "KazNIC. Все права защищены."
)
"""Normative template (section 4); placeholders are filled in declaration order."""


def _required(value: str | None, name: str) -> str:
    if value is None or is_blank(value):
        raise ValueError(f"{name} is required")
    return java_trim(value)


@dataclass(frozen=True, slots=True)
class RegistrantIdentityDocument:
    """The document to be signed by the registrant.

    Required values are trimmed; the domain is lower-cased, country and identifier type are
    upper-cased. Name and organisation are kept as given (``None`` becomes ``""``), but at least
    one of them must not be blank.

    :param domain_name: domain name, lower-cased
    :param domain_creation_time: domain ``crDate`` exactly as the server returned it
    :param registrant_name: registrant's full name; may be empty when the organisation is given
    :param registrant_org: registrant's organisation; may be empty when the name is given
    :param country: residence country of the registrant, upper-cased
    :param external_id_type: type of the registrant's identifier (IIN, BIN), upper-cased
    :param external_id_value: the registrant's identifier
    :raises ValueError: if a required value is blank, or both name and organisation are blank
    """

    domain_name: str
    domain_creation_time: str
    registrant_name: str | None
    registrant_org: str | None
    country: str
    external_id_type: str
    external_id_value: str

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "domain_name", _required(self.domain_name, "domain-name").lower())
        set_(
            self,
            "domain_creation_time",
            _required(self.domain_creation_time, "domain-creation-time"),
        )
        name = "" if self.registrant_name is None else self.registrant_name
        org = "" if self.registrant_org is None else self.registrant_org
        set_(self, "registrant_name", name)
        set_(self, "registrant_org", org)
        if is_blank(name) and is_blank(org):
            raise ValueError("registrant name or org is required")
        set_(
            self,
            "country",
            _required(self.country, "registrant-residencedetails-country").upper(),
        )
        set_(
            self,
            "external_id_type",
            _required(self.external_id_type, "registrant-residencedetails-externalidtype").upper(),
        )
        set_(
            self,
            "external_id_value",
            _required(self.external_id_value, "registrant-residencedetails-externalidvalue"),
        )

    @classmethod
    def of(
        cls, domain: DomainInfoResult, registrant: ContactInfoResult
    ) -> RegistrantIdentityDocument:
        """Builds the document from ``domain:info`` and the registrant's ``contact:info``.

        The creation time is the ``crDate`` text exactly as the server returned it. The registrant
        id is compared case-sensitively, as in Java.

        :raises TypeError: if an argument is ``None``
        :raises ValueError: if the contact is not the registrant of the domain or has no residence
            details
        """
        if domain is None:
            raise TypeError("domain")
        if registrant is None:
            raise TypeError("registrant")
        if domain.registrant != registrant.id:
            current = "null" if domain.registrant is None else domain.registrant
            raise ValueError(
                f"Contact {registrant.id} is not the registrant of {domain.name} ({current})"
            )
        residence = registrant.residence_details
        if residence is None:
            raise ValueError(f"Registrant {registrant.id} has no residenceDetails")
        return cls(
            domain.name,
            domain.created_at_text,
            registrant.name,
            registrant.organization,
            residence.country,
            residence.external_id_type,
            residence.external_id_value,
        )

    def text(self) -> str:
        """The document text with LF line breaks and no final line break."""
        return (
            TEMPLATE.replace("{domain-name}", self.domain_name)
            .replace("{domain-creation-time}", self.domain_creation_time)
            .replace("{registrant-name}", self.registrant_name or "")
            .replace("{registrant-org}", self.registrant_org or "")
            .replace("{registrant-residencedetails-country}", self.country)
            .replace("{registrant-residencedetails-externalidtype}", self.external_id_type)
            .replace("{registrant-residencedetails-externalidvalue}", self.external_id_value)
        )

    def bytes(self) -> builtins.bytes:
        """UTF-8 bytes without BOM: exactly what has to be signed."""
        return self.text().encode("utf-8")

    def write_new(self, path: str | os.PathLike[str]) -> None:
        """Creates a new document file; an existing file or symbolic link is never overwritten.

        :raises FileExistsError: if the path already exists
        :raises OSError: if the file cannot be written
        """
        with open(path, "xb") as stream:
            stream.write(self.bytes())
