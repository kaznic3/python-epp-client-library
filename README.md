# kaznic-epp

Python-библиотека KazNIC для встраивания EPP и RDAP в приложения, сервисы и клиенты.
API синхронный, команды и ответы типизированы. Встроенный профиль реестра поддерживает
доменные зоны .KZ и .ҚАЗ.

## Возможности

- EPP по RFC 5730–5734: TCP/TLS, кадры RFC 5734, `hello`, `login`, `logout` и `poll`.
- Команды contact, domain и host: проверка, получение сведений, создание, изменение,
  удаление; для соответствующих объектов — продление и трансфер.
- DNSSEC: secDNS-1.1 (RFC 5910), вычисление key tag и DS (RFC 4034).
- RGP (RFC 3915): запрос восстановления и отчёт о восстановлении.
- Профиль `kaznic:2026` (`v1`): contact-ext, kz-law-ext, srvloc, сведения об учётной
  записи и уведомления реестра.
- Нормализация IDN по IDNA2003, проверка команд и расширяемые профили EPP.
- RDAP по HTTPS и публичный поиск доменов .KZ и .ҚАЗ.

## Требования и установка

Python 3.11 или новее. Обязательная зависимость — `lxml`.

Установка из [GitHub-репозитория](https://github.com/kaznic3/python-epp-client-library)
требует Git:

```bash
python -m pip install "kaznic-epp @ git+https://github.com/kaznic3/python-epp-client-library.git@main"
```

Для хранилищ сертификатов PKCS#12 (`.p12`/`.pfx`) доступна дополнительная зависимость
`cryptography`:

```bash
python -m pip install "kaznic-epp[tls] @ git+https://github.com/kaznic3/python-epp-client-library.git@main"
```

Сертификаты PEM работают без этой дополнительной зависимости. Из локальной копии
репозитория библиотека устанавливается командой `python -m pip install .`
или `python -m pip install ".[tls]"`.

## Подключение

Параметры сервера и учётные данные задаёт приложение. Следующий пример использует
переменные окружения; порт по умолчанию — 700, TLS включён:

| Переменная | Назначение |
|---|---|
| `EPP_HOST` | Имя EPP-сервера |
| `EPP_PORT` | Порт EPP-сервера, необязательно |
| `EPP_LOGIN` | Идентификатор регистратора |
| `EPP_PASSWORD` | Пароль EPP-сеанса |

```python
import os

from kaznic_epp import DomainCheck, EppClientConfig, ProfilePreference, open_session

config = EppClientConfig(
    host=os.environ["EPP_HOST"],
    port=int(os.environ.get("EPP_PORT", "700")),
    tls=True,
    login=os.environ["EPP_LOGIN"],
    password=os.environ["EPP_PASSWORD"],
    profile=ProfilePreference.parse("kaznic:2026"),
)

with open_session(config) as client:
    login_reply = client.login()
    if not login_reply.result.success:
        raise RuntimeError(f"EPP login failed: {login_reply.result.code}")

    reply = client.execute(DomainCheck(["example.kz"]))
    if reply.result.success and reply.data is not None:
        for item in reply.data.items:
            print(item.id, item.available, item.reason)
    else:
        print(reply.result.code, reply.result.message)
```

`example.kz` в примерах обозначает доменное имя для замены данными приложения;
его доступность для регистрации не предполагается. Учётные данные, сертификаты,
параметры подключения и персональные данные в библиотеку не включены.

`open_session` устанавливает соединение, читает greeting и выбирает указанный профиль.
Контекстный менеджер завершает авторизованный сеанс через `logout` и всегда закрывает
соединение. Один экземпляр клиента обслуживает последовательный поток команд и не
предназначен для совместного использования несколькими потоками.

Профиль KazNIC встроен в пакет и зарегистрирован через entry point
`kaznic_epp.profiles`. Его имена — `v1` и `kaznic:2026`. Несовместимый greeting приводит
к `ProfileSelectionError`; отчёт о выборе доступен в `error.report`.
`EppProfile` и `ProfileRegistry` позволяют подключать дополнительные профили.

## TLS

Системные центры сертификации используются по умолчанию. Для клиентского сертификата
или отдельного хранилища доверия применяется `TlsConfig`:

```python
import os
from pathlib import Path

from kaznic_epp import TlsConfig

config = config.with_changes(
    tls_config=TlsConfig(
        key_store=Path(os.environ["EPP_TLS_KEY_STORE"]),
        key_store_type="PEM",
        key_store_password=os.environ.get("EPP_TLS_KEY_STORE_PASSWORD", ""),
        trust_store=Path(os.environ["EPP_TLS_TRUST_STORE"]),
        trust_store_type="PEM",
    )
)
```

PEM-хранилище ключей содержит сертификат и приватный ключ. Для PKCS#12 значение
соответствующего `*_store_type` — `"PKCS12"`; пароль задаётся через
`key_store_password` или `trust_store_password`. Проверка имени хоста обязательна.
Хранилища JKS не поддерживаются.

## Конфигурационные файлы

Помимо `EppClientConfig`, доступен `load_config`. Параметры соединения хранятся
в файле профиля, а секреты — отдельно в `secrets.properties`. Для профилей внутри
каталога `profiles/` файл секретов находится на один уровень выше.

Шаблон `profiles/registrar.properties`:

```properties
server.host=epp.example.com
server.port=700
server.profile=kaznic:2026
server.tls=true
server.connectTimeoutMillis=10000
server.readTimeoutMillis=30000
```

Шаблон `secrets.properties`:

```properties
profile.registrar.credentials.login=<EPP_LOGIN>
profile.registrar.credentials.password=<EPP_PASSWORD>
```

Адрес и значения в угловых скобках — заполнители. `load_config` не подставляет
переменные окружения в значения файлов. Для конфигурации через окружение подходит
пример подключения выше.

```python
from kaznic_epp import load_config, open_session

profile = load_config("profiles/registrar.properties")
with open_session(profile.client) as client:
    login_reply = client.login()
    if not login_reply.result.success:
        raise RuntimeError(f"EPP login failed: {login_reply.result.code}")
```

Секреты в файле профиля отклоняются. Префикс `profile.<имя-профиля>.` определяется
именем файла без расширения `.properties`. Относительные пути к хранилищам TLS
отсчитываются от каталога профиля.

## Команды и ответы

Команды создаются как неизменяемые объекты. Некорректные значения приводят
к `ValueError` при создании; правила выбранного профиля проверяются перед отправкой.
Создание объекта команды само по себе не выполняет сетевой запрос.

```python
import os

from kaznic_epp import (
    ContactCreate, ContactReference, DomainCreate, DomainInfo, DomainUpdate,
    Poll, RegistrationPurpose, ResidenceDetails, RgpRestore, ServerLocation,
)

contact_id = os.environ["EPP_CONTACT_ID"]

contact = ContactCreate(
    contact_id,
    name=os.environ["EPP_CONTACT_NAME"],
    streets=[os.environ["EPP_CONTACT_STREET"]],
    city=os.environ["EPP_CONTACT_CITY"],
    province=os.environ["EPP_CONTACT_PROVINCE"],
    postal_code=os.environ["EPP_CONTACT_POSTAL_CODE"],
    country=os.environ["EPP_CONTACT_COUNTRY"],
    email=os.environ["EPP_CONTACT_EMAIL"],
    auth_info=os.environ["EPP_CONTACT_AUTHINFO"],
    residence_details=ResidenceDetails(
        os.environ["EPP_RESIDENCE_COUNTRY"],
        os.environ["EPP_EXTERNAL_ID_TYPE"],
        os.environ["EPP_EXTERNAL_ID_VALUE"],
    ),
)

domain = DomainCreate(
    "example.kz",
    years=1,
    nameservers=["ns1.example.kz", "ns2.example.kz"],
    registrant=contact_id,
    contacts=[ContactReference("admin", contact_id), ContactReference("tech", contact_id)],
    auth_info=os.environ["EPP_DOMAIN_AUTHINFO"],
    extensions=[
        RegistrationPurpose(os.environ["EPP_REGISTRATION_PURPOSE"]),
        ServerLocation(
            os.environ["EPP_SERVER_STREET"],
            os.environ["EPP_SERVER_CITY"],
            os.environ["EPP_SERVER_PROVINCE"],
        ),
    ],
)

info = DomainInfo("example.kz")
restore = DomainUpdate("example.kz", extensions=[RgpRestore.request()])
poll = Poll.request()
```

В примере сведения контакта, идентификаторы и адрес размещения поступают из окружения
приложения. Профиль KazNIC требует латиницу в контактных полях вне
`postalInfo type="loc"`, область и почтовый индекс в адресе, корректные сведения
о резидентстве и регистранта при создании домена. Для делегирования требуются как минимум
два различных сервера имён; создание без делегирования допускается.

Основные методы клиента:

| Метод | Результат |
|---|---|
| `execute(command)` | Разобранный `EppReply` с `result`, `data` и состоянием очереди сообщений |
| `preview(command)` | XML запроса с маскированием секретных полей, без отправки |
| `prepare(command)` | Подготовленный запрос с фиксированным `clTRID` |
| `execute_prepared(request)` | `EppWireExchange`: точные XML запроса и ответа и разобранный `reply` |
| `execute_raw_xml(xml, response_type_command=None)` | Отправка полного EPP XML; необязательная команда задаёт тип разбора ответа |
| `hello()` | Greeting сервера |
| `logout()` | Ответ завершения сеанса; соединение закрывается |

`Poll.ack(message_id)` подтверждает обработанное сообщение очереди.
`client.profile.account_info(AccountItem.BALANCE)` создаёт команду получения баланса
для профиля KazNIC; `AccountItem` импортируется из `kaznic_epp`.
Для DNSSEC доступны `KeyData`, `DsData`, `DnssecTools`, `SecDnsCreate` и `SecDnsUpdate`.

### Подпись регистранта

`RegistrantIdentityDocument.of(domain_info, contact_info)` создаёт документ из
разобранных результатов `DomainInfo` и `ContactInfo`. `document.write_new(path)`
сохраняет точные UTF-8 байты для подписания. Сформированный документ подписывается
внешним средством ЭЦП в формате отделённой CAdES-T подписи.

```python
import os
from pathlib import Path

from kaznic_epp import DomainUpdate
from kaznic_epp.kaznic import (
    ActionType, DetachedSignature, DigitalSignature, DocSpec, SignerRole,
)

cms = DetachedSignature.read_base64(Path(os.environ["EPP_SIGNATURE_FILE"]))
signature = DigitalSignature(
    ActionType.REGISTRANT_IDENTITY_VERIFICATION,
    DocSpec.REGISTRANT_IDENTITY_CONFIRMATION_V1,
    SignerRole.NEW_REGISTRANT,
    cms,
)
update = DomainUpdate(
    "example.kz",
    registrant=os.environ["EPP_NEW_REGISTRANT_ID"],
    extensions=[signature],
)
```

## Ошибки и жизненный цикл сеанса

| Ситуация | Поведение |
|---|---|
| Некорректные значения команды | `ValueError`; запрос не отправлен |
| Неподдерживаемая команда или неверное состояние сеанса | `UnsupportedCommandError` или `SessionStateError`; запрос не отправлен |
| Сбой соединения, TLS, тайм-аут или обрыв кадра | `TransportError`; сеанс закрывается |
| Неразбираемый ответ | `DecodeError`; сеанс остаётся открытым, кроме ответа на `login` или ответа с кодом 1500/25xx |
| Отказ реестра с кодом 2xxx | `EppReply` с `result.success == False` и `result.details` |
| Ответ с кодом 1500 или 25xx | Ответ возвращается, затем сеанс закрывается |

Команды автоматически не повторяются. При потере соединения после изменяющей команды
её результат может быть неизвестен; перед повторной отправкой состояние объекта
проверяется отдельным запросом `info` после восстановления сеанса.

`DecodeError` содержит `request_xml`, `response_xml` и `message_queue`.
Идентификатор очереди позволяет подтвердить сообщение даже при ошибке разбора его
содержимого. Исходный XML может содержать секреты и персональные данные.

## Диагностика и безопасность

- XML разбирается без DOCTYPE, внешних сущностей и сетевых обращений.
- `EppReply.redacted_xml`, `client.preview` и `kaznic_epp.xml.redact.redact` маскируют
  `pw`, `newPW`, `clPW`, `password`, `externalIdValue`, `signatureValue` и `signatureHash`.
- `repr` конфигурации, команд с паролями и `DecodeError` скрывает секретные поля.
- Маскирование секретов не удаляет все контактные и персональные данные из XML.
  Сохранение диагностических данных определяется политикой приложения.
- `EppWireExchange`, подготовленные запросы и конфигурационные свойства могут содержать
  исходные учётные данные; они не предназначены для публикации или обычного журналирования.

## RDAP

```python
from datetime import timedelta

from kaznic_epp.rdap import KAZNIC_BASE, PublicDomainLookup

lookup = PublicDomainLookup(KAZNIC_BASE, timedelta(seconds=10))
result = lookup.lookup("example.kz")
print(result.status.value)
```

`PublicDomainLookup` возвращает `FOUND`, `NOT_FOUND`, `RATE_LIMITED`, `UNAVAILABLE`,
`INVALID_RESPONSE` или `INVALID_QUERY`. При `FOUND` поле `result.domain` содержит
публичные сведения о домене без контактных данных регистранта. `NOT_FOUND` означает
отсутствие RDAP-записи и не подтверждает доступность домена для регистрации.

`RdapClient` поддерживает только HTTPS. Число перенаправлений ограничено пятью;
`PublicDomainLookup` разрешает их только в пределах исходного источника. Максимальный
размер ответа — 8 МиБ. В `PublicDomainLookup` тайм-аут действует на весь запрос,
включая перенаправления.

## Поддержка

[Репозиторий](https://github.com/kaznic3/python-epp-client-library) ·
[Сообщения об ошибках](https://github.com/kaznic3/python-epp-client-library/issues).

## Лицензия

MIT. Copyright © 2026 KazNIC. Полный текст — в [LICENSE](./LICENSE).
