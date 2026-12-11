# Python EPP Client Library

Python-библиотека EPP-клиента для регистраторов доменов .KZ и .ҚАЗ. Она подключается к
EPP-серверу реестра, ведёт сеанс и отправляет команды над доменами, контактами и хостами, а ответы
возвращает в виде типизированных Python-объектов. По возможностям и API она соответствует
Java EPP Client Library; отличия перечислены в конце.

- EPP по RFC 5730–5734: транспорт поверх TCP/TLS, команды и ответы для доменов, контактов и
  хостов.
- DNSSEC (secDNS-1.1, RFC 5910) и восстановление удалённых доменов (RGP, RFC 3915).
- Профиль реестра .KZ `v1` (документация реестра 2026 года, класс `eppclient.profile.v1.Profile`): расширения
  contact-ext, kz-law-ext, srvloc, сведения об учётной записи, правила реестра.

## Установка

Python 3.11 или новее. Зависимость: `lxml`.

```
python -m pip install .
python -m pip install ".[tls]"   # хранилища PKCS#12: добавляет cryptography
```

PEM-хранилища работают без `cryptography`.

## Быстрый старт

Профиль нужно указать явно: `profile=Profile()` (`from eppclient.profile.v1 import Profile`) — профиль .KZ
версии `v1`. Без него `open_session` до подключения бросает `ValueError`.

```python
import os

from eppclient import DomainCheck, EppClientConfig, open_session
from eppclient.profile.v1 import Profile

config = EppClientConfig(
    host=os.environ["EPP_HOST"],
    port=int(os.environ.get("EPP_PORT", "700")),
    login=os.environ["EPP_LOGIN"],
    password=os.environ["EPP_PASSWORD"],
    profile=Profile(),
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

`example.kz` обозначает имя, которое нужно заменить данными приложения.

## Настройка

`EppClientConfig` — неизменяемый объект. Поля и значения по умолчанию:

| Поле | По умолчанию |
|---|---|
| `host` | обязательно, не пустое |
| `port` | `700` (1–65535) |
| `tls` | `True` |
| `allow_plaintext_for_ote` | `False` |
| `connect_timeout` | `timedelta(seconds=10)` |
| `read_timeout` | `timedelta(seconds=30)` |
| `login` | `""` |
| `password` | `""` |
| `profile` | `None`; для сеанса нужен явный профиль (объект `Profile`): `Profile()` |
| `tls_config` | `TlsConfig.system_default()` |

Таймауты — `timedelta` от 1 до 2147483647 мс. `read_timeout` — общий дедлайн на весь кадр
ответа EPP, включая заголовок длины (как в Java-коде): сервер, присылающий байты по одному,
не удержит чтение дольше. `repr` скрывает пароль.
`with_changes(**поля)` возвращает проверенную копию, `with_credentials(login, password)` —
копию с другими учётными данными.

Соединение без TLS возможно только при `tls=False` и `allow_plaintext_for_ote=True`, иначе
конструктор бросает `ValueError`.

`TlsConfig`: `key_store`, `key_store_password`, `key_store_type`, `trust_store`,
`trust_store_password`, `trust_store_type`, `verify_hostname`. Типы хранилищ — `"PKCS12"`
(по умолчанию) или `"PEM"`. Проверка имени хоста обязательна: `verify_hostname=False`
отвергается.

### Предупреждение о TLS

По умолчанию TLS включён, порт — 700. Без TLS логин, пароль и данные идут открытым текстом,
поэтому так можно подключаться только к тестовому серверу (OT&E); с боевым сервером реестра —
только TLS. Для сервера без TLS нужны оба параметра, `tls=False` и
`allow_plaintext_for_ote=True`, иначе конструктор бросает исключение. Подключение по TLS к
серверу без TLS заканчивается ошибкой `TransportError`.

### Файлы настроек

`load_config(path)` читает профиль сервера (`server.host`, `server.port`, `server.profile`,
`server.tls`, `server.allowPlaintextForOte`, `server.connectTimeoutMillis`,
`server.readTimeoutMillis`, `tls.*`) и подставляет секреты из `secrets.properties` по префиксу
`profile.<имя-файла-профиля>.`. Секреты в самом файле профиля отвергаются. Результат —
`EppConfigFile` с полями `source`, `client`, `properties`.

`server.profile` обязателен и задаётся версией профиля, например `server.profile=v1`
(регистр не важен); `auto`, пустое и неизвестное значение отвергаются.

```python
from eppclient import load_config, open_session

profile = load_config("profiles/registrar.properties")
with open_session(profile.client) as client:
    client.login()
```

## Сеанс

- `open_session(config, registry=None, selector=None)` подключается, читает greeting и выбирает
  профиль. Вход выполняется отдельно: `client.login()`.
- `EppSessionFactory(registry=None, selector=None).open(config)` — то же для повторного
  использования фабрики.
- `EppClient` (состояния `SessionState`): `login`, `execute`, `preview`, `prepare`,
  `execute_prepared`, `execute_raw_xml`, `hello`, `logout`, `close`; свойства `greeting`,
  `profile` (его `version`, например `v1`), `profile_version`, `state`, `config`.
- Контекстный менеджер завершает авторизованный сеанс через `logout` и закрывает соединение.
- `execute` возвращает `EppReply` с `result`, `data`, `redacted_xml`, `message_queue`.
  Отказ реестра возвращается как данные (`result.success == False`), а не исключением.
- Один клиент — один поток. Автоповторов нет: после сетевой ошибки сеанс закрывается.
- `preview(command)` возвращает XML запроса без отправки; пароли замаскированы.

Профили находятся через entry points группы `eppclient.profiles`; встроенный профиль `Profile`
(`eppclient.profile.v1.profile`) загружается и без установки пакета.

## Исключения

Все ошибки библиотеки наследуют `EppError` (кроме `ValueError` при неверных значениях):

| Исключение | Когда |
|---|---|
| `TransportError` | соединение, TLS, таймаут, обрыв кадра; сеанс закрывается |
| `DecodeError` | ответ получен, но не разобран; содержит `request_xml`, `response_xml` |
| `ProfileSelectionError` | greeting не подходит выбранному профилю; `error.report` |
| `SessionStateError` | команда в неверном состоянии сеанса |
| `UnsupportedCommandError` | профиль не поддерживает команду |

`ValueError` бросают конструкторы команд и конфигурации, запрос при этом не отправляется.
`DecodeError.request_xml` и `response_xml` хранятся без маскировки; при ошибке входа пароли в
`request_xml` маскируются (`with_redacted_request()`).

## Отличия от Java-библиотеки

- ACL Windows для файла настроек не реализован. Используется POSIX `0600` через
  `tempfile.mkstemp`; на Windows файл наследует права каталога профиля.
- Хранилища JKS не поддерживаются: `ValueError` с подсказкой `keytool -importkeystore`.
  Конвертируйте их в PKCS#12.
- TSA и метки времени в библиотеку не входят. Подпись выполняется снаружи (NCALayer);
  библиотека принимает готовую отделённую подпись CAdES-T в Base64
  (`eppclient.profile.v1.signature`: класс `DetachedSignature`, функция `read_base64`, класс
  `DigitalSignature`).
- Версия 1.0.0 ломает совместимость: `kz.nic.*` стало `eppclient`, `Kaznic*` — `Kz*`,
  псевдоним профиля `kaznic` удалён (используйте `v1`), RDAP-клиент удалён.
  Как в Java, `AccountInfo` и `AccountInfo.all` требуют профиль (например,
  `Profile()` или `client.profile`), а `transliterate(text, None)` применяет русскую
  таблицу; язык определяется по тексту, только если аргумент не передан, и тогда
  `transliterate(None)` вызывает `TypeError`. Клиент больше не требует `sp` и `pc` в адресе
  контакта и не проверяет контрольную цифру ИИН.

## Лицензия

MIT. Полный текст — в [LICENSE](./LICENSE).
