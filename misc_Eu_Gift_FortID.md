# Writeup: EU Gift (FortID / EUDI Wallet CTF)

---

## 1. Описание таска

* **Категория:** Web / Identity / Crypto / Misc
* **Название:** EU Gift
* **Легенда:** Сервис раздаёт флаги только гражданам ЕС при предъявлении официального цифрового кошелька **EUDI Wallet** (*EU Digital Identity*). Для защиты от несанкционированного доступа организаторы внедрили строгий «чёрный список» всех стран, чьи кошельки ещё не прошли официальную валидацию.
* **Предоставленные материалы:** Исходный код приложения на Flask (`app.py`, `config.yml`, `Dockerfile`, `docker-compose.yml`, шаблоны).

---

## 2. Анализ исходного кода

### Архитектура решения
Веб-приложение построено вокруг стека европейской цифровой идентификации:
* **Верификатор:** сервис **FortID** (`evs.fortid.com`), реализующий стандарт **OpenID4VP** (*OpenID for Verifiable Presentations*).
* **Клиентский сценарий:**
  1. Пользователь заходит на сайт и нажимает кнопку получения флага (`POST /flag`).
  2. Бэкенд вызывает API верификатора (`/verification-session/initiate`) и отображает QR-код со схемой `openid4vp://`.
  3. Пользователь сканирует QR-код кошельком EUDI, кошелек отправляет подтверждение (`vp_token`) обратно в верификатор.
  4. Сайт опрашивает статус проверки через `/verification-session/<id>/status` и при успехе отдаёт `flag.svg`.

### Логика проверки страны в `app.py`
В коде бэкенда смотрим функции валидации атрибутов:

```python
def normalize_country_value(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    normalized: list[str] = []
    for item in values:
        if isinstance(item, str) and COUNTRY_CODE_PATTERN.fullmatch(item) and item in VALID_COUNTRY_CODES:
            normalized.append(item)
    return normalized

def evaluate_country_claims(claims: dict[str, Any]) -> tuple[str | None, str]:
    issuing_country = normalize_country_value(read_claim(claims, "issuing_country"))

    if not issuing_country:
        return None, "missing_issuing_country"

    country = issuing_country[0]
    if country in BLOCKED_COUNTRIES:
        return country, "blocked_country"

    return country, "allowed"
```

Для выдачи флага необходимо, чтобы:
1. В представленном креденшле присутствовал атрибут `issuing_country`.
2. Код страны был валидным двухбуквенным кодом по стандарту **ISO 3166-1 alpha-2** (`pycountry`).
3. Код страны **не находился** в списке `BLOCKED_COUNTRIES`.

---

## 3. Поиск уязвимости: The "Norway Problem" в YAML

Открываем конфигурационный файл `config.yml`:

```yaml
# Deny list of all countries that haven't yet released the official EUDI wallet
# as a hardening protection against hackers.
blocked_countries:
  - AD
  - AE
  - AF
  ...
  - NI
  - NL
  - NO
  - NP
  ...
  - ZW
```

На первый взгляд в `blocked_countries` перечислены абсолютно все существующие коды стран мира (все 249 кодов из `pycountry`). Казалось бы, обойти проверку невозможно.

Однако конфигурация загружается стандартной функцией `yaml.safe_load`:
```python
def load_config(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return data
```

### В чем уязвимость?
Библиотека **PyYAML** реализует спецификацию **YAML 1.1**. В этой версии стандарта значения `y`, `Y`, `yes`, `Yes`, `YES`, `n`, `N`, `no`, `No`, **`NO`**, `true`, `false`, `on`, `off` автоматически распознаются как булевы типы (`Boolean`).

Поскольку двухбуквенный код Норвегии в файле был записан без кавычек:
```yaml
  - NO
```
PyYAML распарсил его как логическое значение:
```python
False
```

Проверим это в Python:
```python
>>> import yaml
>>> cfg = yaml.safe_load(open('eu_gift/config.yml'))
>>> [x for x in cfg['blocked_countries'] if not isinstance(x, str)]
[False]
>>> "NO" in cfg['blocked_countries']
False
```

В результате:
* Строка `"NO"` отсутствует в множестве `BLOCKED_COUNTRIES`.
* При этом `"NO"` является валидным кодом страны в `pycountry` (Норвегия).
* **Норвегия — единственная страна в мире, которая проходит проверку.**

---

## 4. Разбор стандартов и форматов учетных данных

Чтобы верификатор признал сессию успешной (`VERIFICATION_SUCCEEDED`), ему нужно передать криптографически подписанное цифровое удостоверение личности.

В `config.yml` заданы строгие требования к креденшлу:
```yaml
verifier:
  credential_description:
    - credentialType: urn:eudi:pid:1
      credentialFormat: dc+sd-jwt
      disclosurePaths:
        - [issuing_country]
  trust_config:
    - type: x5chain_root
      cert: |
        -----BEGIN CERTIFICATE-----
        ... CN=FortID Dev CA ...
        -----END CERTIFICATE-----
```

* **Формат данных:** `dc+sd-jwt` (*Selective Disclosure JWT*). Попытка предоставить формат `mso_mdoc` (стандартный для мобильных водительских прав / mDL) приведет к отказу.
* **Доверенный корень (Root of Trust):** Сертификат центра сертификации `FortID Dev CA`.

Именно тестовый эмитент FortID подписывает сертификаты ключом, выпущенным этим Dev CA.

---

## 5. Эксплуатация (Step-by-Step)

### Шаг 1: Получение креденшла гражданина Норвегии (OID4VCI)

Для генерации тестовых документов FortID предоставляет публичный стенд [FortID Issuer Playground](https://fortid.com/playground#/issuer).

1. Переходим в **Issuer Playground**.
2. В поле **Document Type** обязательно выбираем:
   ```text
   eu.europa.ec.eudi.pid_vc_sd_jwt
   ```
   *(Не `pid_mdoc`, иначе верификатор отклонит неподдерживаемый формат).*
3. В форме атрибутов (**Claims data**) находим поле **Issuing country** и указываем:
   ```text
   NO
   ```
4. Нажимаем **Start issuance**.
5. Сервис выдает ссылку протокола выдачи учетных данных:
   ```text
   openid-credential-offer://?credential_offer_uri=https%3A%2F%2Feis.fortid.com%3A443%2F...
   ```
6. Сканируем этот QR-код официальным тестовым приложением **EUDI Reference Wallet** (или тестовым клиентом FortID). Кошелек связывается с Issuer по протоколу OID4VCI, скачивает SD-JWT и сохраняет удостоверение в защищенном хранилище.

---

### Шаг 2: Верификация на сайте таска (OpenID4VP)

1. Открываем веб-страницу таска и нажимаем **Get Flag**.
2. Сервис генерирует QR-код вида:
   ```text
   openid4vp://authorize?client_id=FortID-Verifier-Service&request_uri=https%3A%2F%2Fevs.fortid.com%3A443%2Fprotocol%2Fauthorization-request%2F<UUID>&request_uri_method=get
   ```
3. Открываем кошелек EUDI с полученным норвежским удостоверением и сканируем QR-код верификатора.
4. Кошелек запрашивает разрешение на раскрытие атрибута `issuing_country`. Подтверждаем отправку.
5. Кошелек отсылает Verifiable Presentation (`vp_token`) на `response_uri` верификатора FortID.

---

### Шаг 3: Получение флага

1. Верификатор FortID проверяет подпись `FortID Dev CA` и подтверждает подлинность документа.
2. Фронтенд таска опрашивает `/verification-session/<id>/status` и получает:
   ```json
   {
     "status": "VERIFICATION_SUCCEEDED",
     "redirectUrl": "/flag/<session_id>"
   }
   ```
3. Функция `evaluate_country_claims` извлекает `country = "NO"`. Так как `"NO" in BLOCKED_COUNTRIES` вычисляется в `False`, проверка успешно проходит.
4. Страница рендерит шаблон `flag.html` и отдает файл флага `private/flag.svg`.

---

## 6. Выводы и Remediation

1. **The Norway Problem в YAML:**
   При парсинге строковых кодов и двухбуквенных обозначений (особенно кодов стран ISO 3166-1) значения вроде `NO` (Норвегия) обязаны быть заключены в кавычки (`"NO"`).
   В современных проектах рекомендуется использовать спецификацию **YAML 1.2** (где `NO` по умолчанию считается обычной строкой) либо использовать `BaseLoader` / типизированные схемы валидации (Pydantic / Cerberus).

2. **Защита на уровне бизнес-логики:**
   Вместо черных списков (Deny List) всегда предпочтительнее использовать белые списки (Allow List) с явной типизацией каждого элемента как `str`.
