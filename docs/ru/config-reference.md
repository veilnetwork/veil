# Справочник конфигурации OVL1

Все поля файла `config.toml`, собранные в одном месте.

Конфиг читается при запуске `veil-cli node run`. Где он лежит, зависит от ОС (XDG на Linux, `AppData` на Windows); чтобы узнать точный путь, выполните `veil-cli config locate`.

---

## Формат файла

Файл в формате **TOML**. Большинство секций необязательны — пропустите секцию, и применятся её значения по умолчанию. Две вещи обязательны: секция `[Identity]` и хотя бы один элемент `[[peers]]` или `[[listen]]`. Без них у узла нет ни личности, ни куда подключаться.

```toml
# Пример минимального конфига (leaf-узел)
persist_enabled = true

[Identity]
algo       = "ed25519"
role       = "leaf"
public_key = "BASE64..."
private_key = "BASE64..."
nonce      = "AAAAAA=="

[[peers]]
peer_id    = "0x00000001"
algo       = "ed25519"
public_key = "BASE64..."
nonce      = "AAAAAA=="
transport  = "tls://gateway.example.com:9443"
```

---

## Верхний уровень

### `persist_enabled`

| Тип | По умолчанию |
|-----|-------------|
| `bool` | `true` |

Главный выключатель всего, что пишется на диск. Когда `false`, ни один `*_persist_path` не читается при старте и не пишется во время работы — удобно для одноразовых узлов, CI и отладки.

---

## `[global]`

Настройки среды выполнения tokio и логирования.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `runtime_flavor` | enum | `"multi_thread"` | Тип среды выполнения tokio. Значения: `"multi_thread"`, `"current_thread"` |
| `worker_threads` | `u16` или отсутствует | не задано | Число рабочих потоков. Если не задано, берётся `num_cpus`. Только для `multi_thread` |
| `max_blocking_threads` | `u16` или отсутствует | не задано | Размер пула блокирующих потоков (для `spawn_blocking`). Если не задано, действует значение tokio по умолчанию (512) |
| `thread_keep_alive_ms` | `u64` или отсутствует | не задано | Сколько живёт простаивающий блокирующий поток, в мс |
| `thread_name` | `string` или отсутствует | не задано | Префикс имени рабочих потоков, чтобы их было видно в `ps` и `top` |
| `thread_stack_size` | `usize` или отсутствует | не задано | Размер стека рабочих потоков в байтах |
| `admin_socket` | `string` или отсутствует | не задано | URI бэкенда администрирования: `"unix:///abs/path/to/admin.sock"` (Linux/macOS) или `"tcp://127.0.0.1:0?runtime_dir=/abs/path"` (Windows или когда доменные сокеты недоступны). По TCP `admin.port` и `admin.token` пишутся в `runtime_dir`, откуда их читают клиенты; валидатор не допускает адреса вне loopback (`::1` и `localhost` разрешены). |
| `logs` | enum | `"stderr"` | Куда писать логи. Значения: `"stderr"`, `"file"` |
| `log_file` | `string` или отсутствует | не задано | Путь к файлу логов. Учитывается только когда `logs = "file"` |
| `log_level` | enum | `"info"` | Минимальный уровень логов. Значения: `"debug"`, `"info"`, `"warn"`, `"error"` |
| `log_format` | enum | `"text"` | Формат строк лога. Значения: `"text"` (для чтения человеком), `"json"` (NDJSON) |
| `admin_max_connections` | `usize` | `32` | Сколько подключений к сокету администрирования допускается одновременно |
| `require_signed_config` | `bool` | `false` | При `true` узел отказывается загружать неподписанный конфиг (Этап 11d) — см. подпись конфига в [OPERATIONS](OPERATIONS.md) |
| `strict_config_validation` | `bool` | `false` | Профиль усиления для продакшена. При `true` демон повышает рекомендации о продакшен-постуре конфига (push-relay без `mailbox.push.require_wake_hmac`, mailbox без `mailbox.require_capability_token`, `dht.allow_unsigned_store` и т. д.) с нефатальных предупреждений до **фатальных** ошибок и отказывается стартовать, пока они не устранены. Естественно сочетается с `require_signed_config = true`; он лишь повышает уже существующие рекомендации, не добавляя новых проверок |
| `allow_unpinned_signed_bootstrap` | `bool` | `false` | Принимать подписанный bootstrap-бандл, чей издатель не запинен через `trusted_bundle_issuer_pubkey`. По умолчанию `false` (fail closed — атакующий, контролирующий HTTPS-источник, мог бы отдать собственный валидно подписанный бандл). Ставьте `true` только для dev/testnet; в продакшене вместо этого обязательно задавайте `trusted_bundle_issuer_pubkey` |
| `tls_ech_grease` | `bool` | `true` | Слать TLS **ECH GREASE**, чтобы middlebox не отличал соединения с поддержкой ECH от остальных. `false` только для CDN, застрявших на TLS 1.2 |
| `mainline_seeds` | `[string]` | `[]` | До трёх публичных UDP-адресов узлов Mainline DHT в формате `IPv4:порт` или `[IPv6]:порт`. Сначала используются сохранённые контакты, затем эти адреса и только потом публичные маршрутизаторы. Поиск DHT должен быть разрешён. Локальные адреса пропускаются. |
| `bootstrap_dns_domain` | `string` или отсутствует | не задано | DNS-домен первичного подключения — сиды приходят в TXT-записях, ещё один запасной слой для входа в сеть |
| `bootstrap_https_urls` | `[string]` | `[]` | HTTPS- (и `.onion`-) URL с **подписанным** seed-бандлом — последний резерв, когда clearnet-сиды заблокированы |
| `bootstrap_tor_socks_proxy` | `string` или отсутствует | не задано | SOCKS5-прокси (например `"socks5://127.0.0.1:9050"`) для загрузки `.onion`-`bootstrap_https_urls` через Tor |
| `trusted_bundle_issuer_pubkey` | `string` или отсутствует | не задано | Запиненный открытый ключ издателя, против которого должен проверяться каждый подписанный seed-бандл |
| `discovered_peers_cache_path` | `string` или отсутствует | не задано | Кэш пиров из прошлых запусков — запасной путь для входа в сеть, если известные seed-IP лягут |

**Пример:**

```toml
[global]
runtime_flavor    = "multi_thread"
worker_threads    = 4
admin_socket      = "/var/run/veil/admin.sock"
logs              = "file"
log_file          = "/var/log/veil/node.log"
log_level         = "warn"
log_format        = "json"
```

---

## `[Identity]`

> Допускается также написание `[identity]` (строчными). Оба варианта эквивалентны.

Криптографическая личность узла — единственная секция, без которой узел не запустится.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `algo` | enum | `"ed25519"` | Алгоритм подписи. Значения: `"ed25519"`, `"falcon512"`, `"ed25519+falcon512"`, `"ed25519+falcon1024"` (последние два — постквантовые гибриды) |
| `role` | enum | `"leaf"` | Роль узла в сети. Значения: `"leaf"`, `"core"` |
| `public_key` | `string` | — | Открытый ключ, закодированный в base64. **Обязательно** |
| `private_key` | `string` | — | Закрытый ключ, закодированный в base64. **Обязательно** |
| `nonce` | `string` | `"AAAAAA=="` (4 нулевых байта) | PoW-нонс для `node_id = BLAKE3(pubkey \|\| nonce)`. Генерируется при `config init` |
| `node_id` | `string` или отсутствует | вычисляется | Явный hex node_id (64 символа). Если не задан, вычисляется из `public_key` + `nonce` |
| `key_passphrase` | `string` или отсутствует | не задано | Пароль для расшифровки зашифрованного закрытого ключа, прописанный прямо в конфиге. Не рекомендуется — лучше варианты с файлом или запросом ниже |
| `key_passphrase_file` | `string` или отсутствует | не задано | Путь к файлу с паролем ключа (держите mode `0600`) |
| `key_passphrase_prompt` | `bool` | `false` | При `true` спрашивать пароль ключа в диалоге при старте |
| `lazy_mining` | `bool` | `false` | Вычислять PoW-нонс в фоне, не заставляя `config init` ждать |
| `max_lazy_difficulty` | `u8` | `32` | Наибольшая сложность, которую попробует фоновый майнер |

> Имена — не ключи конфига. Заявите имя командой `veil-cli identity claim-name <name>`, и запущенный узел переопубликует его в DHT.

**Роли узла:**

| Роль | Описание |
|------|----------|
| `leaf` | Мобильный или лёгкий узел. В DHT не участвует, работает через core-узлы и mailbox |
| `core` | Полноправный участник сети: DHT (K=20), relay/forwarding, gateway (attachment records) и mailbox. Рекомендуемая сложность PoW ≥ 24 (значение `--difficulty` по умолчанию — `16`; `MAX_POW_DIFFICULTY = 24` — жёсткий потолок) |

Legacy-значения `"relay"`, `"gateway"`, `"core_router"` удалены — парсер теперь
принимает только `"leaf"` или `"core"`.

**Пример:**

```toml
[Identity]
algo        = "ed25519"
role        = "core"
public_key  = "MCowBQYDK2VwAyEA..."
private_key = "MC4CAQAwBQYDK2Vw..."
nonce       = "AAAAAA=="
```

---

## `[[peers]]`

Постоянные пиры, с которыми узел держит открытым исходящее соединение. Одна запись — одно соединение.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `peer_id` | `string` (hex u32) | — | Локальный идентификатор пира, например `"0x00000001"`. **Обязательно** |
| `public_key` | `string` | — | Открытый ключ пира (base64). **Обязательно** |
| `nonce` | `string` | — | PoW-нонс пира (base64). **Обязательно** |
| `transport` | `string` | — | URI транспорта, к которому подключаться (см. [Формат URI транспортов](#формат-uri-транспортов)). **Обязательно** |
| `algo` | enum | `"ed25519"` | Алгоритм подписи пира. Значения: `"ed25519"`, `"falcon512"` |
| `tls_cert` | `string` или отсутствует | не задано | PEM-сертификат для mTLS (на стороне клиента) |
| `tls_key` | `string` или отсутствует | не задано | Закрытый ключ для mTLS (на стороне клиента) |
| `tls_ca_cert` | `string` или отсутствует | не задано | CA-сертификат для проверки сертификата пира |

**Пример:**

```toml
[[peers]]
peer_id    = "0x00000001"
algo       = "ed25519"
public_key = "MCowBQYDK2VwAyEA..."
nonce      = "AAAAAA=="
transport  = "tls://gateway.example.com:9443"

[[peers]]
peer_id    = "0x00000002"
algo       = "ed25519"
public_key = "MCowBQYDK2VwAyEB..."
nonce      = "AAAAAA=="
transport  = "quic://core.example.com:9444"
```

---

## Формат URI транспортов

Поле `transport` использует единый формат URI во всех секциях, где оно есть (`[[peers]]`, `[[listen]]`, `[[bootstrap_peers]]`). Реализация: `crates/veil-transport/src/uri.rs`.

### Поддерживаемые схемы

| Схема | Направление | Описание |
|-------|-------------|----------|
| `tcp://HOST:PORT` | исходящее / входящее | Обычный TCP, без шифрования |
| `tls://HOST:PORT` | исходящее / входящее | TCP + TLS 1.3 |
| `quic://HOST:PORT` | исходящее / входящее | UDP + QUIC (TLS встроен); поддерживает двунаправленные потоки, подпотоки и датаграммы |
| `ws://HOST:PORT/PATH` | исходящее / входящее | WebSocket через TCP; доступен как байтовый поток или поток сообщений |
| `wss://HOST:PORT/PATH` | исходящее / входящее | WebSocket через TLS; доступен как байтовый поток или поток сообщений |
| `socks://PROXY:PORT/TARGET:PORT` | только исходящее | TCP через SOCKS5-прокси |
| `sockstls://PROXY:PORT/TARGET:PORT` | только исходящее | TLS через SOCKS5-прокси |
| `unix:///path/to/socket` | только входящее | Unix-сокет (только IPC) |

**Адреса привязки для `[[listen]]`:** используйте `0.0.0.0` или `[::]`, чтобы принимать соединения на всех интерфейсах; `127.0.0.1` или `unix://` — чтобы слушатель оставался локальным.  
**Для `[[peers]]` / `[[bootstrap_peers]]`:** DNS-имя или IP удалённого узла.  
**IPv6:** оборачивайте адрес в квадратные скобки — `tcp://[::1]:9000`, `tls://[2001:db8::1]:443`.

### Query-параметры для TLS-схем

Схемы `tls://`, `quic://`, `wss://` и `sockstls://` принимают query-параметры:

| Параметр | Повтор | Описание |
|----------|--------|----------|
| `sni=NAME` | один | Переопределить SNI (Server Name Indication) для TLS-рукопожатия. По умолчанию совпадает с `host`; у `sockstls://` — с `target_host` |
| `alpn=PROTO` | много | Добавить ALPN-протокол. Можно указывать несколько раз |

**Примеры:**

```
# TLS с явным SNI (полезно при IP-подключении или reverse-proxy)
tls://10.0.0.1:9443?sni=node.example.com

# TLS с несколькими ALPN
tls://example.com:443?alpn=h2&alpn=http/1.1

# QUIC с ALPN
quic://example.com:9443?sni=example.com&alpn=h3

# WebSocket Secure с переопределённым SNI
wss://10.0.0.1:443/veil?sni=gateway.internal
```

### SOCKS5-прокси

Формат: схема `://proxy_host:proxy_port/target_host:target_port`

```
# TCP через SOCKS5-прокси
socks://127.0.0.1:1080/remote.example.com:9000

# TLS через SOCKS5-прокси (SNI автоматически = target_host)
sockstls://127.0.0.1:1080/remote.example.com:9443

# TLS через SOCKS5 с явным SNI и ALPN
sockstls://127.0.0.1:1080/10.0.0.5:9443?sni=remote.example.com&alpn=h2
```

### TLS-сертификаты

Параметры `tls_cert`, `tls_key` и `tls_ca_cert` в секциях `[[listen]]` / `[[peers]]` применяются только к схемам `tls://`, `quic://` и `wss://`. Для `tcp://`, `ws://` и `unix://` они игнорируются.

| Параметр | В `[[listen]]` | В `[[peers]]` |
|----------|---------------|--------------|
| `tls_cert` | Сертификат сервера (PEM, leaf или fullchain) | Клиентский сертификат (mTLS) |
| `tls_key` | Закрытый ключ сервера | Закрытый ключ клиента |
| `tls_ca_cert` | CA для проверки клиентов (mTLS) | CA для проверки сертификата сервера |

> Не кладите CA-сертификат в поле `tls_cert` слушателя: rustls отклоняет CA-сертификат, использованный как end-entity-сертификат сервера.

### Отладка транспортов

Подкоманда `veil-cli debug transport` даёт проверить соединение вручную, не поднимая полноценный узел.

**Примеры подключения (клиент):**

```bash
veil-cli debug transport connect tcp://127.0.0.1:9001
veil-cli debug transport connect tls://example.com:443?sni=example.com&alpn=h2
veil-cli debug transport connect quic://example.com:443?alpn=h3
veil-cli debug transport connect unix:///tmp/veil.sock
veil-cli debug transport connect socks://127.0.0.1:1080/1.1.1.1:9001
veil-cli debug transport connect sockstls://127.0.0.1:1080/example.com:443?sni=example.com
veil-cli debug transport connect ws://127.0.0.1:8080/veil
veil-cli debug transport connect wss://example.com:443/veil?alpn=http/1.1
```

**Примеры слушателя (сервер):**

```bash
veil-cli debug transport listen tcp://0.0.0.0:9001
veil-cli debug transport listen unix:///tmp/veil.sock
veil-cli debug transport listen tls://0.0.0.0:9443?sni=localhost&alpn=h2
veil-cli debug transport listen quic://0.0.0.0:9444?alpn=h3
veil-cli debug transport listen ws://0.0.0.0:8080/veil
veil-cli debug transport listen wss://0.0.0.0:8443/veil?alpn=http/1.1
```

Для `listen` с TLS-схемой (`tls://`, `wss://`, `quic://`) временный самоподписанный сертификат создаётся за вас. Чтобы проверить ближе к продакшену, передайте настоящие сертификаты:

```bash
# Слушатель с реальным сертификатом
veil-cli debug transport listen tls://0.0.0.0:9443 \
  --tls-cert ssl/server-fullchain.pem \
  --tls-key ssl/server.key

# Клиент с кастомным CA
veil-cli debug transport connect tls://127.0.0.1:9443 \
  --tls-ca-cert ssl/ca.pem

# Аналогично для WSS и QUIC
veil-cli debug transport listen wss://0.0.0.0:8443/veil \
  --tls-cert ssl/server-fullchain.pem --tls-key ssl/server.key
veil-cli debug transport connect wss://127.0.0.1:8443/veil \
  --tls-ca-cert ssl/ca.pem
```

Флаги `--tls-cert`, `--tls-key` и `--tls-ca-cert` работают одинаково для `tls://`, `wss://` и `quic://`.

---

## `[[listen]]`

Входящие слушатели. Каждый — это один порт, на котором узел принимает соединения.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `id` | `string` (hex u32) | — | Локальный идентификатор слушателя, например `"0x00000001"`. **Обязательно** |
| `transport` | `string` | — | URI транспорта, к которому привязаться (см. [Формат URI транспортов](#формат-uri-транспортов)). **Обязательно** |
| `advertise` | `string` или отсутствует | не задано | Адрес, анонсируемый пирам вместо `transport`. Нужен за обратным прокси: привязка к `localhost:9443`, анонс `wss://nginx.example.com:443/veil` |
| `relay` | `string` или отсутствует | не задано | Hex node_id relay-узла, через который можно добраться до этого слушателя (для NAT). Включается в `RouteResponsePayload.relay_ids` |
| `tls_cert` | `string` или отсутствует | не задано | PEM-сертификат сервера (TLS/WSS) |
| `tls_key` | `string` или отсутствует | не задано | Закрытый ключ сервера |
| `tls_ca_cert` | `string` или отсутствует | не задано | CA-сертификат для проверки клиентов (mTLS) |
| `visibility` | enum | `"public"` | Насколько слушатель виден. `"public"` — анонсируется в PEX + DHT; `"trusted"` — не анонсируется, доступен по приглашению вне сети; `"hidden"` — как trusted, но ещё проверяет `allowlist_node_ids` при рукопожатии |
| `psk_file` | `string` (путь) или отсутствует | не задано | Путь к файлу с PSK (32 байта, base64) для слушателя `obfs4-tcp://`. Переопределяет глобальный `[transport].obfs4_psk_file`, так что PSK можно разделить по группам — публичный слушатель на общем для развёртывания PSK плюс семейный на отдельном |
| `allowlist_node_ids` | `[string]` | `[]` | Список 32-байтовых node_id в hex, которым разрешено проходить аутентификацию на этом слушателе. Обязателен для `visibility = "hidden"`; необязательное усиление для `"trusted"`. Пустой — без списка разрешённых |
| `group_label` | `string` или отсутствует | не задано | Понятная человеку метка группы (например `"family"`, `"snowflake"`). Логика демона её не использует — она лишь попадает в логи и метрики |
| `ephemeral` | таблица или отсутствует | не задано | Ротация случайного порта, чтобы порты не группировались. См. [`[listen.ephemeral]`](#listenephemeral) ниже |

**Пример:**

```toml
[[listen]]
id        = "0x00000001"
transport = "tls://0.0.0.0:9443"
tls_cert  = "/etc/veil/server.crt"
tls_key   = "/etc/veil/server.key"
advertise = "tls://node.example.com:9443"

[[listen]]
id        = "0x00000002"
transport = "ws://0.0.0.0:8080/veil"

# trusted-only obfs4 listener для семейного круга
[[listen]]
id          = "0x00000003"
transport   = "obfs4-tcp://0.0.0.0:5556"
visibility  = "trusted"
psk_file    = "/etc/veil/family.psk"
group_label = "family"
```

### `[listen.ephemeral]`

Меняет порт прослушивания случайным образом по расписанию, чтобы порты не группировались (в стиле snowflake).
Демон перепривязывается к свежему порту из `range` каждые `rotation`, а пиры узнают новый URI из подписанной рассылки `TransportMigrationNotify`.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `range` | `[u16, u16]` | — | Диапазон портов, оба конца включительно, например `[10000, 60000]`. Узкий диапазон помогает имитировать конкретный протокол (`[3306, 3306]` — MySQL-SSL). **Обязательно** |
| `rotation` | `string` (duration spec) | — | Как часто менять порт: `"30s"`, `"5m"`, `"3h"`, `"7d"`. **Обязательно** |
| `bind_retries` | `u32` | `64` | Сколько попыток привязки делать при коллизии (`EADDRINUSE`). 0 = одна попытка |
| `grace_period` | `string` (duration spec) | `"30m"` | Сколько старый слушатель живёт после ротации, доводя начатые рукопожатия, прежде чем его закроют |

**Ограничения:**

- Работает только для слушателей `obfs4-tcp://` (или другого транспорта, чей URI поддерживает `with_host_port`).
- Нужна личность Ed25519 — кадр `TransportMigrationNotify` подписывается через ed25519-dalek; гибрид Falcon-512 + Ed25519 пока не поддерживается.
- Если перепривязка к новому порту не удалась, пишется предупреждение, а старый слушатель продолжает работать. Пиры, чьи кэши уже указывают на новый URI, идут запасным путём через DHT.

**Пример:**

```toml
[[listen]]
id        = "0x00000004"
transport = "obfs4-tcp://0.0.0.0:5556"   # стартовый порт (после первой ротации игнорируется)
psk_file  = "/etc/veil/ephemeral.psk"

[listen.ephemeral]
range         = [50000, 60000]
rotation      = "1h"
grace_period  = "30m"
bind_retries  = 64
```

**Логи и метрики:** при каждой ротации демон пишет структурированные логи на уровне info:

- `listen.rotation.spawned` — при старте, подтверждает, что задача ротатора поднялась
- `session.migration.notify.applied` — на стороне пира, когда он получил и применил рассылку
- `listen.rotation.swap_sent` — на ротирующем узле, после успешной перепривязки
- `listen.swap` — цикл приёма переключился на новый слушатель
- `listen.rotation.rebind_failed` (warn) — новая привязка не удалась; старая продолжает работать
- `listen.rotation.bind_failed` (warn) — ротатор не смог выбрать порт из диапазона

### `[listen.on_demand]`

Слушатель по запросу привязывает порт **только когда его попросят**, а не на старте.
Обычно `ss -tlnp` не показывает ничего; порт открывается лишь после успешного
PoW-рукопожатия, обслуживает ограниченное число сессий (или до истечения TTL) и
закрывается сам.

**Требования:**

- `visibility = "stealth"` обязательно (иначе проверка конфига выдаст ошибку при старте)
- Личность узла Ed25519 (гибрид Falcon-512 на этом слое не поддерживается)
- **Несколько stealth-слушателей** на узел поддерживаются (анонс по кругу; общеузловые `pow_difficulty` / `rate_limit` / `max_concurrent` должны совпадать у всех)

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `range` | `[u16, u16]` | — | Диапазон портов, оба конца включительно, для привязки по запросу. **Обязательно** |
| `pow_difficulty` | `u32` | — | Требуемая сложность PoW в ведущих нулевых битах BLAKE3. Production: 24 (~16M попыток ≈ 0.5 сек CPU). Минимум 8. **Обязательно** |
| `ttl` | `string` (duration) | — | TTL слота: `"5m"`, `"300s"`. По истечении задача приёма выходит и слушатель закрывается, даже если ни одной сессии не пришло. **Обязательно** |
| `max_concurrent` | `usize` | `16` | Максимум одновременных слотов по запросу. Не даёт оплаченному через PoW всплеску исчерпать таблицу дескрипторов |
| `rate_limit` | `string` (`"N/period"`) | `"3/h"` | Лимит на одного запрашивающего: `"3/h"` (3 выдачи в час на открытый ключ), `"1/m"`, `"10/30s"` |
| `max_accepts` | `usize` | `1` | Сколько сессий слот принимает до выхода из работы. 1 = одноразовая встреча |
| `bind_retries` | `u32` | `64` | Попыток привязки при EADDRINUSE |

**Пример:**

```toml
[[listen]]
id        = "0x00000005"
transport = "obfs4-tcp://example.com:0"   # port игнорируется для stealth
visibility = "stealth"
advertise = "obfs4-tcp://example.com"      # advertise_host для composing response URI

[listen.on_demand]
range          = [50000, 60000]
pow_difficulty = 24
ttl            = "5m"
max_concurrent = 16
rate_limit     = "3/h"
max_accepts    = 1
```

**Логи (info-уровень):**

- `rendezvous.controller.wired` — при старте, подтверждает, что контроллер привязан к диспетчеру
- `rendezvous.request.rejected reason=<кат>` — запрос отклонён (категории: decode, verify, not_our_target, rate_limited, concurrency_exhausted, bind_failed)
- `rendezvous.response.sent peer_id=<8 hex> new_port=<N>` — подписанный ответ отправлен инициатору
- `rendezvous.on_demand.listener.spawned listen_id=<id> local_addr=<addr> ttl_remaining=<sec> accepts_remaining=<N>` — слушатель по запросу поднят
- `rendezvous.on_demand.scanner_dropped` — соединение с забаненного IP отброшено до рукопожатия
- `rendezvous.on_demand.budget_exhausted` — все `max_accepts` слотов израсходованы, задача приёма выходит
- `rendezvous.on_demand.listener.ttl_or_shutdown` — истёк TTL или останавливается среда выполнения
- `rendezvous.on_demand.listener.exited` — последняя запись перед закрытием слушателя

**Prometheus metrics (Slice 7):**

- `veil_rendezvous_requests_received_total` (counter) — всего запросов получено
- `veil_rendezvous_requests_granted_total` (counter) — выдано подписанных ответов
- `veil_rendezvous_requests_rejected_decode_total` (counter)
- `veil_rendezvous_requests_rejected_verify_total` (counter)
- `veil_rendezvous_requests_rejected_not_our_target_total` (counter)
- `veil_rendezvous_requests_rejected_rate_limit_total` (counter)
- `veil_rendezvous_requests_rejected_concurrency_total` (counter)
- `veil_rendezvous_requests_rejected_bind_failed_total` (counter)
- `veil_rendezvous_slots_in_use` (gauge) — текущее число активных слушателей по запросу

Доля выдач — `granted / received`. Высокий `rejected_verify_total` при низком `granted` означает одно из двух: клиенты вычисляют слишком слабый PoW (поднимите `pow_difficulty`) либо кто-то подделывает запросы (и слои защиты от злоупотреблений делают своё дело). Высокий `rejected_concurrency_total` означает, что `max_concurrent` слишком тесный для нормальной нагрузки.

**Маршрутизация через посредника (готово — Slice 6).** Запрашивающий без открытой OVL1-сессии с целью достигает её через посредник-relay в PEX/DHT (`RecursiveQuery`), поэтому stealth-слушатель без открытого порта достижим сквозным образом, а не просто «прицеплен к пути диспетчеризации».

**Ещё в работе:**

- **Сквозные интеграционные тесты.** Slice 8.

---

## `[[bootstrap_peers]]`

Bootstrap-пиры наполняют DHT-таблицу маршрутизации при первом старте узла. Используются только при старте: узел выполняет FIND_NODE(self), затем сессия закрывается — если только этот пир не указан ещё и в `[[peers]]`.

В отличие от `[[peers]]`, соединения с bootstrap-пирами не держатся открытыми.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `transport` | `string` | — | URI транспорта (см. [Формат URI транспортов](#формат-uri-транспортов)). **Обязательно** |
| `public_key` | `string` | — | Открытый ключ bootstrap-узла (base64). **Обязательно** |
| `nonce` | `string` | `"AAAAAA=="` | PoW-нонс bootstrap-узла |
| `algo` | enum | `"ed25519"` | Алгоритм подписи. Значения: `"ed25519"`, `"falcon512"`, `"ed25519+falcon512"`, `"ed25519+falcon1024"` (последние два — постквантовые гибриды) |
| `tls_cert` | `string` или отсутствует | не задано | PEM-сертификат (для TLS-транспорта) |
| `tls_ca_cert` | `string` или отсутствует | не задано | CA-сертификат для проверки |

**Пример:**

```toml
[[bootstrap_peers]]
transport  = "tcp://bootstrap1.example.com:9000"
public_key = "MCowBQYDK2VwAyEA..."
nonce      = "AAAAAA=="

[[bootstrap_peers]]
transport  = "tcp://bootstrap2.example.com:9000"
public_key = "MCowBQYDK2VwAyEB..."
```

---

## `[metrics]`

Prometheus-экспортер метрик (HTTP). Необязательный — без этой секции ничего не экспортируется.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `listen` | `string` | — | Transport-URI для HTTP-сервера метрик. Схема **обязательна**, например `"tcp://0.0.0.0:9090"` (голый `host:port` отвергается). Обязателен, когда секция присутствует |
| `path` | `string` или отсутствует | `"/metrics"` | HTTP-путь для сбора метрик |
| `auth_token` | `string` или отсутствует | не задано | Bearer-токен для сбора метрик. Если задан, запросы без него отвергаются |
| `allow_unauthenticated_remote_metrics` | `bool` | `false` | Разрешить сбор метрик не из loopback без токена. По умолчанию `false` — удалённый сбор требует `auth_token` |

**Пример:**

```toml
[metrics]
listen = "tcp://0.0.0.0:9090"
path   = "/metrics"
```

---

## `[transport]`

Настройки транспортного уровня и средства обхода цензуры (уход от DPI). Все
ключи необязательны.

> **Бэкенд TLS.** Бинарник `veil-cli` по умолчанию использует бэкенд
> BoringSSL (cargo-feature `tls-boring`, в составе `default = ["rocksdb-cold",
> "tls-boring"]`). Он формирует Chrome-подобный отпечаток JA3/JA4 в TLS
> ClientHello и умеет его ротировать. Бэкенд `rustls` — запасной путь
> при сборке `--no-default-features`; он не умеет менять ClientHello, поэтому
> подсекция `[transport.tls_fingerprint]` на нём игнорируется.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `default_sni` | `string` или отсутствует | не задано | Хостнейм SNI по умолчанию в TLS ClientHello, когда исходящий URI не задаёт `?sni=...`, а цель не loopback. Задайте что-то вроде `"www.google.com"` — и DPI на пути увидит популярный домен вместо настоящего хостнейма узла. Если не задано, в качестве SNI используется хост цели |
| `obfs4_psk_file` | `string` (путь) или отсутствует | не задано | Путь к файлу с pre-shared key obfs4 (32 байта, base64 в одну строку). Если задан, включает транспорт `obfs4-tcp://`: сервер проверяет MAC на входящих рукопожатиях, клиент добавляет MAC в исходящие. Единый сетевой PSK. Если не задано, транспорт `obfs4-tcp` выключен |
| `webtunnel_secret_path` | `string` или отсутствует | не задано | Секретный путь webtunnel (например `/_t/random-32-chars`). Включает режим туннеля на серверной стороне транспорта `webtunnel-wss://` |
| `webtunnel_auth_token_file` | `string` (путь) или отсутствует | не задано | Файл с токеном авторизации webtunnel (32 случайных байта в base64). Передаётся в заголовке `X-Veil-Auth` рядом с секретным путём |
| `webtunnel_decoy_dir` | `string` (путь) или отсутствует | не задано | Каталог с приманкой webtunnel: статические файлы, которые отдаются пробам, не совпавшим с секретным путём или авторизацией. Хорошо подойдёт снимок какого-нибудь нейтрального сайта. Если не задано, отдаётся минимальная встроенная HTML-страница |
| `webtunnel_response_floor_ms` | `int` (мс) или отсутствует | отсутствует ⇒ `40` (вкл.) | Порог времени ответа против проб. Сервер придерживает любой ответ — и апгрейд туннеля `101`, и приманку — пока с момента чтения запроса не пройдёт хотя бы столько миллисекунд, чтобы проба не могла отличить реальную точку туннеля от обычной приманки по задержке. **Включён по умолчанию на 40 мс с audit cycle-9** (отсутствует ⇒ 40); задайте явный `0`, чтобы отключить, или большее значение выше худшего времени выборки приманки (для приманки-прокси — выше задержки бэкенда), иначе приманка может выйти за порог. Добавляет до стольких же миллисекунд к задержке рукопожатия |
| `outbound_socks_fallback_proxy` | `string` или отсутствует | не задано | URL SOCKS-прокси, на который можно опереться, когда прямой дозвон раз за разом не удаётся (блокировка на уровне AS, перехват маршрута провайдером). Формат `socks5://127.0.0.1:9050` (локальный Tor) или `socks5://proxy.example:1080`. Если не задано, пробуются только прямые соединения |
| `bandwidth_mimicry_enabled` | `bool` | `false` | Имитация профиля пропускной способности (P2 #7). Пока это **заготовка**: поле распознаётся, но слой формирования трафика ещё не подключён. Установка в `true` без `experimental_allow_noop_mimicry` — ошибка валидации (fail-closed) |
| `bandwidth_mimicry_profile` | `string` или отсутствует | не задано | Имя профиля для `bandwidth_mimicry_enabled`: `"chrome-browsing"`, `"cdn-download"`, `"interactive-chat"`. Пока тоже заготовка |
| `experimental_allow_noop_mimicry` | `bool` | `false` | Подтверждает, что `bandwidth_mimicry_enabled` сейчас пустая заготовка, и соглашается запустить демон без настоящей имитации. Обязателен вместе с `bandwidth_mimicry_enabled = true` |
| `obfs4_accept_variants` | `[string]` | `[]` | **Аварийный выключатель, серверная сторона**: какие варианты протокола obfs4 принимать, в порядке приоритета. Пусто (разрешается в `["v1"]`) сохраняет поведение до Phase 2. Значения: `"v1"`, `"v2"` |
| `obfs4_client_variant` | `string` или отсутствует | не задано | **Аварийный выключатель, клиентская сторона**: вариант протокола obfs4 для исходящих `obfs4-tcp://`. Если не задано, разрешается в `v1`. Значения: `"v1"`, `"v2"`. Переключайте на `"v2"` только после того, как у всех целевых серверов `obfs4_accept_variants` включает `v2` |

### `[transport.rotation]`

Ротирует транспортные соединения по расписанию. Периодически закрывает и заново
создаёт нижележащее TCP/TLS-соединение каждой сессии, чтобы DPI не мог
классифицировать поток по времени его жизни (эвристика «эта HTTPS-сессия живёт
6 часов — это VPN» теряет сигнал). При рукопожатии каждая сессия берёт случайное
время жизни из диапазона `[min_lifetime_secs, max_lifetime_secs]`. Секция
**всегда сериализуется** — как средство обхода цензуры, оператор должен видеть
её в своём конфиге.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `min_lifetime_secs` | `i64` | `1800` | Наименьшее время жизни сессии в секундах (30 мин). `-1` выключает весь механизм ротации. Положительные значения меньше 60 отвергаются валидацией |
| `max_lifetime_secs` | `i64` | `3600` | Наибольшее время жизни сессии в секундах (1 час). `-1` выключает ротацию. Должно быть `>= min_lifetime_secs`, когда оба положительны |

### `[transport.tls_fingerprint]`

Управляет отпечатком TLS ClientHello на исходящих `tls://` / `wss://`
соединениях. Действует **только на сборках с `tls-boring`** — бэкенд `rustls`
не умеет менять ClientHello и игнорирует эту секцию. Секция **всегда
сериализуется**; как и `[transport.rotation]`, это средство обхода цензуры,
поэтому остаётся видимым в конфиге.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `mode` | enum | `"rotate"` | Как выбирается отпечаток: `"pinned"` (всегда `profile`), `"rotate"` (перебирать профили из `rotation` на свежих соединениях, пока одно не завершит рукопожатие), `"random"` (свежий случайный ClientHello каждый раз). По умолчанию `"rotate"` — переживает блокировки: когда один JA3 заблокирован, узел переходит к следующему |
| `profile` | enum | `"chrome"` | Профиль для режима `"pinned"`. Токены профилей: `chrome`, `firefox`, `safari`, `ios`, `android`, `random` |
| `rotation` | `[string]` | `["chrome", "firefox", "safari"]` | Упорядоченный список профилей для перебора в режиме `"rotate"` |
| `sticky` | `bool` | `true` | В режиме `"rotate"` оставаться на последнем профиле, завершившем рукопожатие, вместо того чтобы начинать перебор заново |

### `[transport.tls_client]`

Хранилище доверия для **исходящего** TLS узла (HTTPS-бутстрап, webtunnel). Необязательно.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `connect_timeout_ms` | `u64` или отсутствует | не задано | Тайм-аут (время ожидания) подключения для исходящего TLS, мс |
| `use_system_roots` | `bool` | `false` | Добавить CA-бандл Mozilla webpki-roots в клиентское хранилище доверия. По умолчанию `false` — veil доверяет только запиненным оператором CA через `trusted_ca_file`. Ставьте `true` для mesh-узлов, ходящих к публично-сертифицированным хостам |
| `trusted_ca_file` | `string` или отсутствует | не задано | PEM-файл с запиненными оператором CA, которым доверять |

**Пример:**

```toml
[transport]
default_sni                    = "www.google.com"
obfs4_psk_file                 = "/etc/veil/obfs4.psk"
outbound_socks_fallback_proxy  = "socks5://127.0.0.1:9050"

[transport.rotation]
min_lifetime_secs = 1800
max_lifetime_secs = 3600

[transport.tls_fingerprint]
mode     = "rotate"
rotation = ["chrome", "firefox", "safari"]
sticky   = true
```

---

## `[mesh]`

Настройки локальной UDP-сети mesh — обнаружения соседей в пределах одного сетевого сегмента. Необязательная.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `bind_addr` | `string` | — | UDP-адрес для realm-слушателя, например `"0.0.0.0:9100"`. **Обязательно** при наличии секции |
| `realm_id` | `string` | — | 32 hex-символа (16 байт) — идентификатор realm. **Обязательно** |
| `beacon_addr` | `string` | `"255.255.255.255:9100"` | Broadcast/multicast-адрес для обнаружения по маякам. **Порт** — последний оставшийся сигнал формы трафика, который выдаёт маяк (размер и период уже скрыты, когда задан `realm_psk`, C-03) — на враждебном LAN выберите нестандартный порт (одинаковый у всех участников realm) |
| `autodiscover_gateway` | `bool` | `true` | Автоматически подключаться к gateway-узлам, найденным через mesh-маяки |
| `autodiscover_max_concurrent` | `usize` | `3` | Сколько исходящих сессий к автообнаруженным gateway держать одновременно |
| `beacon_dedup_window_secs` | `u64` | `3` | Сколько секунд игнорировать повторные маяки от одного источника. `0` выключает дедупликацию |
| `autodiscover_persist_path` | `string` или отсутствует | не задано | Куда сохранять таблицу `AutoDiscoveredPeers`. Восстанавливается при старте, чтобы ближайшие gateway были известны ещё до первого маяка |
| `advertise_role_in_beacon` | `bool` | `false` | При `true` узел анонсирует свои role-флаги (`IS_GATEWAY` / `IS_RELAY` / `HAS_INTERNET`) в mesh-маяке — что нужно пирам с `autodiscover_gateway`, чтобы распознать его как gateway. По умолчанию `false` (C-03): маяк несёт `role_flags = 0`, поэтому пассивный наблюдатель в локальной сети не может выделить узел как gateway/relay (сигнал для нацеливания/цензуры). Стабильный `node_id` транслируется в любом случае |
| `realm_psk` | `string` или отсутствует | не задан | **Необязательная обфускация UDP.** Pre-shared key в base64 (≥ 16 байт после декодирования). Если задан, mesh-датаграммы типа **DATA** **и discovery-маяки** заворачиваются в AEAD (`veil-udp-obfs`: ChaCha20-Poly1305, свежий случайный nonce + случайный паддинг на каждую датаграмму) — пассивный наблюдатель DPI/LAN видит только меняющийся шифртекст; скрыты и mesh-фрейминг, **и стабильный `node_id` / role-флаги / адрес подключения в маяках** (закрывает C-03; обнаружение тогда требует PSK, как и ожидается для защищённого realm). Ключ общий для realm (выводится по HKDF из PSK и `realm_id`); **все участники realm должны иметь одинаковый PSK**, розданный вне сети. Если не задан (по умолчанию) → mesh и маяки открытым текстом, поведение байт-в-байт неизменно. Заданный, но некорректный или слишком короткий PSK **отключает mesh**, а не откатывается молча на открытый текст |

**Пример:**

```toml
[mesh]
bind_addr                  = "0.0.0.0:9100"
realm_id                   = "deadbeefcafebabedeadbeefcafebabe"
autodiscover_gateway       = true
autodiscover_max_concurrent = 5
autodiscover_persist_path  = "/var/lib/veil/autodiscover.bin"
# realm_psk                = "BASE64_PRESHARED_KEY"  # опционально: AEAD-обфускация DATA-датаграмм (≥16 байт, общий на realm)
```

---

## `[mailbox]`

Настройки mailbox — где сообщения ждут получателей, которые сейчас не в сети.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `false` | Главный выключатель — узел держит mailbox только если вы его включили |
| `quota_per_receiver_bytes` | `u64` | `0` (значение крейта по умолчанию) | Квота хранения на получателя, байт. `0` = встроенное значение по умолчанию |
| `quota_global_bytes` | `u64` | `0` (значение крейта по умолчанию) | Глобальная квота на relay, байт. `0` = встроенное значение по умолчанию |
| `quota_per_sender_bytes` | `u64` | `0` (значение крейта по умолчанию ≈ 10 MiB) | Квота на отправителя, байт. `0` = встроенное значение по умолчанию; `u64::MAX` фактически отключает учёт |
| `ttl_secs` | `u64` | `0` (значение крейта по умолчанию 7 дней) | Сколько живёт хранимый блоб, в секундах. `0` = встроенное значение по умолчанию |
| `rate_limit_per_minute` | `u32` | `0` (значение крейта по умолчанию) | Лимит PUT на получателя в минуту. `0` = встроенное значение по умолчанию |
| `require_capability_token` | `bool` | `false` | При `true` PUT без токена отвергаются с `CapabilityRequired` |
| `[mailbox.push]` | таблица | отсутствует | Учётные данные push-провайдера (FCM / APNs). Если её нет, используется диспетчер только-в-лог — отправки логируются, без обращения к API провайдера |

**Пример:**

```toml
[mailbox]
enabled                  = true
quota_per_receiver_bytes = 67108864   # 64 MiB
ttl_secs                 = 604800     # 7 дней
require_capability_token = true
```

### `[mailbox.push]`

Учётные данные провайдера push-уведомлений (FCM / APNs). Если оставить пустым, демон откатывается на диспетчер только-в-лог — отправки логируются, без обращения к провайдеру.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `fcm_credentials_path` | `string` | `""` | Путь к service-account JSON Firebase Cloud Messaging |
| `apns_p8_path` | `string` | `""` | Путь к `.p8`-ключу подписи APNs |
| `apns_key_id` | `string` | `""` | Key ID APNs |
| `apns_team_id` | `string` | `""` | Team ID разработчика Apple |
| `apns_bundle_id` | `string` | `""` | Bundle ID приложения (topic APNs) |
| `apns_environment` | `string` | `"production"` | Окружение APNs: `"production"` или `"sandbox"` (пусто ⇒ production) |
| `require_wake_hmac` | `bool` | `false` | Запретить устаревший **неаутентифицированный** wake-пуш. Пробуждение аутентифицировано (несёт `ts ‖ content_id ‖ HMAC`), только если получатель загрузил запечатанный конверт `WakeHmacKey`; иначе реле откатывается к «wake-only»-пушу с пустой нагрузкой, который может подделать любой, кто узнал push-токен (или может инициировать PUT в mailbox), чтобы будить устройство (разряд батареи / помеха). При `true` реле **отбрасывает** такие пуши вместо отправки неаутентифицированного пробуждения — поэтому получатель должен включить wake-HMAC, чтобы его будили. По умолчанию `false` ради обратной совместимости; операторам, контролирующим свой парк клиентов, стоит включить. Когда выключено, демон пишет предупреждение при старте |

---

## `[ipc]`

IPC-сервер, через который локальные приложения подключаются по Unix-сокету.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `false` | Включить IPC-сервер |
| `socket_uri` | `string` или отсутствует | `~/.veil/app.sock` | Точка подключения IPC. Принимает Unix-путь / `unix:///abs/path` или `tcp://127.0.0.1:0?runtime_dir=...` (TCP-loopback — путь для Windows) |
| `e2e_key_ttl_secs` | `u64` | `3600` | Сколько секунд держатся в кэше ML-KEM-768-ключи инкапсуляции пиров. После истечения свежий `RouteRequest/RouteResponse` забирает новый ключ |
| `app_socket_dir` | `string` или отсутствует | не задано | Каталог, где узел открывает дополнительный Unix-сокет на приложение, `{app_socket_dir}/{hex(app_id)}.sock`, для IPC в рамках приложения |

**Пример:**

```toml
[ipc]
enabled     = true
socket_uri = "/run/veil/app.sock"
e2e_key_ttl_secs = 1800
```

---

## `[priority_weights]`

Веса Weighted Round Robin (WRR) для четырёх классов трафика в исходящем планировщике.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `realtime` | `u32` | `8` | Вес для REALTIME-трафика (голос, интерактив с жёстким RT) |
| `interactive` | `u32` | `4` | Вес для INTERACTIVE-трафика (обычный интерактив) |
| `bulk` | `u32` | `2` | Вес для BULK-трафика (передача файлов) |
| `background` | `u32` | `1` | Вес для BACKGROUND-трафика (фоновая синхронизация) |

На каждые `background` фреймов BACKGROUND узел отправляет `realtime` фреймов класса REALTIME.

**Пример:**

```toml
[priority_weights]
realtime    = 16
interactive = 8
bulk        = 4
background  = 1
```

---

## `[proxy]`

Прокси-возможности veil-узла.

### `[proxy.socks5]`

SOCKS5-прокси: узел принимает SOCKS5 CONNECT и туннелирует TCP через veil к exit-узлу.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `false` | Включить SOCKS5-слушатель |
| `listen` | `string` | `"127.0.0.1:1080"` | TCP-адрес для SOCKS5-слушателя |
| `exit_node_id` | `string` или отсутствует | не задано | Запинить exit по hex node_id — SOCKS5-трафик туннелируется на этот узел. Если не задан, exit выбирается динамически |

### `[proxy.exit]`

Exit proxy: узел принимает veil proxy-connect стримы и открывает для них исходящие TCP-соединения.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `false` | Включить exit proxy. При `true` этот узел пересылает соединения к внешним TCP-адресам |
| `allow_private` | `bool` | `false` | Разрешить exit-соединения к приватным/RFC1918 диапазонам (10/8, 172.16/12, 192.168/16, loopback). По умолчанию `false` — заблокировано, как защита от SSRF |

**Пример:**

```toml
[proxy.socks5]
enabled = true
listen  = "127.0.0.1:1080"

[proxy.exit]
enabled = true
```

---

## `[tun]`

> **Перенесено.** TUN/TAP veil-VPN теперь живёт в отдельном бинарнике
> **`ogate`** и настраивается своим `ogate.toml` (список разрешённых `peers[]`
> по сетям, `iface_name`, `mode`, `mtu`, …). В основном конфиге узла секции
> `[tun]` больше нет — см. **[ogate.md](ogate.md)**.

---

## `[session]`

Настройки сессионного уровня: keepalive, тайм-аут простоя, очереди.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `keepalive_interval_secs` | `u64` | `30` | Как часто слать keepalive-фреймы, в секундах. `0` их выключает |
| `idle_timeout_secs` | `u64` | `90` | Закрыть сессию, если за это окно не пришло ни одного фрейма. Должен быть > `keepalive_interval_secs` |
| `max_concurrent` | `usize` | `1000` | Сколько OVL1-сессий держать открытыми одновременно |
| `max_per_ip` | `usize` | `32` | Сколько входящих сессий допускать с одного IP-адреса |
| `max_pending_responses` | `usize` | `256` | Сколько ожидающих RPC-ответов держать на сессию. Всё сверх — отбрасывается |
| `pending_response_ttl_ms` | `u64` | `30000` | Сколько живёт слот ожидающего ответа, в мс. Устаревшие вытесняются |
| `tx_queue_depth` | `usize` | `4096` | Размер канала исходящих фреймов на сессию. При переполнении фреймы отбрасываются |
| `outbox_depth` | `usize` | `256` | Размер RPC outbox на сессию. При полном канале `send_request()` возвращает `None` |
| `max_frame_body_bytes` | `u32` | 1 МиБ | Наибольший допустимый размер тела фрейма; фреймы крупнее отвергаются. Жёсткий потолок: 16 МиБ |
| `qos_weights` | `[u8; 4]` | `[8, 4, 2, 1]` | WRR-веса для классов `[RealTime, Interactive, Bulk, Background]` внутри сессии |
| `rt_queue_len` | `usize` | `64` | Глубина очереди REALTIME на сессию. При переполнении фреймы отбрасываются |
| `bg_queue_len` | `usize` | `256` | Глубина очереди BACKGROUND на сессию. При переполнении фреймы отбрасываются |
| `rekey_bytes_threshold` | `u64` | 128 ГиБ (`137_438_953_472`) | Сменить ключи, когда через сессию прошло столько байт |
| `rekey_time_threshold_secs` | `u64` | 32 дня (`2_764_800`) | Сменить ключи, когда столько прошло с прошлой смены ключей или старта сессии |
| `max_per_subnet` | `usize` | `64` | Сколько входящих сессий допускать из одной подсети /24 (IPv4) или /48 (IPv6) |
| `battery_threshold_low` | `u8` | `20` | Процент батареи, на/ниже которого включается «низкое» масштабирование keepalive |
| `battery_threshold_medium` | `u8` | `50` | Процент батареи, на/ниже которого включается «среднее» масштабирование keepalive |
| `battery_keepalive_scale_low` | `f32` | `4.0` | Множитель keepalive-интервала при батарее ≤ `battery_threshold_low` |
| `battery_keepalive_scale_medium` | `f32` | `2.0` | Множитель keepalive-интервала при батарее ≤ `battery_threshold_medium` |
| `battery_sync_threshold` | `u8` | `15` | Процент батареи, ниже которого фоновая синхронизация откладывается |
| `allowed_peer_algos` | `[enum]` | `[]` | Список разрешённых алгоритмов подписи пиров, принимаемых при рукопожатии (`"ed25519"`, `"falcon512"`, гибриды). Пусто = принимать все поддерживаемые |

**Пример:**

```toml
[session]
keepalive_interval_secs    = 15
idle_timeout_secs          = 60
max_concurrent             = 2048
max_per_ip                 = 64
tx_queue_depth             = 8192
max_frame_body_bytes       = 2097152        # 2 МиБ
rekey_bytes_threshold      = 68719476736    # 64 ГиБ — чаще ротировать ключи
rekey_time_threshold_secs  = 604800         # 7 дней
```

### `[session.padding]`

Формирует исходящий трафик, чтобы он сопротивлялся снятию отпечатков. Необязательно.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `mode` | enum | `"adaptive"` | Режим паддинга: `"adaptive"` (дополнять до размерных корзин), `"none"` (выкл), `"full"` (максимальный паддинг) |
| `jitter_ms` | `u32` | `0` | Наибольшая случайная задержка (мс), добавляемая к каждому исходящему кадру. `0` = без джиттера |
| `cover_interval_ms` | `u32` | `0` | Промежуток (мс) между cover-кадрами (пустышками), пока сессия простаивает. `0` = без cover-трафика |

---

## `[hot_standby]`

Держит второй транспорт наготове, чтобы отказавший основной можно было подменить, не обрывая сессию. Необязательно.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `false` | Включить горячую подмену транспорта из резерва |
| `handoff_timeout_secs` | `u64` | `5` | Сколько даётся на завершение передачи, прежде чем её отменят |
| `max_swaps_per_minute` | `u32` | `4` | Предел подмен транспорта в минуту, чтобы не было дребезга |
| `auto_trigger_after_write_errors` | `u32` | `3` | Сколько ошибок записи подряд на основном автоматически запускают подмену |

---

## `[gateway]`

Настройки gateway (attachment records для leaf-узлов). Только для Core-узлов.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `true` | Включить gateway (attachment records для leaf-узлов). На Core-узле можно отключить |
| `attachment_lease_ttl_secs` | `u64` | `300` | Сколько живёт attachment-lease без keepalive, в секундах |
| `keepalive_interval_secs` | `u64` | `60` | Как часто leaf шлёт свой keepalive на core, в секундах. `0` его выключает (не рекомендуется в продакшене) |

**Пример:**

```toml
[gateway]
attachment_lease_ttl_secs = 600
keepalive_interval_secs   = 120
```

---

## `[nat]`

Прохождение NAT (hole punching, с запасным путём через relay).

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `true` | Включить прохождение NAT. Ставьте `false` только когда все пиры доступны напрямую |
| `punch_timeout_ms` | `u64` | `3000` | Общий deadline для discovery mapping, signaling, UDP punch и QUIC до перехода на запасной relay |
| `stun_servers` | `[string]` | `[]` | Внешние STUN-серверы (`"host:port"`, RFC 5389). Если список пуст, адрес определяется через сам veil — core-узел отражает источник |
| `relay_enabled` | `bool` | `true` | Разрешить запасной путь через relay, когда hole-punch не удался |
| `udp_reflectors` | `[string]` | `[]` | Устаревающий статический fallback. Обычно пуст: аутентифицированные живые пиры сами объявляют порты своих reflector'ов |
| `udp_reflector_bind` | `string?` | не задан | Необязательный override bind-адреса. Core-узел автоматически обслуживает bounded reflector на `0.0.0.0:39999`; Leaf его не запускает |

**Пример:**

```toml
[nat]
enabled          = true
punch_timeout_ms = 5000
relay_enabled    = true
stun_servers     = ["stun.l.google.com:19302", "stun1.l.google.com:19302"]
```

Core-узлы запускают reflector в **том же процессе** и объявляют его живой порт
в аутентифицированном ATTACH сессии. Клиент объединяет порт с IP уже
аутентифицированного транспортного соединения, поэтому пир не может направить
UDP-пробы на посторонний хост. До восьми живых объявлений опрашиваются вместе,
побеждает первый корректный ответ; старый статический список используется
только как fallback. Поэтому packaged-сборки xVeil больше не содержат адрес
reflector'а одного оператора.

Стандартный порт — UDP `39999`; оператору достаточно разрешить его в firewall.
Override нужен только при конфликте портов:

```toml
[[listen]]
id = "0x00000003"
transport = "quic://0.0.0.0:39998"
advertise = "quic://203.0.113.7:39998"

[nat]
udp_reflector_bind = "0.0.0.0:39999"
```

Reflector использует отдельный UDP-порт, потому что сокетом QUIC-listener
владеет Quinn. Он принимает только фиксированные 64-байтные request/reply,
ограничен глобальным rate-limit, управляется runtime и не имеет отдельного
бинарника. Любой новый доступный Core-узел автоматически добавляет сети ещё
одного независимого оператора reflector'а.

---

## `[pow]`

Ограничитель скорости для `PowChallenge`-фреймов.

Имеет значение только когда `abuse.pow_min_difficulty > 0`.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `challenge_rate` | `f64` | `1.0` | Установившаяся скорость выдачи PoW-вызовов, на пира в секунду |
| `challenge_burst` | `f64` | `1.0` | Допустимый всплеск ограничителя PoW на пира. Всплеска в 1 хватает для легитимного потока `RouteRequest` |
| `challenge_window_secs` | `u64` | `300` | Скользящее окно, которое охватывает состояние ограничителя PoW, в секундах |

---

## `[connection]`

Исходящие переподключения и переключение gateway при отказе.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `reconnect_backoff_min_ms` | `u64` | `1000` | Наименьший интервал переподключения, в мс |
| `reconnect_backoff_max_ms` | `u64` | `300000` | Наибольший интервал переподключения, в мс (5 минут) |
| `prefer_internet_gateway` | `bool` | `true` | Отдавать предпочтение gateway с флагом `HAS_INTERNET` при маршрутизации к глобальным узлам. `false` использует ближайший gateway, есть у него доступ в интернет или нет |
| `exit_diversification` | `bool` | `false` | Выбирать exit-gateway взвешенно-случайно из топ-K кандидатов, а не всегда лучший — это снижает статистическое снятие отпечатков, ведь один жирный поток к одному IP бросается в глаза |
| `exit_diversification_top_k` | `u8` | `4` | Окно для `exit_diversification`: выбор из топ-K gateway по score |
| `reconnect_quiet_after_failures` | `u32` | `5` | После скольких неудач переподключения подряд логи каждой попытки понижаются с WARN до DEBUG (узел продолжает повторять и при восстановлении выдаёт `INFO peer.recovered`). `0` оставляет их на WARN навсегда |

**Пример:**

```toml
[connection]
reconnect_backoff_min_ms     = 500
reconnect_backoff_max_ms     = 60000
prefer_internet_gateway      = true
```

---

## `[capacity]`

Ограничения нагрузки (сброс нагрузки) для relay-узлов. `0` означает без ограничений.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `max_relay_sessions` | `usize` | `0` | Сколько relay-сессий держать одновременно. `0` = без ограничений |
| `max_total_sessions` | `usize` | `0` | Сколько всего сессий любого рода (relay + прямые). `0` = без ограничений |
| `tx_queue_high_watermark` | `f64` | `0.8` | Доля заполнения TX-очереди, при которой узел считается перегруженным (0.0–1.0) |
| `congestion_high` | `f64` | `0.8` | Порог congestion-score, выше которого узел перестаёт принимать новые relay-сессии |
| `congestion_low` | `f64` | `0.6` | Порог congestion-score, ниже которого узел снова начинает принимать relay-сессии (гистерезис) |
| `max_inbound_bandwidth_kbps` | `i64` | `10000000` | Суммарный лимит входящей полосы узла в kbps (по умолчанию 10 Гбит/с). `-1` = без лимита |
| `max_outbound_bandwidth_kbps` | `i64` | `10000000` | Суммарный лимит исходящей полосы узла в kbps. `-1` = без лимита |

**Пример:**

```toml
[capacity]
max_relay_sessions      = 500
max_total_sessions      = 1000
tx_queue_high_watermark = 0.75
congestion_high         = 0.75
congestion_low          = 0.5
```

---

## `[abuse]`

Защита от злоупотреблений: ограничение скорости, квоты mailbox, PoW, баны.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `rate_limit_fps` | `f64` | `200000.0` | Установившаяся скорость фреймов на пира (фреймов/сек) |
| `rate_limit_burst` | `f64` | `400000.0` | Квота всплеска фреймов на пира |
| `pow_min_difficulty` | `u32` | `16` | Ведущие нулевые биты в PoW для `RouteRequest`/`PowChallenge` (≈65k хэшей, <1 мс). `0` отключает (только для разработки); жёсткий потолок `MAX_POW_DIFFICULTY = 24` |
| `ban_threshold` | `u32` | `5` | Сколько нарушений протокола приводят к временному бану |
| `ban_initial_secs` | `u64` | `5` | Длительность первого бана (секунды) |
| `ban_step_secs` | `u64` | `5` | Добавляется к каждому следующему бану — он растёт шаг за шагом: N-й бан = `ban_initial_secs + N × ban_step_secs`, не выше `ban_max_secs` |
| `ban_max_secs` | `u64` | `3600` | Потолок растущей длительности бана (секунды) |

**Пример (production-настройки):**

```toml
[abuse]
rate_limit_fps     = 200000.0
rate_limit_burst   = 400000.0
pow_min_difficulty = 16
ban_threshold      = 3
ban_initial_secs   = 30
ban_step_secs      = 30
ban_max_secs       = 7200
```

---

## `[routing]`

Тонкая настройка плоскости маршрутизации.

### Основные параметры

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `route_probe_interval_secs` | `u64` | `30` | Как часто слать ROUTE_PROBE, в секундах |
| `reannounce_interval_secs` | `u64` | `30` | Как часто переобъявлять маршруты, в секундах |
| `route_cache_ttl_secs` | `u64` | `120` | Сколько живут записи в кэше маршрутов |
| `route_request_backoff_ms` | `[u64; 3]` | `[500, 1000, 2000]` | Backoff между повторами RouteRequest: [попытка0, попытка1, попытка2] мс |
| `partition_score_threshold` | `f64` | `0.2` | Значение `network_reachability_score` (0.0–1.0), ниже которого в лог пишется раздел сети. `0.0` выключает проверку |
| `route_seen_capacity` | `usize` | `4096` | Размер кэша дедупликации маршрутов |
| `route_seen_window_secs` | `u64` | `120` | Окно дедупликации маршрутов, в секундах |
| `max_gossip_hops` | `u8` | `2` | Максимальный TTL gossip-фреймов. Фреймы сверх этого счётчика прыжков отбрасываются |

### ECMP и redundant send

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `ecmp_score_band` | `f64` | `0.20` | Насколько score маршрута может отставать от лучшего, оставаясь в ECMP-группе. `0.0` выключает ECMP |
| `redundant_send` | `bool` | `false` | Отправлять критические фреймы сразу по двум лучшим путям. Срезает p99-латентность ценой удвоения трафика |

### Адаптивные probe-интервалы

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `probe_min_interval_secs` | `u64` | `5` | Наименьший интервал ROUTE_PROBE на шатком пути |
| `probe_max_interval_secs` | `u64` | `120` | Наибольший интервал ROUTE_PROBE на устойчивом пути |
| `probe_stability_threshold` | `f64` | `0.05` | Порог стабильности (`std_dev/mean` RTT). Ниже него путь считается стабильным и зондируется реже |

### Epidemic broadcast

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `epidemic_fanout` | `usize` | `3` | Скольким случайным соседям пересылается `EpidemicBroadcast` |
| `epidemic_max_payload` | `usize` | `4096` | Наибольший размер payload `EpidemicBroadcast`, в байтах |

### Battery-aware routing

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `battery_penalty_low` | `f64` | `3.0` | Штрафной множитель при критически низком заряде (< `battery_threshold_low` %) |
| `battery_penalty_medium` | `f64` | `0.5` | Штрафной множитель при среднем заряде (< `battery_threshold_medium` %) |
| `battery_threshold_low` | `u8` | `20` | Заряд (%), при котором применяется `battery_penalty_low` |
| `battery_threshold_medium` | `u8` | `40` | Заряд (%), при котором применяется `battery_penalty_medium` |

### Distributed tracing

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `trace_sample_rate` | `f64` | `0.01` | Доля исходящих DELIVERY_FORWARD фреймов, в которые внедряется `trace_id` (0.0 = ни одного, 1.0 = все) |
| `trace_buffer_size` | `usize` | `10000` | Размер кольцевого буфера записей trace-hop на узел |

### Персистентность

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `cache_persist_path` | `string` или отсутствует | не задано | Куда писать снапшот кэша маршрутов. `None` выключает |
| `cache_persist_interval_secs` | `u64` | `30` | Как часто пишется снапшот кэша маршрутов |
| `cache_persist_max_age_secs` | `u64` | `3600` | Какого возраста снапшот ещё можно загрузить. Устаревшие файлы игнорируются |
| `rtt_persist_path` | `string` или отсутствует | не задано | Куда писать снапшот RTT-таблицы |
| `rtt_persist_interval_secs` | `u64` | `60` | Как часто пишется снапшот RTT |
| `vivaldi_persist_path` | `string` или отсутствует | не задано | Куда сохранять координаты Vivaldi |
| `gateway_persist_path` | `string` или отсутствует | не задано | Куда сохранять (ранжированный) список gateway |
| `peer_pubkeys_persist_path` | `string` или отсутствует | не задано | Куда кэшировать открытые ключи известных пиров |
| `discovery_mode` | enum | `"public"` | Видимость, анонсируемая при рукопожатии. Значения: `"public"`, `"contacts_only"` |
| `target_labels` | `[string]` | `[]` | Операторские метки, анонсируемые для маршрутизации и выбора по меткам |
| `dht_fallback_timeout_ms` | `u64` | `10000` | Сколько ждать, в мс, прежде чем уйти на запасной DHT-поиск, когда прямой поиск маршрута застопорился |
| `dht_fallback_backpressure_threshold_pct` | `u8` | `75` | Процент заполнения очереди, выше которого запасные DHT-поиски притормаживаются |
| `dht_fallback_adaptive` | `bool` | `false` | Подстраивать тайм-аут запасного DHT-поиска на ходу по наблюдаемым задержкам |
| `dht_fallback_priority_mult` | `[u16; 2]` | `[50, 200]` | Множители приоритета `[floor, ceiling]` для трафика запасного DHT-поиска |
| `multi_path_enabled` | `bool` | `false` | Слать по нескольким непересекающимся путям параллельно, ради устойчивости |
| `max_parallel_paths` | `u8` | `2` | Сколько непересекающихся путей использовать при `multi_path_enabled` |
| `multi_path_min_priority` | `u8` | `1` (INTERACTIVE) | Несколько путей — только для трафика этого приоритета и выше |
| `relay_reputation_min_attempts` | `u32` | `10` | Сколько попыток через relay наблюдать, прежде чем включится понижение веса по репутации |
| `relay_reputation_threshold` | `f64` | `0.5` | Доля успехов, ниже которой relay понижается в весе |
| `relay_reputation_penalty` | `f64` | `2.0` | Множитель штрафа score для relay с низкой репутацией |
| `jitter_penalty_weight` | `f64` | `0.5` | Вес штрафа за RTT-джиттер в скоринге путей |
| `jitter_threshold_ms` | `u64` | `20` | Джиттер (мс), выше которого применяется штраф |
| `narrow_bandwidth_bulk_penalty` | `f64` | `2.0` | Множитель штрафа за маршрутизацию BULK-трафика по узким линкам |

**Пример:**

```toml
[routing]
route_probe_interval_secs  = 20
reannounce_interval_secs   = 20
route_cache_ttl_secs       = 180
ecmp_score_band            = 0.15
redundant_send             = true
trace_sample_rate          = 0.05
cache_persist_path         = "/var/lib/veil/routes.bin"
rtt_persist_path           = "/var/lib/veil/rtt.bin"
vivaldi_persist_path       = "/var/lib/veil/vivaldi.bin"
gateway_persist_path       = "/var/lib/veil/gateways.bin"
peer_pubkeys_persist_path  = "/var/lib/veil/pubkeys.bin"
```

---

## `[dht]`

Настройки DHT (Kademlia) — фонового поиска узлов и хранения значений.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `republish_interval_secs` | `u64` | `1800` | Как часто переопубликовываются DHT-записи (30 минут) |
| `cleanup_interval_secs` | `u64` | `60` | Как часто чистятся истёкшие DHT-записи |
| `participate` | `bool` | `true` | Участвовать в DHT-хранилище (принимать STORE/DELETE). `false` = только маршрутизация (FIND_NODE/FIND_VALUE) |
| `k` | `u8` | `20` | Kademlia k-bucket size — число контактов в ответе на FIND_NODE |
| `alpha` | `u8` | `3` | Kademlia α — параллельных запросов на раунд итеративного поиска |
| `max_rounds` | `u8` | `20` | Сколько раундов итеративного поиска пробовать, прежде чем сдаться |
| `find_node_timeout_ms` | `u64` | `2000` | Тайм-аут одного FIND_NODE/FIND_VALUE RPC, в мс |
| `vivaldi_weight` | `f64` | `0.3` | Насколько фактор топологии Vivaldi учитывается в рейтинге DHT-узлов. `0.0` = чистый XOR-порядок |
| `routing_persist_path` | `string` или отсутствует | не задано | Куда сохранять DHT-таблицу маршрутизации (k-bucket) |
| `values_persist_path` | `string` или отсутствует | не задано | Куда сохранять хранимые DHT-значения (периодический JSON-снимок всего хранилища) |
| `cold_store_path` | `string` или отсутствует | не задано | Каталог для дискового **холодного слоя RocksDB**, где лежат вытесненные DHT-значения. Когда задан (и бинарник собран с feature `rocksdb-cold` — включён по умолчанию для `veil-cli`), значения, вытесненные из горячего слоя в памяти, попадают в этот RocksDB-стор на диске вместо ограниченной холодной карты в памяти. Это переносит ограничение по числу записей с RAM на диск (выделенный DHT-узел тогда обслуживает >1M записей), а холодные записи переживают рестарт. В отличие от `values_persist_path` (периодический JSON-снимок), холодный слой — живая БД, обновляемая непрерывно. Если feature отсутствует или RocksDB не открылся, он игнорируется со строкой в логе при старте, и узел откатывается на холодный слой в памяти |
| `allow_unsigned_store` | `bool` | `false` | Принимать устаревшие **неподписанные** raw STORE. По умолчанию `false` (отвергаются). Включить обратно — мина для развёртывания, см. [OPERATIONS](OPERATIONS.md); при первом приёме один раз срабатывает предупреждение об устаревании |
| `max_store_entries` | `usize` | `25000` | Жёсткий лимит записей в DHT-сторе. Повышайте для выделенных DHT-сидов (например `250000`); чтобы выйти за RAM, сбрасывайте на диск через RocksDB-слой `cold_store_path` |
| `max_store_bytes` | `u64` или отсутствует | не задано | Необязательный лимит DHT-стора по байтам, вдобавок к `max_store_entries` |
| `per_origin_max_bytes` | `u64` или отсутствует | `1048576` (1 MiB) | Байтовый лимит на одного подписанта (Этап 11e) — ограничивает, сколько может хранить один origin, чтобы один подписант не забил стор. Отсутствует ⇒ дефолт 1 MiB (audit cycle-9; раньше было не задано). На выделенных seed-узлах задавайте больше явно (см. OPERATIONS) |
| `shard_filtering` | `bool` | `false` | По выбору: принимать STORE, только когда его ключ попадает в шард этого узла. По умолчанию `false`; станет включённым по умолчанию, когда сеть перевалит за ~1M узлов |

**Пример:**

```toml
[dht]
republish_interval_secs  = 3600
participate              = true
k                        = 20
alpha                    = 5
vivaldi_weight           = 0.5
routing_persist_path     = "/var/lib/veil/dht-routing.bin"
values_persist_path      = "/var/lib/veil/dht-values.bin"
cold_store_path          = "/var/lib/veil/dht-cold"
```

---

## `[pex]`

Peer Exchange — обнаружение пиров случайным блужданием. Необязательно, с разумными значениями по умолчанию.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `enabled` | `bool` | `true` | Включить обнаружение PEX случайным блужданием |
| `max_peers` | `usize` | `32` | Сколько пиров сохранять из обнаружения PEX |
| `walk_parallelism` | `u8` | `3` | Параллельных walk-запросов за раунд |
| `max_response_peers` | `u8` | `16` | Сколько пиров возвращать в одном PEX-ответе |

---

## `[anycast]`

Как разрешаются anycast-записи сервисов. Anycast-запись сопоставляет тег
сервиса (например, шард gateway/mailbox) с кандидатом `node_id`; поле `score`
записи **контролируется самим пиром**, поэтому без контроля допуска Sybil мог
бы опубликовать запись со `score = 0`, чтобы перетянуть трафик тега на себя,
или выдать себя за канонического провайдера чужого `node_id`.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `resolve_policy` | enum | `"signed_bound"` | Какие anycast-записи принимать. Значения: `"signed_bound"` (по умолчанию — подписанные и привязанные к владельцу), `"signed_only"` (отвергать неподписанные), `"best_effort"` (принимать любые — устаревшее, не рекомендуется) |
| `publish_timestamps` | bool | `true` | Публиковать записи этого узла на проводе v4 — с подписанным временем публикации. **Осознанный флаг-дей, см. ниже.** |

**`publish_timestamps` по умолчанию ВКЛЮЧЁН, и это решение, а не случайность.**
Anycast-записи одного тега сервиса лежат в одном значении DHT, и хранилище умеет
датировать только значение целиком: обновление любого провайдера сбрасывает срок
жизни всем записям внутри, поэтому ушедшего провайдера держат живым чужие
переобъявления. Запись v4 несёт собственный подписанный `issued_at` и стареет по
нему — это и закрывает дефект.

Читать v4 узел умеет безусловно: любая сборка с этим ключом принимает, сливает и
переобъявляет записи v4. ЗАПИСЬ — это флаг-дей, взятый сознательно 17.09.2026.
Резолвер на старой сборке не знает магию v4, обрывает обход записей на первой
такой записи, не сохраняет ничего и переписывает ключ только своей записью. Пока
сеть смешана, узел на этой сборке опустошает тег сервиса для всех, кто ещё не
обновился, а после встречного переобъявления разрушение становится взаимным.
Окно закрывается по мере обновления флота; альтернативой было выпустить
исправление спящим за переключателем, о котором никто не вспомнит.

Ставьте `publish_timestamps = false` на узле, который обязан оставаться читаемым
для пиров на старой сборке — например, на сиде, намеренно оставленном
совместимым на время поэтапной раскатки. Его записи тогда снова стареют по
времени записи общего блоба, то есть дефект сохраняется осознанно.

**Блокировка по умолчанию.** `signed_bound` безопасен по умолчанию: запись
принимается, только если она несёт корректную подпись владельца **и** привязана
к рекламирующему узлу (`BLAKE3(owner_pubkey) == node_id`), то есть узел может
рекламировать только *свой* id. Это закрывает подделку записей и подмену
node_id. (Подписавший всё ещё может указать нечестный `score` для *своей*
записи; резолвер дополнительно подмешивает XOR-расстояние, специфичное для
резолвера, и локальный штраф репутации кандидатам, которые впоследствии
отказали, — оба механизма автоматические, без настройки.)

Переходите на `best_effort` только в развёртываниях «только для обнаружения» /
не чувствительных к доверию, где должны разрешаться неподписанные устаревшие
записи; это отключает проверку подписи/привязки и снова открывает векторы
Sybil-score и подмены выше. Реклама инициируется локальным приложением через
(0600) IPC-сокет, поэтому *кто* может рекламировать тег уже ограничено доступом
к этому сокету на хосте — `resolve_policy` управляет тем, каким
*опубликованным в сети* записям доверяет резолвер.

---

## `[mobile]`

Притормаживание с учётом батареи и фонового режима для мобильных или батарейных leaf-узлов. Необязательно (профиль `mobile` заполняет секцию за вас).

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `low_battery_threshold_pct` | `u8` или отсутствует | не задано | Процент батареи, на/ниже которого притормаживается частота зондов. Если не задан, учёт батареи выключен; типичное значение для мобильных — `30` |
| `low_battery_multiplier` | `u32` | `4` | Множитель интервала зондов ниже порога батареи (4 = в 4 раза реже). Ограничен безопасным максимумом |
| `background_keepalive_multiplier` | `u32` | `1` | Множитель keepalive-интервала при выставленном runtime-флаге `background_mode` (складывается с масштабированием по батарее). `1` = выкл; профиль `mobile` ставит `60` (30 с → 30 мин) |
| `low_battery_throttle_maintenance` | `bool` | `false` | Притормаживать и фоновые служебные задачи при низкой батарее. Рекомендуется для сотовой связи и мобильных |

---

## `[anonymity]`

Выступает ли этот узел onion-routing relay для других. Необязательно. (Узел всегда использует анонимность для СВОИХ отправок; это управляет лишь тем, несёт ли он чужие цепочки.)

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `relay_capable` | `bool` | `false` | Анонсировать capability `ANONYMITY_RELAY` и годиться в качестве hop цепочки. `false` = невидим для поиска в каталоге relay |
| `advertised_bps` | `u32` | `0` | Самозаявленная (НЕПРОВЕРЯЕМАЯ) полоса relay в байт/сек, используется для балансировки. Важно только при `relay_capable = true`. `0` = «не знаю / низший приоритет» |

---

## `[update]`

Самообновление из подписанных манифестов. Необязательно — ничего не происходит, пока не задан `expected_issuer_pk`.

| Ключ | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `manifest_urls` | `[string]` | `[]` | HTTPS-URL, отдающие подписанный манифест оператора. Если разнести их по нескольким провайдерам, ни одну точку нельзя будет снять разом |
| `expected_issuer_pk` | `string` или отсутствует | не задано | Открытый ключ в hex, которым должен быть подписан манифест. **Должен быть задан**, иначе механизм обновления ничего не делает |
| `installed_version_path` | `string` или отсутствует | не задано | Файл, в котором записан `release_unix` установленного бинарника. Нужен для пути применения |
| `install_path` | `string` или отсутствует | не задано | Путь к самому бинарнику (цель атомарной подготовки и переименования). Нужен для пути применения |
| `check_interval_secs` | `u64` или отсутствует | не задано | Если задан, опрашивать `manifest_urls` каждые N секунд (жёсткий пол — 60). Если не задан, авто-опрос выключен |

---

## Полный пример конфигурации (gateway-узел)

```toml
persist_enabled = true

[Identity]
algo        = "ed25519"
role        = "core"
public_key  = "MCowBQYDK2VwAyEA..."
private_key = "MC4CAQAwBQYDK2Vw..."
nonce       = "AAAAAA=="
name        = "mynode"

[global]
log_level  = "info"
log_format = "json"
logs       = "file"
log_file   = "/var/log/veil/node.log"
admin_socket = "/var/run/veil/admin.sock"

[[listen]]
id        = "0x00000001"
transport = "tls://0.0.0.0:9443"
advertise = "tls://gateway.example.com:9443"
tls_cert  = "/etc/veil/server.crt"
tls_key   = "/etc/veil/server.key"

[[peers]]
peer_id    = "0x00000001"
algo       = "ed25519"
public_key = "MCowBQYDK2VwAyEB..."
nonce      = "AAAAAA=="
transport  = "tls://core1.example.com:9443"

[[bootstrap_peers]]
transport  = "tcp://bootstrap.example.com:9000"
public_key = "MCowBQYDK2VwAyEC..."
nonce      = "AAAAAA=="

[metrics]
listen = "tcp://0.0.0.0:9090"
path   = "/metrics"

[mesh]
bind_addr                 = "0.0.0.0:9100"
realm_id                  = "deadbeefcafebabedeadbeefcafebabe"
autodiscover_gateway      = false
autodiscover_persist_path = "/var/lib/veil/autodiscover.bin"

[mailbox]
enabled                  = true
quota_per_receiver_bytes = 67108864
ttl_secs                 = 604800
require_capability_token = true

[ipc]
enabled     = true
socket_uri = "/run/veil/app.sock"

[session]
keepalive_interval_secs = 15
idle_timeout_secs       = 60
max_concurrent          = 2048
max_per_ip              = 64

[abuse]
pow_min_difficulty     = 16
ban_threshold          = 3
ban_initial_secs       = 30
ban_step_secs          = 30
ban_max_secs           = 7200

[routing]
cache_persist_path        = "/var/lib/veil/routes.bin"
rtt_persist_path          = "/var/lib/veil/rtt.bin"
gateway_persist_path      = "/var/lib/veil/gateways.bin"
peer_pubkeys_persist_path = "/var/lib/veil/pubkeys.bin"

[dht]
participate          = true
routing_persist_path = "/var/lib/veil/dht-routing.bin"
values_persist_path  = "/var/lib/veil/dht-values.bin"
```
