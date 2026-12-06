# Полный гайд для чайников: `sable-deaddrop` (Android + VPS через S3)

Этот гайд объясняет шаг за шагом, как поднять и использовать `sable-deaddrop` на телефоне Android (через Termux) и своём Linux-сервере (VPS).

---

## Как это работает (простыми словами)

1. На твоём **сервере (VPS)** работает программа в режиме **`exit`** — она периодически проверяет твой приватный S3-бакет и выполняет сетевые запросы в интернет.
2. На твоём **телефоне (Android)** в приложении **Termux** работает программа в режиме **`client`** — она открывает у тебя на телефоне локальный SOCKS5-прокси по адресу `127.0.0.1:1080`.
3. Когда браузер, Telegram или другое приложение отправляет данные на `127.0.0.1:1080`, `client` шифрует пакеты ключом **ChaCha20-Poly1305** и загружает их маленькими объектами в S3-бакет.
4. `exit` на сервере забирает эти объекты, расшифровывает, отправляет запрос в сеть и кладёт зашифрованный ответ обратно в бакет (и сразу удаляет прочитанные файлы).

Весь обмен со стороны телефона выглядит как обычные HTTPS-запросы к S3-хранилищу. Данные внутри объектов полностью зашифрованы твоим общим ключом (`psk_hex`), так что провайдер S3 видит только зашифрованные бинарные файлы.

---

## Что понадобится

1. **Телефон на Android 7+ (архитектура arm64)** — подходит почти любой современный смартфон.
2. **Termux**, установленный **с GitHub или F-Droid** (версия из Google Play устарела и не поддерживается!):
   - GitHub: <https://github.com/termux/termux-app/releases>
   - F-Droid: <https://f-droid.org/packages/com.termux/>
3. **Приложение-клиент с поддержкой SOCKS5** на телефоне:
   - Только для Telegram — встроенные настройки прокси в самом Telegram.
   - Для всего телефона (браузер, приложения) — **NekoBox for Android** или **v2rayNG**.
4. **Приватный S3-бакет** и пара ключей (`access_key` и `secret_key`).
5. **Свой Linux VPS (x86_64)** с доступом по SSH и выходом в интернет.

---

## Шаг 1. Создаём приватный S3-бакет и ключи доступа

Зарегистрируйся у любого S3-провайдера, который доступен с телефона, создай **приватный** бакет (без публичного доступа!) и выпусти **статический ключ доступа** (`Access Key ID` + `Secret Access Key`) с правами чтения/записи/удаления объектов в этом бакете.

Готовые параметры `endpoint` и `region` для популярных S3-хранилищ:

| Провайдер | `endpoint` | `region` |
|---|---|---|
| **Yandex Object Storage** | `https://storage.yandexcloud.net` | `ru-central1` |
| **Selectel S3** | `https://s3.storage.selcloud.ru` | `ru-1` |
| **VK Cloud S3** | `https://hb.vkcs.cloud` | `ru-msk` |

> **Важно:** обязательно запомни имя бакета (например, `my-sable-bucket`), `Access Key` и `Secret Key`.

---

## Шаг 2. Настраиваем сервер (`exit` на VPS)

Подключись к своему VPS по SSH (от `root` или пользователя с `sudo`).

### 2.1. Скачай бинарник и сгенерируй общий ключ

```bash
mkdir -p /opt/sable-deaddrop && cd /opt/sable-deaddrop
curl -fL -o sable-deaddrop https://github.com/Velio322/sable/releases/download/sable-deaddrop-v0.1.0/sable-deaddrop-linux-amd64
chmod +x sable-deaddrop
./sable-deaddrop keygen
```

Команда `keygen` выведет длинную строку из 64 символов (например, `9f8e7d...`). **Скопируй её** — это твой секретный ключ `psk_hex`, он должен быть одинаковым и на сервере, и на телефоне.

### 2.2. Создай конфиг `/opt/sable-deaddrop/exit.json`

```bash
cat > /opt/sable-deaddrop/exit.json << 'EOF'
{
  "psk_hex": "СЮДА_ВСТАВЬ_64_СИМВОЛА_ИЗ_KEYGEN",
  "uplink": {
    "endpoint": "https://storage.yandexcloud.net",
    "bucket": "ИМЯ_ТВОЕГО_БАКЕТА",
    "region": "ru-central1",
    "access_key": "ТВОЙ_ACCESS_KEY",
    "secret_key": "ТВОЙ_SECRET_KEY",
    "path_style": true
  }
}
EOF
chmod 600 /opt/sable-deaddrop/exit.json
```

*(Если используешь Selectel или VK Cloud — подставь соответствующие `endpoint` и `region` из таблицы выше.)*

### 2.3. Запусти `exit` в фоне через `systemd`

Чтобы `exit` не закрывался после выхода из SSH и сам запускался после перезагрузки VPS:

```bash
cat > /etc/systemd/system/sable-deaddrop-exit.service << 'EOF'
[Unit]
Description=Sable Dead-Drop Exit Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/sable-deaddrop
ExecStart=/opt/sable-deaddrop/sable-deaddrop exit --config /opt/sable-deaddrop/exit.json
Restart=always
RestartSec=3
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sable-deaddrop-exit
systemctl status sable-deaddrop-exit --no-pager
```

Посмотреть логи сервера в любой момент:
```bash
journalctl -u sable-deaddrop-exit -f
```

---

## Шаг 3. Настраиваем телефон (`client` в Termux)

Открой **Termux** на телефоне и выполни по очереди команды ниже.

### 3.1. Обнови пакеты и скачай Android-бинарник

```bash
pkg update -y && pkg install -y curl
mkdir -p ~/sable && cd ~/sable
curl -fL -o sable-deaddrop https://github.com/Velio322/sable/releases/download/sable-deaddrop-v0.1.0/sable-deaddrop-android-arm64
chmod +x sable-deaddrop
```

Проверь, что бинарник запускается:
```bash
./sable-deaddrop --help
```

### 3.2. Создай конфиг `~/sable/client.json`

Подставь **тот же самый** `psk_hex`, который сгенерировал на сервере, и данные того же S3-бакета:

```bash
cat > ~/sable/client.json << 'EOF'
{
  "listen": "127.0.0.1:1080",
  "psk_hex": "ТОТ_ЖЕ_64_СИМВОЛЬНЫЙ_КЛЮЧ",
  "uplink": {
    "endpoint": "https://storage.yandexcloud.net",
    "bucket": "ИМЯ_ТВОЕГО_БАКЕТА",
    "region": "ru-central1",
    "access_key": "ТВОЙ_ACCESS_KEY",
    "secret_key": "ТВОЙ_SECRET_KEY",
    "path_style": true
  }
}
EOF
```

### 3.3. Запусти клиент на телефоне

Перед запуском включи удержание процессора (`wake-lock`), чтобы Android не усыпил Termux при выключении экрана:

```bash
termux-wake-lock
RUST_LOG=info ./sable-deaddrop client --config ~/sable/client.json
```

Если всё настроено верно, в терминале появится:
- `Client session announced`
- `SOCKS5 listener ready` (`127.0.0.1:1080`)

А в логах `exit` на VPS появится запись `Discovered authenticated client session`.

---

## Шаг 4. Как направить трафик телефона в `127.0.0.1:1080`

### Быстрая проверка прямо из Termux

Открой вторую вкладку (свайп слева направо -> **New session**) и выполни:
```bash
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```
В ответ должен вернуться **IP-адрес твоего VPS**, а не мобильного оператора!

### Вариант А: только для Telegram

1. Открой **Telegram** -> **Настройки** -> **Данные и память** -> **Настройки прокси**.
2. Нажми **Добавить прокси** -> выбери **SOCKS5**.
3. **Сервер**: `127.0.0.1`
4. **Порт**: `1080`
5. Логин и пароль оставь пустыми, сохрани и включи.

### Вариант Б: для всех приложений (браузер и т.д.) через NekoBox / v2rayNG

1. Добавь новый профиль вручную: тип **SOCKS**, адрес **`127.0.0.1`**, порт **`1080`** (без логина и пароля).
2. **КРИТИЧЕСКИ ВАЖНО — исключи Termux из VPN!**
   - В настройках NekoBox/v2rayNG найди **Per-App Proxy / Приложения в обход (Bypass)** и **обязательно добавь `Termux` в исключения (обход)**.
   - Зачем: иначе трафик самого `sable-deaddrop` к S3 тоже пойдёт внутрь `127.0.0.1:1080`, возникнет петля (loop), и ничего не заработает.
3. Включи профиль в NekoBox/v2rayNG — теперь весь трафик телефона (кроме Termux) пойдёт через твой VPS.

---

## Шаг 5 (опционально). Два раздельных бакета и `dns_doorbell`

Если хочешь, чтобы загрузка шла в один S3 (например, Selectel), а скачивание — из другого (например, Yandex):
- Добавь в `exit.json` и `client.json` блок `"downlink": { ... }` с параметрами второго бакета (пример: [`examples/dual-s3-split.example.json`](examples/dual-s3-split.example.json)).

Если хочешь убрать лишние холостые `GET`-запросы к S3 во время простоя:
- Настрой на своём домене поддомен с NS-делегированием на IP твоего VPS и добавь секцию `"dns_doorbell"` в `exit.json` и `client.json`. В простое клиент будет посылать короткие DNS `TXT`-запросы вместо чтения бакета.

---

## Шаг 6. Частые ошибки и как их чинить

| Проблема | Причина и решение |
|---|---|
| `S3 PUT ... returned 403` | Неверный `access_key` / `secret_key`, неправильный `region` или у ключа нет прав `s3:PutObject` / `s3:GetObject` / `s3:DeleteObject` / `s3:ListBucket`. |
| `404` / `NoSuchBucket` | Проверь точное имя `bucket` и параметр `"path_style": true`. |
| При включении NekoBox / v2rayNG всё зависает | Забыл добавить **Termux** в обход (Bypass / Per-App Proxy)! Трафик к S3 зациклился сам в себя. |
| Работает 2 минуты и отваливается при выключении экрана | Зайди в настройки Android -> Приложения -> **Termux** -> Батарея -> выбери **«Без ограничений» (Unrestricted)**, плюс запускай `termux-wake-lock` перед стартом. |
| Медленный старт соединений или высокая задержка | Можно подкрутить секцию `"tuning"` в обоих конфигах (например, `"batch_window_ms": 15`, `"min_poll_ms": 25`, `"max_poll_ms": 600`). |
| Остались старые файлы в бакете после сбоя | Убедись, что `"delete_after_read": true` (включено по умолчанию), либо настрой в S3 правило Lifecycle на автоудаление объектов старше 1 дня. |
