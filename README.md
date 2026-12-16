<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Zenoku-Dev/zenoku-design/main/assets/rsh/readme-banner-animated-dark.svg">
    <img src="https://raw.githubusercontent.com/Zenoku-Dev/zenoku-design/main/assets/rsh/readme-banner-animated.svg" alt="rsh" width="440">
  </picture>
</p>

# rsh

Удалённая оболочка для инфраструктуры zenoku. Команды `rsh` идут через [auth](https://github.com/Zenoku-Dev/auth) (`auth.rival-afk.com`) → VPS → туннель к целевому узлу, поэтому ключи и адреса не нужны локально.

## Примеры

```sh
rsh pc status          # ON / uptime (через WoL-пробуждение и SSH)
rsh pc exec "uptime"   # выполнить команду на узле
rsh pc on|off|reboot   # Wake-on-LAN / выключить / перезагрузить
rsh net resolve pc     # резолв имени узла в адрес
```

Учётка и токены живут в `~/.rsh/` (`rsh id`, `config.json`, `hosts`). Лого и бренд-ассеты — в [rival-afk/zenoku-design](https://github.com/Zenoku-Dev/zenoku-design).

## Авторизация

Ключ из `~/.rsh/id` должен быть привязан к аккаунту на `auth.rival-afk.com`, иначе команды падают с `auth failed (401): unknown key`.

```sh
rsh keygen      # создать ~/.rsh/id и ~/.rsh/id.pub (если ещё нет)
rsh login       # войти в существующий аккаунт и привязать ключ
rsh register    # создать аккаунт (нужно одобрение админа)
```

`rsh keygen` только создаёт локальную пару — сам по себе ключ не валиден, пока `rsh login` не привяжет его к аккаунту (или пока админ не выполнит `rsh admin add`). Если ключ уже привязан на другом устройстве (например, на телефоне), просто скопируй `~/.rsh/{id,id.pub,config.json,.device_token}` оттуда — keygen и login в этом случае не нужны.

После входа проверь доступ: `rsh phone hostname` (или `rsh vps hostname`).

### Если `rsh login` написал `role: , hosts:`, а `rsh` — `access denied: role ""`

1. Это старый бинарь: auth-сервер отвечает `need_2fa`, а старые версии не умеют 2FA и видят пустой role. Проверь `type -a rsh` и обнови:
   `curl -fsSL https://raw.githubusercontent.com/Zenoku-Dev/rsh/main/install.sh | sh`, затем `hash -r` (или новый терминал).
2. Для аккаунтов с 2FA (и для admin/owner) при первом входе на устройстве rsh спросит код из Google Authenticator (или recovery-код); в скриптах — `RSH_TOTP=<код>`. После успешного кода выдаётся `~/.rsh/.device_token`, дальше вход без кода.
3. SSH-доступ даёт capability `ssh` (например `rsh admin add --caps console,ssh ...`), а не только роль admin/owner.

## Сборка

```sh
go build -o rsh .     # Go 1.27
```

## MCP (для агентских харнессов)

`rsh mcp` — stdio MCP-сервер с инструментами `rsh_exec`, `rsh_hosts`, `rsh_status`.
Если rsh вызван из агентского харнесса (opencode, zcode, claude code, codex, antigravity, cursor, windsurf, cline — детект по окружению и /proc), клиент предлагает добавить себя в секцию `mcp` конфига харнесса:

```json
{"mcp":{"servers":{"rsh":{"type":"local","command":["rsh","mcp"]}}}}  (opencode)
```

Отключить подсказку: `RSH_MCP_HINT=0` или `"mcp_hint": false` в `~/.rsh/config.json`.

## Быстрая установка (готовый релиз, без сборки)

**Linux / macOS / Termux (Posix sh):**
```sh
curl -fsSL https://raw.githubusercontent.com/Zenoku-Dev/rsh/main/install.sh | sh
```
Бинарь выбирается по `uname`: linux-amd64, linux-arm64, linux-arm (armv7), Android/arm64 (`rsh-android-arm64`, PIE). Куда ставить: `$RSH_INSTALL_DIR` или `/usr/local/bin` (root) / `~/.local/bin`.

**Windows 11 (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/Zenoku-Dev/rsh/main/install.ps1 | iex
```
Ставит `rsh-windows-amd64.exe` в `%LOCALAPPDATA%\Programs\rsh` (или `$env:RSH_INSTALL_DIR`) и добавляет каталог в PATH пользователя.

Оба设置щика только скачивают готовый ассет из `releases/latest`, проверяют запуск `rsh -h`, делают бэкап предыдущего файла и пишут, откуда взять `~/.rsh/*`.

Переменные: `RSH_INSTALL_DIR`, `RSH_INSTALL_TAG` (по умолчанию `latest`).

## MCP-инструменты (для агентов)

`rsh mcp` отдаёт 7 инструментов:
`rsh_exec`, `rsh_push`, `rsh_push_file`, `rsh_pull`, `rsh_pull_file`,
`rsh_hosts`, `rsh_status`. Первые четыре — обёртки над `rsh push/pull`
(с верификацией sha256 туда-обратно), результат содержит `output`,
`exit_code`, `time_spent_ms` в `_meta`.
