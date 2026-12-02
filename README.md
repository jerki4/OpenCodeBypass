# OpenCodeBypass by Unkn0Wms1337

Консольный обход лимитов OpenCode. При запуске показывается приветствие, дальше
консоль молчит и пишет только когда лимит найден и когда он обойдён:

```
18:12:31 Model limit detected.
Free messages have ended.
Swapping ip. ~12s

18:12:41 Limit bypass successfully
Going to work!
```

Обход занимает около **12 секунд**, после этого можно продолжать работу.

Сначала адрес меняется через Cloudflare (WARP). Если свободных адресов там нет
(все `/64` в чёрном списке, WARP отдаёт тот же адрес) — обход автоматически
переключается на **Tor** и меняет выходной узел, вместо того чтобы ждать.
Если есть свои WireGuard-файлы (Proton VPN Free и т.п.) или установленный VPN-клиент
с командной строкой (Mullvad, NordVPN, PIA, Windscribe) — обход умеет менять сервер и там.

## Платформа

Эта версия портирована под **Linux** (x86_64, Python 3.10+, XDG-раскладка каталогов).
Windows-версия осталась в тех же файлах: код выбирает ветку по платформе, поэтому
и `OpenCodeBypass.bat`, и `OpenCodeBypass.sh` запускают один и тот же движок.

Отличия от Windows-сборки, продиктованные системой:

| Windows | Linux |
|---|---|
| окно нельзя закрыть крестиком, есть трей | консоль в терминале, выход — `Ctrl+C` |
| `%LOCALAPPDATA%\opencodebypass` | `~/.local/share/opencodebypass` (`XDG_DATA_HOME`) |
| `%APPDATA%\ai.opencode.desktop\drafts.sqlite` | `~/.config/ai.opencode.desktop/drafts.sqlite`, `~/.local/share/opencode/drafts.sqlite` |
| `HKCU\...\Run` (автозапуск) | `~/.config/autostart/OpenCodeBypassFix.desktop` |
| Windows Defender Firewall (kill-switch) | `nftables` + cgroup v2 (`ouc_firewall.py install`) |
| `taskkill`, `msvcrt`, `winreg`, `windll` | `psutil`/сигналы, `select`, `.desktop`-записи |
| Electron-флаги прокси в `OpenCode.exe` | переменные окружения + `~/.config/opencode/service.json` |

## Требования

- Python 3.10+ (проверено на 3.14).
- `psutil` — единственная обязательная библиотека:
  `python3 -m pip install --user psutil` или пакет `python-psutil` из репозитория.
- **WARP (основной путь, необязательно):** `warp-cli` из пакета `cloudflare-warp`
  (`sudo pacman -S cloudflare-warp` в AUR-хелпере, `.deb`/`.rpm` с сайта Cloudflare).
  Без него обход сразу уходит на Tor.
- **Tor (резерв, необязательно):** `sudo pacman -S tor` (или `apt install tor`).
  Порт `9050`. Найденный Tor Browser (`~/tor-browser`, `/opt/tor-browser`,
  `/usr/lib/tor-browser`) тоже подходит — порт `9150`.
- **OpenCode:** CLI в `~/.opencode/bin/opencode` (или `PATH`) либо OpenCode Desktop
  (`.deb`/`.rpm`/AppImage). Если Desktop не установлен, всё, что связано с надписью
  **by Unkn0Wms1337** и встроенными дополнениями, просто выключается — обход лимитов
  работает и без него.

Проверить окружение:

```sh
python3 -c "import psutil; print(psutil.__version__)"
command -v warp-cli; command -v tor; command -v opencode
```

## Запуск

```sh
./OpenCodeBypass.sh
```

или из папки `src`:

```sh
python3 console_app.py
```

Установка в меню и `~/.local/bin` (без root):

```sh
./install.sh
opencodebypass
```

### Режимы

| Команда | Что делает |
|---|---|
| `python3 console_app.py` | обычный запуск: воркеры, локальный прокси, слежение за лимитом |
| `python3 console_app.py --worker keeper` | только keeper (прокси + сторож WARP/сети) |
| `python3 console_app.py --worker guard` | только guard (слежение за логом и ротация) |
| `python3 console_app.py --fix-stale` | убрать мёртвый прокси из `service.json` (запускается из автозапуска) |
| `python3 ouc_firewall.py install\|remove\|status` | kill-switch: не дать CLI выйти в обход прокси |

## Что происходит при запуске

1. Старые фоновые процессы обхода останавливаются и запускаются заново (`keeper` + `guard`).
2. OpenCode подключается к локальному прокси `127.0.0.1:41987`
   (для CLI — через `env` в `~/.config/opencode/service.json`, для Desktop — ещё и
   аргументами Electron).
3. Если установлен OpenCode Desktop: он закрывается, ему ставится надпись
   **by Unkn0Wms1337**, и он открывается снова. С обычным CLI ничего не делается —
   он принадлежит вашему терминалу, его никто не закрывает и не перезапускает.
4. Консоль молча ждёт. Пишет «Model limit detected.» когда OpenCode упёрся в лимит,
   и «Limit bypass successfully / Going to work!» — один раз, только когда новый адрес
   действительно ответил (guard проверяет его в своём скрытом чате). Обычные плановые
   смены адреса в консоли не показываются.
5. Когда основной процесс OpenCode завершился, консоль завершается сама.
   С `Ctrl+C` воркеры и прокси остаются работать, пока открыт OpenCode.

## Чтобы OpenCode не оставался без сети

- OpenCode запускается только после того, как локальный прокси реально поднялся;
  если с прокси он не стартует — запускается без прокси, обычным способом.
- Если прокси позже упадёт, `keeper` перезапускается автоматически. Если порт не
  поднимается совсем, прокси-переменные убираются из `service.json` — интернет не пропадает.
- Пока OpenCode открыт, прокси продолжает работать даже после выхода из консоли.
- Если компьютер перезагрузили, при входе в систему `--fix-stale` проверяет, что в
  настройках OpenCode не осталось мёртвого прокси, и убирает его.
- Если надпись **by Unkn0Wms1337** вдруг помешала запуску, программа сама вернёт
  оригинальный `app.asar` из резервной копии и откроет OpenCode без надписи.

## Kill-switch (необязательно)

На Linux firewall не умеет матчить правило по бинарнику, поэтому блокировка сделана
через cgroup v2 + `nftables`: создаётся cgroup `opencodebypass`, в неё ставится
`nft`-правило, запрещающее всё, кроме loopback и LAN. Запуск — через обёртку,
которая кладёт себя в эту cgroup:

```sh
sudo python3 src/ouc_firewall.py install
~/.local/share/opencodebypass/bin/opencode-killswitch run "привет"
sudo python3 src/ouc_firewall.py remove
```

## Сборка одного бинарника

```sh
python3 -m pip install --user pyinstaller
./build_console.sh
```

Готовый файл: `OpenCodeBypass` в корне проекта (рядом кладётся иконка из `src/assets`).

## Вернуть OpenCode как было

Исходный `app.asar` сохранён в `~/.local/share/opencodebypass/desktop_backup/`.

```sh
cd src
python3 desktop_brand.py restore-all
```

## Диагностика

Логи и состояние — в `~/.local/share/opencodebypass`:

```
~/.local/share/opencodebypass/
  guard/guard.log          что делает guard: найден лимит, ротация, ответ нового адреса
  keeper/keeper.log        прокси, WARP, Tor, смена адреса
  lane/                    настройки режимов (off, auto_resume, выбранный VPN/прокси)
  logs/                    desktop_brand.log, opencode_extras.log, rank.log, tor.log
  run/                     lock-файлы процессов; runner/ — временные файлы прогонов
  scripts/ bin/ run/       служебные каталоги и lock-файлы
```

Полезное:

```sh
tail -f ~/.local/share/opencodebypass/guard/guard.log
tail -f ~/.local/share/opencodebypass/keeper/keeper.log
curl -s -x http://127.0.0.1:41987 https://cloudflare.com/cdn-cgi/trace | grep '^ip='
```

Порты, которые слушает программа: `41987` (локальный HTTP-прокси), `40000` (WARP SOCKS5),
`9050`/`9150` (Tor SOCKS), `40110` (wireproxy), `41993` (дополнения OpenCode).
Прокси слушает только `127.0.0.1`.

## Структура проекта

```
OpenCodeBypass/
  src/                    исходники (консоль, обход, прокси, Tor, надпись)
  src/assets/             иконка и картинка программы
  build_console.sh        сборка одного бинарника (Linux)
  build_console.ps1       сборка OpenCodeBypass.exe (Windows)
  OpenCodeBypass.sh       запуск из исходников (Linux)
  OpenCodeBypass.bat      запуск из исходников (Windows)
  install.sh              меню + ~/.local/bin (Linux)
  README.md
```

## Репозиторий

Исходники: <https://github.com/Unkn0Wms1337/OpenCodeBypass>

Готовая сборка: <https://github.com/Unkn0Wms1337/OpenCodeBypass/releases/latest>

В этой сборке отключены все обращения к внешнему серверу автора
(общий список адресов Turbo и анонимная статистика) — обход работает
полностью локально, только WARP и Tor. Рейтинг (`rank.py`) включается
только вручную в приложении и по умолчанию молчит.

## Файлы

- `src/console_app.py` — консоль, запуск OpenCode и слежение за обходом.
- `src/desktop_brand.py` — надпись **by Unkn0Wms1337** в OpenCode Desktop.
- `src/zen_guard.py`, `src/warp_keeper.py`, `src/zen_proxy.py` — движок обхода лимитов и локальный прокси.
- `src/context_guard.py`, `src/context_guard_js.py` — плагин-обход лимита контекста: длинный запрос урезается под окно модели, а не отбивается ошибкой.
- `src/tor_manager.py` — резервный обход через Tor.
- `src/vpn_detect.py`, `src/wg_manager.py`, `src/proxy_chain.py` — VPN и WireGuard-файлы.
- `src/ouc_common.py` — пути XDG, поиск `opencode`/`warp-cli`, блокировки, WARP-хелперы.
- `src/ouc_firewall.py` — kill-switch (Windows Firewall / nftables+cgroup).
