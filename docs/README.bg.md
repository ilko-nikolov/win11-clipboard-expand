# Win11 Clipboard Expand (Български)

[![Windows 11 x64](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square)](https://github.com/ilko-nikolov/win11-clipboard-expand)
[![Language](https://img.shields.io/badge/C11-Zig%20cc-F7A41D?style=flat-square)](https://ziglang.org/)
[![Background apps](https://img.shields.io/badge/extra%20processes-0-2EA043?style=flat-square)](#как-работи-под-капака)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](../LICENSE)

[English README](../README.md) | [Agent Skill](../skills/win11-clipboard-expand/SKILL.md) | [Техническа документация (AGENTS.md)](../AGENTS.md)

Премахва две досадни ограничения вградени в историята на клипборда на Windows 11 (`Win + V`): тихото изчезване на скрийншотите на цял екран и тавана от 25 закачени елемента.

Разширението работи директно вътре в системната услуга за клипборда (`cbdhsvc`). Няма допълнителна фонова програма, няма икона в tray-я и не сменя интерфейса. Продължаваш да ползваш стандартното меню `Win + V`, но големите скрийншоти вече се запазват, а закачените елементи могат да са стотици.

> [!NOTE]
> Код, написан от ИИ: този проект (reverse engineering, C кодът, PowerShell скриптовете, тестовете и документацията) е написан от изкуствен интелект, последно одитиран и доработен с Gemini 4 Neon (Extra High), под човешко насочване и проверен на реален Windows 11 компютър.

## Какъв проблем решава

Когато натиснеш `PrintScreen` на 1440p или 4K монитор, Windows записва в клипборда некомпресирана картина от около 14 MiB до 32 MiB. Услугата в Windows 11 отхвърля всичко над 4 MiB, затова скрийншотът просто не се появява в `Win + V` без никакво съобщение. Дори след вдигане на лимита, Phone Link (`CrossDeviceService.exe`) често заключва клипборда в същата милисекунда, в която Windows се опитва да го прочете, и кадърът пак се губи.

Освен това `Win + V` спира на 25 закачени елемента, а при рестарт оригиналният Windows сам изтрива от диска всички закачени папки над 25-тата или над 4 MiB.

| Поведение | Стандартен Windows 11 | С Win11 Clipboard Expand |
| :--- | :--- | :--- |
| Макс. закачени елементи (`Win + V`) | 25 | 500 |
| Макс. незакачени елементи в историята | 25 | 500 |
| Макс. размер на един елемент | 4 MiB (губи 1440p и 4K скрийншоти) | 128 MiB |
| Макс. размер на запазен елемент на диска | 10 MiB | 256 MiB |
| Макс. общ буфер в паметта | 5 MiB | 512 MiB |
| Конфликт за клипборда с Phone Link | Тихо изпуска скрийншоти на цял екран | Изчаква автоматично до 1000 ms |
| Закачени елементи след Windows Update | Изтриват се обратно до 25 / <= 4 MiB | Пазят се във Vault и се възстановяват сами |
| Допълнителни фонови процеси или tray икони | Няма | Няма |

## Защита и безопасност

- `C:\Windows\System32\cbdhsvc.dll` не се пипа на диска, затова `sfc /scannow` и Windows Update минават без проблеми.
- Закачените елементи се пазят синхронизирани в `%LOCALAPPDATA%\ClipboardVault\Pinned`. Ако голям Windows Update върне стандартната услуга, планираната задача `Win11ClipboardExpand-SelfHeal` възстановява регистрацията и връща елементите преди Windows да ги изтрие.
- Умишлено откачените елементи отиват в `%LOCALAPPDATA%\ClipboardVault\UnpinnedArchive` (последните 50 по подразбиране) и могат да се преглеждат и възстановяват по всяко време.
- Ако бъдещ ъпдейт на Windows промени вътрешните сигнатури и пачът не успее, Vault автоматично минава в режим само за четене, за да не може стандартният Windows да ти изтрие резервното копие.
- Всичко се инсталира в `C:\Program Files\Win11ClipboardExpand` и се маха чисто с `uninstall.ps1`.

## Бърз старт

Изисквания: Windows 11 (x64) и PowerShell като Администратор за инсталацията.

### Вариант 1: Инсталация от GitHub Releases (препоръчителен, без компилатор)

1. Свали последния `win11-clipboard-expand-v*-win-x64.zip` от [GitHub Releases](https://github.com/ilko-nikolov/win11-clipboard-expand/releases/latest) и го разархивирай.
2. Цъкни два пъти върху `install.bat` и потвърди заявката за Администраторски права (или за неинтерактивна/агентска инсталация изпълни `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1` в PowerShell като Администратор).

> [!NOTE]
> Бележка за Windows SmartScreen: готовите файлове в Releases се компилират автоматично в GitHub Actions директно от това репо, но нямат платен Authenticode сертификат. При сваляне на `.zip` архива през браузър Windows SmartScreen може да покаже предупреждение за "Unknown publisher" (натисни `More info` -> `Run anyway`). Всеки Release включва `SHA256SUMS.txt` и GitHub Build Provenance Attestation (`gh attestation verify <zip> --repo ilko-nikolov/win11-clipboard-expand`). Свалянето през PowerShell (`Invoke-WebRequest`) или локалната компилация от сорс кода по-долу избягват Mark-of-the-Web предупрежденията.

### Вариант 2: Компилация от сорс кода

Ако нямаш инсталиран Zig, `build.ps1` го инсталира автоматично през `winget`.

```powershell
# 1. Компилиране на dist\cbdhsvc_mod.dll и dist\cbdhsvc_ctl.exe (обикновен PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

# 2. Инсталация и рестарт на клипборд услугата (PowerShell като Администратор)
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

След инсталацията `C:\Program Files\Win11ClipboardExpand` се добавя в системния `PATH` (подай `-NoPath` на `install.ps1`, ако не искаш това). Провери статуса от всеки нов терминал:

```powershell
cbdhsvc_ctl status
```

По желание можеш да пуснеш unit и CLI тестовете (проверяват сканирането върху твоя `cbdhsvc.dll`, пачването, Vault защитата, архива и JSON изхода, без да пипат работещата услуга):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test.ps1
```

## За ИИ агенти

Проектът е подготвен за управление от локални ИИ агенти без интерактивни диалози и без ръчно пипане на регистъра:

- Всяка команда на `cbdhsvc_ctl.exe` поддържа `--json` за структуриран изход (включително флаг `adminRequired` при липса на права), както и `--help` и `--version`.
- Настройките се четат и променят директно с `cbdhsvc_ctl config get --json`, `cbdhsvc_ctl config set <key> <value> --json` и `cbdhsvc_ctl config reset [<key>|all] --json`.
- В [skills/win11-clipboard-expand/SKILL.md](../skills/win11-clipboard-expand/SKILL.md) (и като `SKILL.md` във всеки Release архив) има готов Agent Skill с инструкции за автоматично сваляне, SHA-256 проверка, конфигурация и диагностика.

## Деинсталация

Цъкни два пъти върху `uninstall.bat` (или стартирай в PowerShell като Администратор):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Скриптът връща оригиналния `ServiceDll` в регистъра, маха планираната задача, изтрива `%ProgramFiles%\Win11ClipboardExpand` и рестартира `cbdhsvc`. Резервното копие в `%LOCALAPPDATA%\ClipboardVault` се запазва, освен ако не подадеш `-PurgeVault`.

> [!IMPORTANT]
> Стандартният `cbdhsvc.dll` автоматично изтрива закачените елементи над 25-тия или над 4 MiB при стартиране. Запази `%LOCALAPPDATA%\ClipboardVault`, ако мислиш да инсталираш отново по-късно.

---

## Настройки и управление

<details>
<summary>Константи при компилация и параметри на build.ps1</summary>

Стойностите по подразбиране са в `src/config.h` и могат да се сменят там или директно като параметри на `build.ps1`:

```powershell
.\build.ps1 -MaxPinnedItems 1000 -MaxHistoryItems 1000 -MaxItemSizeMB 256
```

| Настройка | По подразбиране | Константа в `src/config.h` | Параметър на `build.ps1` |
| :--- | :--- | :--- | :--- |
| Макс. закачени елементи | `500` | `DEFAULT_MAX_PINNED_ITEMS` | `-MaxPinnedItems <int>` |
| Макс. незакачени елементи | `500` | `DEFAULT_MAX_HISTORY_ITEMS` | `-MaxHistoryItems <int>` |
| Макс. размер на един елемент | `128 MiB` | `DEFAULT_MAX_ITEM_SIZE_MB` | `-MaxItemSizeMB <int>` |
| Макс. размер на диска | `256 MiB` | `DEFAULT_MAX_DISK_ITEM_SIZE_MB` | `-MaxDiskItemSizeMB <int>` |
| Макс. общ буфер | `512 MiB` | `DEFAULT_MAX_TOTAL_SIZE_MB` | `-MaxTotalSizeMB <int>` |
| Пазене на незакачените след рестарт | `0` (чисти) | `DEFAULT_PERSIST_UNPINNED_HISTORY` | `-PersistUnpinned` |
| Архивиране на откачените | `1` (вкл.) | `DEFAULT_ARCHIVE_UNPINNED` | `-DisableUnpinnedArchive` |
| Макс. елементи в архива | `50` | `DEFAULT_MAX_ARCHIVE_ITEMS` | `-MaxArchiveItems <int>` |
| Време за опити при `OpenClipboard` | `1000 ms` | `DEFAULT_OPEN_CLIPBOARD_RETRY_MS` | `-OpenRetryMs <int>` (`0..10000`, `0` изкл.) |
| Четене на настройки от регистъра | `1` (вкл.) | `ALLOW_REGISTRY_OVERRIDES` | `-NoRegistryOverrides` |
| Път на Vault копието | `ClipboardVault\Pinned` | `DEFAULT_VAULT_SUBPATH` | Редакция в `src/config.h` |

`build.ps1` приема също `-Version <версия>`, а `install.ps1` приема `-Rebuild`, `-NoPath` и `-InstallDir <път>`.

</details>

<details>
<summary>Промяна на настройките през CLI или регистъра (без прекомпилация)</summary>

Когато `ALLOW_REGISTRY_OVERRIDES` е `1` (по подразбиране), можеш да променяш настройките директно през `cbdhsvc_ctl`:

```powershell
cbdhsvc_ctl config get
cbdhsvc_ctl config set max-item-mb 256
cbdhsvc_ctl config set max-pinned 1000
cbdhsvc_ctl config set persist-unpinned true
cbdhsvc_ctl config reset all
cbdhsvc_ctl restart-service
```

Поддържани ключове (`config set` / `config reset`): `max-pinned`, `max-history`, `max-item-mb`, `max-disk-mb`, `max-total-mb`, `persist-unpinned`, `archive-unpinned`, `max-archive`, `open-retry-ms`, `vault-subpath`.

Стойности в регистъра под `HKCU\Software\Microsoft\Clipboard`:
- `DWORD`: `ModMaxPinnedItems`, `ModMaxHistoryItems`, `ModMaxItemSizeMB`, `ModMaxDiskItemSizeMB`, `ModMaxTotalSizeMB`, `ModPersistUnpinnedHistory`, `ModArchiveUnpinned`, `ModMaxArchiveItems`, `ModOpenClipboardRetryMs`
- `REG_SZ` или `REG_EXPAND_SZ`: `ModVaultSubpath` (относителен път под `%LOCALAPPDATA%` или пълен път с буква на диск)

</details>

<details>
<summary>CLI команди и логове (cbdhsvc_ctl.exe)</summary>

След инсталация `cbdhsvc_ctl.exe` е в системния `PATH` (`C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe`). Всяка команда приема `--json` за машинно четим изход:

```powershell
cbdhsvc_ctl status [--json]                        # Активни лимити в паметта, жив ole32 IAT hook и брой в Vault
cbdhsvc_ctl config get [--json]                    # Текущи ефективни настройки
cbdhsvc_ctl config set <key> <value> [--json]      # Запис на валидирана настройка в HKCU
cbdhsvc_ctl config reset [<key>|all] [--json]      # Връщане на настройките по подразбиране
cbdhsvc_ctl vault-backup [--json]                  # Ръчно копиране на System Pinned към Vault
cbdhsvc_ctl vault-restore [--json]                 # Възстановяване на липсващи елементи от Vault
cbdhsvc_ctl archive-list [--json]                  # Списък на елементите в UnpinnedArchive с дати и размери
cbdhsvc_ctl archive-restore <{GUID}|all> [--json]  # Възстановяване на елемент(и) от UnpinnedArchive
cbdhsvc_ctl live-patch [--json]                    # Пачване на работещия cbdhsvc в паметта без рестарт
cbdhsvc_ctl restart-service [--json]               # Спиране, синхронизация на Vault и стартиране на услугата
cbdhsvc_ctl self-heal [--json]                     # Проверка/поправка на ServiceDll след Windows Update
cbdhsvc_ctl --version [--json]                     # Версия на инструмента
cbdhsvc_ctl --help                                 # Пълна помощ
```

Логовете се ротират автоматично на 64 KiB:
- Лог на услугата: `%LOCALAPPDATA%\ClipboardVault\service.log`
- Лог на планирания `SYSTEM` self-heal (пише само при поправка или грешка): `%ProgramData%\Win11ClipboardExpand\selfheal.log`

</details>

## Как работи под капака

<details>
<summary>Технически детайли и схема на архитектурата</summary>

```mermaid
flowchart LR
    SCM["svchost.exe (ClipboardSvcGroup)"] --> Mod["cbdhsvc_mod.dll (Proxy ServiceDll)"]
    Mod -->|"1. Възстановяване преди старт"| Vault["%LOCALAPPDATA%\\ClipboardVault"]
    Mod -->|"2. Пачване на лимитите в RAM"| Stock["System32\\cbdhsvc.dll"]
    Mod -->|"3. Hook на OpenClipboard IAT"| Ole["ole32.dll"]
    Mod -->|"4. Фонова синхронизация"| Pinned["Windows\\Clipboard\\Pinned"]
    Stock <-->|"WinRT ClipboardSettings"| UI["Win + V UI (TextInputHost.exe)"]
```

Защо стандартният Windows 11 има тези ограничения:

1. Твърдо забити лимити в `ClipboardSettingsImpl`: `C:\Windows\System32\cbdhsvc.dll` компилира `4 MiB` на елемент, `5 MiB` общ буфер, `10 MiB` на диска и `25` елемента директно в конструктора и getter-ите си. Дизасемблирането на `ClipboardSettingsImpl::LoadRegValues` потвърждава, че Windows не чете тези лимити от регистъра. Популярни модове (като `expanded-clipboard` v0.7.5 за Windhawk) пачват `MaxItemsCount`, `MaxItemSizeInBytes` и `MaxSizeInBytes`, но пропускат `get_ClipboardHistoryMaxPinnedItemsCount` (`vtable + 0x160`) и `get_ClipboardHistoryMaxDiskItemSizeInBytes` (`vtable + 0xD0`).
2. Сблъсък за `OpenClipboard` с Phone Link: `cbdhsvc.dll!ClipboardMonitor::LocalContentsChanged` изчаква 200 ms преди да прочете клипборда. `CrossDeviceService.exe` (Phone Link) отваря клипборда около `+201..+209 ms` и го държи ~0.5 ms при малък отрязък, но ~6.3 ms при цял екран `2560 x 1440`. `ole32.dll!ClipboardOpenClipboard` прави само един `Sleep(0)` и връща `CLIPBRD_E_CANT_OPEN` (`0x800401d0`). `Windows.ApplicationModel.DataTransfer.dll` преглъща грешката и връща `S_OK` с празен `DataPackageView`, след което `cbdhsvc` приема клипборда за изчистен и изпуска скрийншота.
3. Автоматично триене в `RestorePinnedItems`: при стартиране `cbdhsvc.dll` изтрива от `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned` всяка папка над `min(MaxPinnedItemsCount, MaxItemsCount)` или над `MaxItemSizeInBytes`, заедно със записа й в контейнерния `metadata.json`.

Как `cbdhsvc_mod.dll` решава всеки от проблемите:

- Proxy `ServiceDll`: `HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters\ServiceDll` сочи към `cbdhsvc_mod.dll` и се зарежда директно в потребителския `svchost.exe -k ClipboardSvcGroup -p`.
- Динамично пачване в RAM: преди да препрати `ServiceMain` към оригиналния `System32\cbdhsvc.dll`, `cbdhsvc_mod.dll` намира конструктора на `ClipboardSettingsImpl`, извлича офсетите динамично, намира петте getter-а през vtable-а (с fallback в `.text`) и ги пачва на място (съвместимо с CFG). Менюто `Win + V` (`TextInputHost.exe`) чете лимитите от `cbdhsvc` през WinRT и се обновява автоматично.
- Hook на `OpenClipboard`: `cbdhsvc_mod.dll` прихваща `USER32.dll!OpenClipboard` в IAT на `ole32.dll` с high-resolution таймер (`2..20 ms` стъпки до `1000 ms`) и дедупликира повторното извикване на `ole32` след `Sleep(0)`, за да няма двойно блокиране.
- Vault синхронизация и предпазител: при старт възстановява липсващи/непълни елементи с оригиналните NTFS дати и слива контейнерния `metadata.json` атомно. По време на работа копира през `.staging`, проверява размерите и датите на всички файлове, спира архивирането при внезапно масово изтриване и пази метаданните за архивираните елементи в `UnpinnedArchive`.

Виж [AGENTS.md](../AGENTS.md) за точните RVA офсети, сигнатури и правила за разработка.

</details>
