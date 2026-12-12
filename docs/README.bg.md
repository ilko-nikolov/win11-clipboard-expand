# Win11 Clipboard Expand (Български)

[English README](../README.md) | [Agent guide](../AGENTS.md)

Нативно разширение за историята на клипборда в Windows 11 (`Win + V`), което премахва ограниченията за размер на скрийншотите и за брой закачени елементи директно в системната услуга `cbdhsvc.dll`, без допълнителни фонови процеси, tray икони или промяна на файлове в `C:\Windows\System32`.

## Защо Windows 11 отхвърля големите скрийншоти и спира на 25 закачени елемента

1. Лимит за размер (`4 MiB` на елемент, `5 MiB` общ буфер, `10 MiB` на диска): скрийншотите на цял екран се записват в клипборда като некомпресиран 32-битов битмап. При резолюция `2560 x 1440` един кадър е `14.06 MiB`, а при `4K` (`3840 x 2160`) е `31.64 MiB`. Услугата изхвърля всичко над `4 MiB`.
2. Сблъсък за `OpenClipboard` с Phone Link (`CrossDeviceService.exe`): услугата `cbdhsvc.dll` изчаква `200 ms` след копиране, преди да прочете клипборда. Точно около `+201..+209 ms` процесът `CrossDeviceService.exe` също отваря клипборда: при малък отрязък го държи ~`0.5 ms`, но при голям скрийншот (`2560 x 1440`) го държи ~`6.3 ms`. Системният `ole32.dll` прави само един `Sleep(0)` и връща `CLIPBRD_E_CANT_OPEN` (`0x800401d0`), `Windows.ApplicationModel.DataTransfer.dll` го преглъща и връща празен пакет (`S_OK`), и `cbdhsvc` изпуска скрийншота. Модът прихваща `USER32.dll!OpenClipboard` през IAT таблицата на `ole32.dll` (`Hook_OpenClipboard`) и изчаква с прецизен high-resolution таймер (`2..20 ms` до `1000 ms` по подразбиране, без двойно блокиране при повторното извикване от `ole32`), докато клипбордът се освободи.
3. Лимит за закачени елементи (`25` броя): стандартните модове (като `expanded-clipboard` за Windhawk) пропускат функцията `get_ClipboardHistoryMaxPinnedItemsCount`, затова лимитът остава 25. Този проект извлича офсетите динамично от конструктора и vtable-а и пачва петте getter функции, като менюто `Win + V` автоматично получава новите стойности през WinRT.
4. Защита срещу изтриване след ъпдейт: ако след Windows Update оригиналният `cbdhsvc.dll` стартира дори веднъж преди мода, функцията `RestorePinnedItems` сама изтрива от диска всички закачени елементи над 25-тия или над `4 MiB`. Този проект пази синхронизирано резервно копие в `%LOCALAPPDATA%\ClipboardVault\Pinned` (универсален път за всеки потребител, със staged запис, атомен merge на `metadata.json` и защита срещу внезапно масово изтриване) и възстановява липсващите елементи преди стартирането на `cbdhsvc`. Умишлено откачените елементи се преместват в `%LOCALAPPDATA%\ClipboardVault\UnpinnedArchive` (до 50 последни елемента по подразбиране, заедно с метаданните за лесно възстановяване), а планирана задача `Win11ClipboardExpand-SelfHeal` възстановява регистрацията при нужда и записва действията си в `%ProgramData%\Win11ClipboardExpand\selfheal.log`.

## Промяна на константите преди компилация

Може да редактираш стойностите в `src/config.h` или да ги подадеш като параметри на `build.ps1`:

```powershell
.\build.ps1 -MaxPinnedItems 1000 -MaxHistoryItems 1000 -MaxItemSizeMB 256
```

Налични параметри в `build.ps1` (съответстват на константите в `src/config.h`):
- `-MaxPinnedItems <int>` (`DEFAULT_MAX_PINNED_ITEMS`, по подразбиране `500`)
- `-MaxHistoryItems <int>` (`DEFAULT_MAX_HISTORY_ITEMS`, по подразбиране `500`)
- `-MaxItemSizeMB <int>` (`DEFAULT_MAX_ITEM_SIZE_MB`, по подразбиране `128`)
- `-MaxDiskItemSizeMB <int>` (`DEFAULT_MAX_DISK_ITEM_SIZE_MB`, по подразбиране `256`)
- `-MaxTotalSizeMB <int>` (`DEFAULT_MAX_TOTAL_SIZE_MB`, по подразбиране `512`)
- `-PersistUnpinned` (`DEFAULT_PERSIST_UNPINNED_HISTORY`, `0` = стандартно изчистване при рестарт; `1` = пазене на диска)
- `-DisableUnpinnedArchive` (`DEFAULT_ARCHIVE_UNPINNED`, по подразбиране `1`)
- `-MaxArchiveItems <int>` (`DEFAULT_MAX_ARCHIVE_ITEMS`, по подразбиране `50`)
- `-OpenRetryMs <int>` (`DEFAULT_OPEN_CLIPBOARD_RETRY_MS`, по подразбиране `1000` ms, `0..10000`)
- `-NoRegistryOverrides` (`ALLOW_REGISTRY_OVERRIDES=0`, изключва четенето на настройки от регистъра)
- `DEFAULT_VAULT_SUBPATH` в `src/config.h` (`L"ClipboardVault\\Pinned"` под `%LOCALAPPDATA%`)

Когато `ALLOW_REGISTRY_OVERRIDES` е `1`, можеш да променяш настройките и без прекомпилация в `HKCU\Software\Microsoft\Clipboard` (`ModMaxPinnedItems`, `ModMaxHistoryItems`, `ModMaxItemSizeMB`, `ModMaxDiskItemSizeMB`, `ModMaxTotalSizeMB`, `ModPersistUnpinnedHistory`, `ModArchiveUnpinned`, `ModMaxArchiveItems`, `ModOpenClipboardRetryMs` като `DWORD` и `ModVaultSubpath` като `REG_SZ`), след което изпълни `cbdhsvc_ctl.exe restart-service`.

## Компилиране, инсталация и управление

Изисква Windows 11 x64 (при липса на Zig, `build.ps1` го инсталира автоматично през `winget`). Изпълни `build.ps1` в нормален PowerShell, а `install.ps1` в PowerShell като Администратор:

```powershell
.\build.ps1
.\test.ps1      # По желание: unit тестове за пачера, метаданните и Vault защитите
.\install.ps1
```

Инструментът `C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe` поддържа следните команди, а логовете се записват в `%LOCALAPPDATA%\ClipboardVault\service.log` (до `64 KiB`) и `%ProgramData%\Win11ClipboardExpand\selfheal.log` (при `SYSTEM` self-heal):

```powershell
cbdhsvc_ctl.exe status                         # Активни лимити в паметта, жив ole32 IAT hook и брой в Vault
cbdhsvc_ctl.exe vault-backup                   # Ръчно копиране на System Pinned към Vault
cbdhsvc_ctl.exe vault-restore                  # Възстановяване на липсващи елементи от Vault
cbdhsvc_ctl.exe archive-list                   # Списък на елементите в UnpinnedArchive
cbdhsvc_ctl.exe archive-restore <{GUID}|all>   # Възстановяване на елемент(и) от UnpinnedArchive
cbdhsvc_ctl.exe live-patch                     # Пачване на работещия cbdhsvc без рестарт
cbdhsvc_ctl.exe restart-service                # Спиране, синхронизация на Vault и стартиране на услугата
cbdhsvc_ctl.exe self-heal                      # Проверка/поправка на ServiceDll след Windows Update
```

Деинсталация (в PowerShell като Администратор; връща оригиналния `ServiceDll` и пази `%LOCALAPPDATA%\ClipboardVault`, освен с `-PurgeVault`):

```powershell
.\uninstall.ps1
```
