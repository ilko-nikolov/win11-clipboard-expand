# Win11 Clipboard Expand (Български)

[English README](../README.md) | [Agent guide](../AGENTS.md)

Нативно разширение за историята на клипборда в Windows 11 (`Win + V`), което премахва ограниченията за размер на скрийншотите и за брой закачени елементи директно в системната услуга `cbdhsvc.dll`, без допълнителни фонови процеси, tray икони или промяна на файлове в `C:\Windows\System32`.

## Защо Windows 11 отхвърля големите скрийншоти и спира на 25 закачени елемента

1. Лимит за размер (`4 MiB` на елемент, `5 MiB` общ буфер, `10 MiB` на диска): скрийншотите на цял екран се записват в клипборда като некомпресиран 32-битов битмап. При резолюция `2560 x 1440` един кадър е `14.06 MiB`, а при `4K` (`3840 x 2160`) е `31.64 MiB`. Услугата изхвърля всичко над `4 MiB`.
2. Сблъсък за `OpenClipboard` с Phone Link (`CrossDeviceService.exe`): услугата `cbdhsvc.dll` изчаква `200 ms` след копиране, преди да прочете клипборда. Точно около `+201..+209 ms` процесът `CrossDeviceService.exe` също отваря клипборда: при малък отрязък го държи ~`0.5 ms`, но при голям скрийншот (`2560 x 1440`) го държи ~`6.3 ms`. Системният `ole32.dll` прави само един `Sleep(0)` и връща `CLIPBRD_E_CANT_OPEN` (`0x800401d0`), `Windows.ApplicationModel.DataTransfer.dll` го преглъща и връща празен пакет (`S_OK`), и `cbdhsvc` изпуска скрийншота. Модът прихваща `USER32.dll!OpenClipboard` през IAT таблицата на `ole32.dll` и изчаква с кратки стъпки (`2..20 ms` до `1000 ms` по подразбиране), докато клипбордът се освободи.
3. Лимит за закачени елементи (`25` броя): стандартните модове (като `expanded-clipboard` за Windhawk) пропускат функцията `get_ClipboardHistoryMaxPinnedItemsCount`, затова лимитът остава 25. Този проект пачва конструктора и петте getter функции, като менюто `Win + V` автоматично получава новите стойности през WinRT.
4. Защита срещу изтриване след ъпдейт: ако след Windows Update оригиналният `cbdhsvc.dll` стартира дори веднъж преди мода, функцията `RestorePinnedItems` сама изтрива от диска всички закачени елементи над 25-тия или над `4 MiB`. Този проект пази синхронизирано резервно копие в `%LOCALAPPDATA%\ClipboardVault\Pinned` (универсален път за всеки потребител) и възстановява липсващите елементи преди стартирането на `cbdhsvc`.

## Промяна на константите преди компилация

Може да редактираш стойностите в `src/config.h` или да ги подадеш като параметри на `build.ps1`:

```powershell
.\build.ps1 -MaxPinnedItems 1000 -MaxHistoryItems 1000 -MaxItemSizeMB 256
```

Основни константи в `src/config.h`:
- `DEFAULT_MAX_PINNED_ITEMS` (`500`)
- `DEFAULT_MAX_HISTORY_ITEMS` (`500`)
- `DEFAULT_MAX_ITEM_SIZE_MB` (`128`)
- `DEFAULT_MAX_DISK_ITEM_SIZE_MB` (`256`)
- `DEFAULT_MAX_TOTAL_SIZE_MB` (`512`)
- `DEFAULT_PERSIST_UNPINNED_HISTORY` (`0` = стандартно изчистване при рестарт; `1` = пазене на диска)
- `DEFAULT_OPEN_CLIPBOARD_RETRY_MS` (`1000` = макс. изчакване в ms при зает `OpenClipboard`; през `build.ps1`: `-OpenRetryMs`)
- `DEFAULT_VAULT_SUBPATH` (`L"ClipboardVault\\Pinned"` под `%LOCALAPPDATA%`)

## Компилиране и инсталация

Изпълни в PowerShell като Администратор:

```powershell
.\build.ps1
.\install.ps1
```

Проверка на активните лимити в паметта и на архива:

```powershell
& "$env:ProgramFiles\Win11ClipboardExpand\cbdhsvc_ctl.exe" status
```

Деинсталация (връща оригиналния `ServiceDll`, като запазва `%LOCALAPPDATA%\ClipboardVault`, освен ако не подадеш `-PurgeVault`):

```powershell
.\uninstall.ps1
```
