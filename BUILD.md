# Сборка KITSUNE

## Linux x86_64

Зависимости и первоначальная установка описаны в linux/README.md. Для локальной проверки с заполненным кэшем из корня проекта выполняй команды по очереди.

```bash
set -eo pipefail
nice -n 19 ionice -c3 cargo build --offline --locked --profile linux -j1
mkdir -p target
nice -n 19 ionice -c3 cargo test --offline --locked --profile linux -j1 --no-run --message-format=json > target/linux-tests.jsonl
exe=$(python3 -c 'import json,sys; print(next(o["executable"] for o in map(json.loads,sys.stdin) if o.get("executable") and o["profile"]["test"] and o["target"]["name"]=="kitsune"))' < target/linux-tests.jsonl)
nice -n 19 ionice -c3 linux/isolate.sh linux/test-suite.sh "$exe"
nice -n 19 ionice -c3 linux/isolate.sh bash -ec 'exec env -i HOME="$(mktemp -d /run/kitsune.XXXXXX)" PATH=/usr/bin LANG=C.UTF-8 TMPDIR=/run linux/headless.sh dbus-run-session -- target/linux/kitsune --preview'
```

Для isolated_tun требуется linux/dist/xray и обе базы Geo. Изоляция требует пользовательских и сетевых пространств имён, iproute2, mount и /dev/net/tun. При ошибке изоляции не запускай сетевые тесты на хосте. Снимки сохраняются в target/k04/preview, для независимого прогона используй отдельный рабочий каталог и абсолютные пути.

Скрипт linux/build.sh готовит linux/dist с проверкой архива Xray. Требует geoip.dat и geosite.dat в корне. После проверки содержимого выполни `nice -n 19 ionice -c3 linux/portable.sh`. Версия берётся из Cargo.toml. Проверь внешнюю сумму из linux/dist через sha256sum -c и внутренний SHA256SUMS после распаковки. Не подменяй работающий Xray и базы.

## Windows 10/11 x64

Для сборки нужны PowerShell 7 x64, Rust stable MSVC, Visual Studio Build Tools с C++ и Windows SDK. Запускайте команды по одной. Для создания полного пакета положите [Xray-windows-64.zip версии 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) в `target/downloads`. Положите в корень проекта проверенные geoip.dat и geosite.dat с категориями из [ROUTING.md](ROUTING.md). Обе платформы используют одинаковую пару. Источники и проверка обновлений описаны в [UPDATE.md](UPDATE.md).

```powershell
cargo fetch --locked --target x86_64-pc-windows-msvc
./verify-ui-source.ps1
pwsh -NoProfile -File ./build-light.ps1 -Mode test
pwsh -NoProfile -File ./build-light.ps1 -Mode build
./preview.ps1 -Still
./preview.ps1 -Measure
./prepare-windows.ps1
pwsh -NoProfile -File ./build-light.ps1 -Mode package
./verify-release.ps1
./publish-launchers.ps1 -VerifyOnly
```

Перед продолжением проверяйте код завершения каждой команды. Скрипт подготовки проверяет SHA-256 архива Xray и создаёт `target/windows/runtime`. Базы Geo подготовьте отдельно и сверьте их контрольные суммы с источником. Готовые пакеты сохраняются в `target/windows/packages`. Для повторной упаковки с архивацией используйте `-Mode package -Rebuild`. Публичная сборка не требует `src/crypt1.bin`. Если локальный файл совместимости имеется, Cargo подключит его автоматически. Не добавляйте этот файл в Git.

В отдельной изолированной Windows VM после подготовки runtime доступен `pwsh -NoProfile -File ./build-light.ps1 -Mode xray`. Используйте только синтетические конфигурации. Прогон Xray с аргументом `-test` проверяет конфигурацию. Проверки WFP, Wintun, службы, установки и восстановления маршрутов требуют отдельной VM со снимком.

Для кросс-сборки из Linux нужны стандартная библиотека Rust для x86_64-pc-windows-gnu и MinGW-w64 с GCC и windres. Путь к компилятору ресурсов можно задать через WINDRES.

```bash
nice -n 19 ionice -c3 cargo build --locked -j1 --target x86_64-pc-windows-gnu --release
```

В GitHub Actions выполняются сборка и модульные тесты, для Windows добавлены проверка манифеста снимков и измерение preview. Публикация отключена.

### Регрессия Wayland

После Linux-сборки передайте `linux/test-buffer-age.sh` два файла rlib из этой же сборки, сначала softbuffer, затем winit. Скрипт запускает Weston через linux/isolate.sh. После изменения размера оба буфера должны сначала вернуть возраст 0, после заполнения допустим возраст 2. Проверьте также возврат из компактного окна и смену только высоты.

### Регрессия Discord

Запускайте из корня только в отдельном сетевом пространстве. Скрипт linux/isolate.sh проверяет смену идентификатора netns. Тест isolated_discord_processes требует Python 3, AF_PACKET, /dev/net/tun и разрешения выполнять файлы из target/. Используются синтетические процессы, копии Python автоматически удаляются. Для совместного запуска с isolated_tun обязателен один поток.

```bash
nice -n 19 ionice -c3 linux/isolate.sh linux/test-suite.sh "$exe"
```

## Обычный клиент Linux

Запуск обычного клиента с нуля после сборки и подготовки linux/dist выполняется из корня проекта.

```bash
nice -n 19 ionice -c3 linux/isolate.sh linux/test-desktop.sh linux/dist/KITSUNE
```

Сценарий требует mount namespace с private propagation, tmpfs, Weston, dbus-run-session, PyGObject, /dev/net/tun и утилиты util-linux. Внутри изоляции временно подменяются pkexec и secret-tool. Используются тестовый каталог, собственная шина и настоящий комплектный Xray. Главный процесс работает с UID 0 только внутри пользовательского пространства имён. Доступ к настоящим службам не проверяется. Для рабочей установки запускайте приложение обычным пользователем.

Сборка использует кэш Cargo и zbus. Скрипт linux/portable.sh сверяет бинарник с target/linux/kitsune. После распаковки проверьте SHA256SUMS. Скрипт install.sh при наличии клиента вызывает update-client.sh. Обновляется только исполняемый файл. Вариант отката из той же папки — ./update-client.sh --rollback KITSUNE.before-YYYYMMDD-HHMMSS-PID. Сохраните настоящее имя копии. Запущенный процесс продолжит использовать предыдущую версию до самостоятельного выхода.

Для отдельной проверки UDP FakeDNS через настоящий изолированный TUN выполните `nice -n 19 ionice -c3 linux/isolate.sh python3 -I linux/test-dns.py`. Стенд использует собственную минимальную конфигурацию Xray с двумя семействами адресов, без переключения системного DNS. Тесты рабочего приложения и DNS выполняются последовательно в разных пространствах имён.

В 0.5.0 дополнительно нужна группа category-ru в geosite.dat и ru в geoip.dat. Тест linux/test-discord.py запускается через isolated_discord_processes и сравнивает назначение SYN после TLS ClientHello на отдельном dummy0. Для приложения linux/test-desktop.sh создаёт макет списка YouTube и неактивный интерпретатор с тестовым именем в изолированном HOME. Реальные списки и пакеты NFQUEUE не используются.

## Проверки 0.6.0-rc.1

linux/test-suite.sh запускает также ignored, с одним потоком, чистым окружением, HOME в частном /run и собственной D-Bus. В Linux-набор входят нагрузка с контролем освобождения UDP и тест .desktop автозапуска. Для прогона DNS дополнительно нужны openssl и node с HTTP/2. Контроль без новой политики занимает до 11 минут и запускается отдельно через `nice -n 19 ionice -c3 linux/isolate.sh python3 -I -u linux/test-load.py`. При ошибке любой проверки изоляции остановите этот сценарий.

Для проверки обновления после распаковки укажите первым аргументом linux/test-desktop.sh путь к KITSUNE из проверенного portable и вторым путь к прежнему бинарнику. Запускать через linux/isolate.sh как выше. Сценарий копирует прежний бинарник в тестовый HOME, заменяет и возвращает его при работающем экземпляре. Затем проверяет новый клиент с 180 записями, локальной TLS-передачей и имитацией потери маршрута. Это не обращение к реальным сервисам. Потребуются также Python с PyGObject, openssl и доступные для bind mount пути pkexec и secret-tool.

Для длительной двусторонней проверки UDP на Linux используйте Python 3.12+ и поддержку veth и вложенных сетевых пространств имён. Команда из корня проекта доступна при наличии комплектного Xray. Пример использует минимальную синтетическую конфигурацию. При недоступной изоляции тест пропускается.

```bash
nice -n 19 ionice -c3 linux/isolate.sh bash -ec 'exec env -i HOME="$(mktemp -d /run/kitsune.XXXXXX)" PATH=/usr/bin TMPDIR=/run KITSUNE_TEST_MNTNS="$KITSUNE_TEST_MNTNS" KITSUNE_TEST_NETNS="$KITSUNE_TEST_NETNS" dbus-run-session -- timeout 230 python3 -I -u linux/test-voice.py'
```

В linux/test-desktop.py дополнительно моделируется авария помощника трея и клиента. Завершение помощника проверяется по PID собственного потомка и pidfd. После принудительного завершения тестовой копии приложения проверяются дочерние процессы, исчезновение TUN и повторный запуск с сохранённым выбором.

## Linux 0.6.0

Сохраняйте профиль linux, один поток сборки и имеющийся Cargo.lock. Для локального кэша 26 декабря доступен target/v06/toolchain с rustc 1.100.1-1. Системный пакет 1.100.1-2 не менялся. Монитор этой сборки находится в target/stable/guard. Используйте в отдельной оболочке из корня проекта.

```bash
(source target/v06/toolchain && bash target/stable/guard tests test --no-run)
(source target/v06/toolchain && bash target/stable/guard client build)
```

Команды запускают Cargo последовательно. Путь к тесту берите из tests.log. Запускайте через linux/isolate.sh linux/test-suite.sh. Параметр --core в linux/test-load.py принимает путь к проверенной тестовой копии Xray с базами рядом. Параметр --short с --stdin завершает замер после нагрузки. Для контроля закрытия сокетов обязателен полный прогон без --short. Для проверки рабочего клиента linux/test-desktop.sh включает аварию Xray и двадцать штатных отключений в одном экземпляре.

### Проверка интерфейса 0.6.0
Из корня проекта после сборки используйте `nice -n 19 ionice -c3 linux/isolate.sh target/ui-fix/xprep "$PWD/linux/dist/KITSUNE"` и аналогично target/ui-fix/size-prep. Это локальные стенды сборки. Оба используют linux/headless.sh, частные XWayland, D-Bus и HOME. Поддельный tun_incy существует только внутри изоляции. Проверьте grail.png, gmenu.png, gserver.png после ухода курсора, gsettings.png с уведомлением, gsize.png с показаниями 17 и 90, grules.png и gsmall.png. Обычный --preview не имитирует движение указателя.
