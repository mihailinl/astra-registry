# Nya Control

**Русский:** экспериментальный плагин Astra для Windows: FPS активной игры, нагрузка ядер и потоков CPU, видеокарт, оперативной и видеопамяти. Настраиваемый полупрозрачный виджет поверх окон и локальная запись показаний.

**English:** an experimental Astra plugin for Windows with foreground-application FPS, per-thread CPU load, GPU engines, RAM/VRAM, optional hardware sensors, a configurable native overlay and bounded local telemetry logs.

## Возможности / Features

- FPS, среднее время кадра и доступный GPU Busy через PresentMon.
- Общая загрузка CPU и CPU активного процесса; физические ядра и логические потоки, классы ядер Windows.
- Несколько GPU: нагрузка движков, занятая VRAM и общая память.
- NVIDIA NVML: доступные температуры, частоты и мощность. Неподдерживаемые датчики не заменяются нулями.
- Температуры CPU из уже запущенного LibreHardwareMonitor/OpenHardwareMonitor с WMI.
- Выбор дисплея, разрешение в пикселях, частоты и обозначение дублирования. Номера списка могут отличаться от «Определить» в Windows.
- Нативный виджет: по умолчанию только FPS; выбор показателей, непрозрачность, перемещение и фиксация со сквозными кликами. Управление находится в Astra.
- Тема страницы наследуется от Astra. Палитра виджета обновляется при открытой странице, без браузерного размытия.
- Журнал JSONL раз в секунду, до пяти файлов по 10 МиБ.

## Установка из исходников / Source installation

Требуются Windows x64, Astra 0.2.7+, Python 3.13 и Astra Plugin CLI.

```powershell
git clone https://github.com/superdedkot/nya-control.git
Set-Location nya-control
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Для FPS скачайте **консольный PresentMon 2.3.1 x64** из официального выпуска:
https://github.com/GameTechDev/PresentMon/releases/download/v2.3.1/PresentMon-2.3.1-x64.exe

Поместите файл в `tools/PresentMon.exe`. Он не включён в репозиторий; не подменяйте его GUI-приложением. CPU/GPU-мониторинг работает без него.

Включите Developer Mode в Astra и подключите папку с `plugin.toml` через Sideload либо выполните:

```powershell
astra-plugin dev .
```

**Права FPS:** полностью завершите Astra, включая трей, и запустите от администратора. Другой вариант — настроенное администратором членство в Performance Log Users с повторным входом в Windows. Плагин не повышает права самостоятельно. Обычный автозапуск Astra не сохраняет повышенный запуск прошлого сеанса.

Если Windows отказывает в доступе к ETW, нажмите **«Да, перезапустить от администратора»** и подтвердите запрос Windows (UAC) от той же учётной записи. Astra может быть закрыта принудительно, поэтому завершите текущие операции перед нажатием. Отмена UAC оставляет Astra запущенной. Автозапуск не меняется; CPU, GPU, память и виджет продолжают работать без FPS.

**English setup:** clone this repository, install requirements, download the official PresentMon console executable as `tools/PresentMon.exe`, enable Astra Developer Mode and sideload the source folder. ETW capture requires appropriate Windows privileges. This is a source distribution, not an Astra Store listing.

## Виджет

Включите «Виджет поверх окон». В «Настроить виджет» выберите показатели. Для игры включите «Зафиксировать виджет»: мышь проходит сквозь окно. Чтобы переместить его, снимите фиксацию в Astra.

Используйте оконный режим или «без рамки». Эксклюзивный fullscreen, защищённый рабочий стол и другие topmost-окна могут скрыть виджет. Позиция после перезапуска пока не сохраняется.

## Данные и ограничения

- Настройки: `%LOCALAPPDATA%/NyaControl/overlay.json`.
- Журнал при ручном включении: `%LOCALAPPDATA%/NyaControl/recordings/telemetry-*.jsonl`. Старые файлы этого шаблона удаляются при ротации. Содержит PID, названия устройств и метрики, но не заголовки окон или чаты. После перезапуска запись выключена.
- Диагностика: `%LOCALAPPDATA%/NyaControl/fps-diagnostic.json`. Может содержать имена процессов и фрагменты CSV; проверяйте перед публикацией.
- FPS — частота отправки кадров процессом, не герцы монитора и не гарантированное число показанных кадров. Усреднение за 2 секунды, виджет обновляется 5 раз в секунду. Сбор перезапускается при смене процесса и примерно раз в минуту.
- CPU/GPU load is system-wide unless explicitly marked as process CPU. Child render processes and multiple swap chains may need additional support.
- GPU Busy может быть неточным при HAGS и отдельных API/драйверах, он не устанавливает причину ограничения FPS.
- Опрос оборудования примерно раз в секунду, NVIDIA — раз в две секунды, CPU-температур — примерно раз в пять секунд. Замеры не являются синхронизированной покадровой трассировкой.
- Температуры AMD/Intel GPU пока не реализованы. Несколько NVIDIA с одинаковыми названиями могут сделать сопоставление датчиков неоднозначным.
- Плагин не устанавливает драйверы датчиков и не меняет системные политики. При запуске может очищать только осиротевшие ETW-сеансы NyaControl с подтверждённо завершённым владельцем.
- Влияние мониторинга на производительность количественно не измерено. Запись синхронная; медленный диск может удлинить аппаратный интервал.
- Локальная сборка `.astraplugin` пока не включает `tools/PresentMon.exe`; для полного FPS используйте исходную папку.

## Проверки / Development

```powershell
.\.venv\Scripts\python.exe tools/validate.py
.\.venv\Scripts\python.exe tools/probe_overlay.py
```

`validate.py` запускает unittest, проверки JavaScript/DOM, строгую проверку манифеста и протокольные тесты Astra. Пробы оборудования читают реальные датчики. `probe_overlay.py` кратковременно показывает тестовое окно, не измеряя реальный FPS.

`compare_presentmon.py` и `probe_etw.py` запускайте отдельно от плагина: они создают временные ETW-сеансы и сохраняют локальные отчёты. Для `probe_etw.py` нужен отдельно загруженный PresentMon 2.6.1. Повышение прав пользователь подтверждает сам.

## Лицензия / License

Nya Control — MIT, см. [LICENSE](LICENSE). PresentMon — отдельный проект Intel под MIT: [официальный репозиторий](https://github.com/GameTechDev/PresentMon). Astra Plugin SDK устанавливается как зависимость и имеет собственные лицензионные условия.
