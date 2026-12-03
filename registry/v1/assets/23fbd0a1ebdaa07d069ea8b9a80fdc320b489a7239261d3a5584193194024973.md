# FBX to VRM in a couple of clicks / Из FBX в VRM за пару кликов

Author / Автор: **VovaBOOMs** · License / Лицензия: **GPL-3.0-only** (see / см. `COPYING`)

[Русский](#русский) · [English](#english)

---

## Русский

Плагин для Astra, который превращает 3D-модели персонажей в аватары **VRM 0.x / 1.0**:
MMD (.pmx, .pmd), FBX (модели из игр, Mixamo, Blender, Unity, Unreal) и VRM.
Работает целиком на вашем компьютере: ничего не нужно устанавливать отдельно (ни Blender, ни другие программы),
модели никуда не отправляются.

### Быстрый старт

1. Установите плагин в Astra: Workshop → Plugins → найдите «Из FBX в VRM за пару кликов» → Install.
   При первом запуске Astra сама поставит нужные библиотеки — это может занять пару минут.
2. Скажите ассистенту: **«Сделай VRM из D:\models\Kei.fbx»**.
3. Готовый файл `.vrm` появится **рядом с исходной моделью** (или в папке из настроек).
   Исходный файл не изменяется, не переносится и не удаляется.

### Что можно попросить

| Просьба | Что произойдёт |
|---|---|
| «Сделай VRM из D:\models\Kei.fbx» | конвертация с настройками по умолчанию |
| «…в VRM 1.0» | сохранить в формате VRM 1.0 вместо 0.x |
| «…и сохрани анимации wave и bow» | рядом с VRM появятся файлы анимаций `.vrma` |
| «Какие есть анимации?» | список встроенных анимаций |
| **«Астра, открой VRM конвертер»** | открыть 3D-редактор в браузере |
| «Открой VRM конвертер с моделью D:\models\Kei.fbx» | открыть редактор сразу с этой моделью |

### 3D-редактор

Автоматическая конвертация даёт хороший результат для большинства моделей, но для **точной настройки**
откройте редактор. Это можно сделать двумя способами:

- попросить ассистента: **«Астра, открой VRM конвертер»**;
- или нажать **«Открыть 3D-редактор»** в карточке плагина: Workshop → Plugins → Installed →
  «Из FBX в VRM за пару кликов» (раздел «3D-редактор»). Там же можно указать путь к модели.

Редактор открывается в обычном браузере. В нём:

- **Части** — материалы и прозрачность, какие части модели оставить.
- **Физика** — волосы, юбки, хвосты, уши: какие цепочки качаются и насколько мягко.
- **Коллайдеры** (в разделе «Физика») — «шарики», которыми тело отталкивает волосы и одежду:
  - кликните по шарику на модели — он подсветится красным и выделится в списке;
  - его можно увеличить, уменьшить, сдвинуть (влево/вправо, вверх/вниз, вперёд/назад), выключить,
    удалить только этот шар или весь коллайдер;
  - с галочкой «Менять левую и правую сторону вместе» размер и положение меняются и у парного шарика
    (удаление — только у выбранного);
  - **«➕ Добавить коллайдер»** — кликните по телу, и в этом месте появится новый шарик на ближайшей кости;
    дальше его можно настроить так же, как остальные. Esc — отменить добавление.
- **Лицо** — выражения (эмоции, моргание, рот).
- **Скелет** — кости и поза.
- **Ещё** — формат и масштаб, размер текстур и файла, сведения о модели, шаблоны настроек, журнал.

Все правки сохраняются для этой модели: следующая конвертация через Astra использует их автоматически.

### Настройки

Workshop → Plugins → этот плагин → настройки:
версия VRM, папка для готовых файлов, физика волос и одежды (по умолчанию **«Плавная»** — лучше всего для Astra),
максимальное качество текстур, ограничение размера файла, русские названия выражений и частей, язык плагина.

Страница настроек показывается на языке интерфейса Astra (русский и английский). Пункт «Язык плагина»
принудительно переключает язык сообщений плагина (Как в Astra / Русский / English).

### Если что-то не так

- **Модель не находится** — укажите полный путь к файлу, например `D:\models\Kei.fbx`.
- **Архив .7z не открывается** (бывает на Windows 10) — распакуйте его сами и укажите файл модели. Архивы .zip открываются всегда.
- **Текстуры серые или белые** — положите текстуры рядом с моделью (в ту же папку или подпапку `textures`).
- **Волосы проходят сквозь тело** — откройте редактор → «Физика» → «Коллайдеры» и увеличьте или добавьте шарик
  в нужном месте.
- **Плагин не запускается после установки** — подождите, пока Astra поставит библиотеки, и перезапустите плагин
  кнопкой «Перезапустить» в его карточке.

### Установка из папки (для проверки)

1. Astra → Settings → Privacy → включить «Allow unsigned plugins».
2. Workshop → Development → вставить путь к папке плагина в «Load a plugin» и нажать кнопку загрузки.
3. После перезапуска Astra плагин, загруженный из папки, выключен — включите его на вкладке Installed.

---

## English

An Astra plugin that turns 3D character models into **VRM 0.x / 1.0** avatars:
MMD (.pmx, .pmd), FBX (game models, Mixamo, Blender, Unity, Unreal) and VRM.
Everything runs on your own computer: nothing else to install (no Blender, no other programs),
and your models are never uploaded anywhere.

### Quick start

1. Install the plugin in Astra: Workshop → Plugins → find "FBX to VRM in a couple of clicks" → Install.
   On first start Astra installs the required libraries itself; this can take a couple of minutes.
2. Tell the assistant: **"Make a VRM from D:\models\Kei.fbx"**.
3. The `.vrm` file appears **next to the original model** (or in the folder from the settings).
   The original file is never changed, moved or deleted.

### What you can ask

| Request | What happens |
|---|---|
| "Make a VRM from D:\models\Kei.fbx" | conversion with the default settings |
| "…as VRM 1.0" | save as VRM 1.0 instead of 0.x |
| "…and save the wave and bow animations" | `.vrma` animation files next to the VRM |
| "Which animations are there?" | the list of built-in animations |
| **"Astra, open the VRM converter"** | opens the 3D editor in your browser |
| "Open the VRM converter with D:\models\Kei.fbx" | opens the editor with that model |

### 3D editor

Automatic conversion gives a good result for most models; for **fine-tuning**, open the editor:

- ask the assistant: **"Astra, open the VRM converter"**;
- or press **"Open 3D editor"** on the plugin's card: Workshop → Plugins → Installed →
  "FBX to VRM in a couple of clicks" ("3D editor" section). You can enter a model path there too.

The editor opens in your normal browser (its interface is in Russian for now):

- **Parts** — materials and transparency, which parts of the model to keep.
- **Physics** — hair, skirts, tails, ears: which chains swing and how softly.
- **Colliders** (in "Physics") — the spheres the body pushes hair and clothes away with:
  - click a sphere on the model to pick it (it lights up red and is highlighted in the list);
  - make it bigger or smaller, move it (left/right, up/down, back/forward), switch it off,
    delete just that sphere or the whole collider;
  - with "change left and right together" on, size and position also change on the paired side
    (deleting only affects the picked one);
  - **«➕ Добавить коллайдер»** (Add collider) — click on the body and a new sphere appears there on the nearest bone;
    then tune it like the others. Esc cancels.
- **Face** — expressions (emotions, blinking, mouth).
- **Skeleton** — bones and pose.
- **More** — format and scale, texture and file size, model info, setting templates, log.

All edits are saved for that model, and the next conversion through Astra uses them automatically.

### Settings

Workshop → Plugins → this plugin → settings:
VRM version, output folder, hair and clothes physics (default **Smooth** — best for Astra),
best texture quality, file size limit, Russian names for expressions and parts, plugin language.

The settings page follows Astra's interface language (Russian and English). "Plugin language" forces the
language of the plugin's own messages (Like Astra / Русский / English).

### Troubleshooting

- **Model not found** — give the full path, e.g. `D:\models\Kei.fbx`.
- **A .7z archive won't open** (can happen on Windows 10) — unpack it yourself and give the model file. .zip archives always work.
- **Grey or white textures** — put the textures next to the model (same folder or a `textures` subfolder).
- **Hair goes through the body** — open the editor → Physics → Colliders and enlarge or add a sphere there.
- **The plugin doesn't start after install** — wait until Astra has installed the libraries, then press
  "Restart" on the plugin's card.

### Installing from a folder (for testing)

1. Astra → Settings → Privacy → turn on "Allow unsigned plugins".
2. Workshop → Development → paste the plugin folder path into "Load a plugin" and press the load button.
3. After Astra restarts, a plugin loaded from a folder is switched off: turn it on in the Installed tab.
