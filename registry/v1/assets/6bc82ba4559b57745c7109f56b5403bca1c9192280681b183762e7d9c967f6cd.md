# Библиотека Animation (anim-library)

Готовая библиотека анимаций и эмоций для аватара Astra: каталог клипов, проверка клипа на текущей модели и
импорт своих файлов. Работает в связке с «Контроллером Animation» (`anim-studio-plus`): его набор получает
клипы и состояния `as_lib_<id>`, а его `studio.json` — скорость, плавность, «от скуки» и темпы танцев.
Автор — Mio, лицензия MIT.

## Установка

1. Сначала поставь «Контроллер Animation» (`anim-studio-plus`) — библиотека пишет свои состояния в его набор.
2. Astra → **Мастерская** → **Плагины** → **Каталог** → «Библиотека Animation» → **Установить**.
   Файл `anim-library-<версия>-noarch.astraplugin` из GitHub Releases можно импортировать вручную:
   **Мастерская** → **Разработка** → **Импорт плагина**.
3. Страница плагина: меню **☰ (Навигация)** → **Плагины** → **Библиотека Animation**.

Если «Контроллер Animation» не установлен или его набор ещё не создан, вкладка покажет предупреждение с
подсказкой.

## Что внутри

- **77 клипов** из трёх CC0-пакетов: Quaternius Universal Animation Library — 45, KayKit Adventurers — 22,
  Vuena Blocky — 10. Танцы, безделье, сидя, ходьба и бег, зарядка, работа, бой, сон, приветствие.
- 11 категорий, у каждого клипа — теги, длительность, признак цикла, лицензия и подсказки, под какой модели
  он подходит.
- Ни одного сетевого запроса и ни одного обращения к языковой модели: только локальные файлы.

## Экран «Библиотека»

- Фильтры-чипсы по категориям, поиск по названию, тегам, id и пакету, галочки «только подходящие моей модели»
  и «только локальные», счётчик «Показано N из M».
- Карточка клипа: длительность, метка цикла, пакет, название, категория, бейдж лицензии (или «только
  локально»), теги, отметки привязок, оценка модели, переключатель **«в Anim Studio»**, кнопка **«Проверить
  на модели»** и шестерёнка привязок.
- **«в Anim Studio»** добавляет в набор состояние `as_lib_<id>`; снятие убирает только его. Ошибка записи
  показывается строкой вверху вкладки, галочка откатывается.
- **Шестерёнка «Когда играть»**: момент воспроизведения (только вручную, сама от скуки с ползунком частоты,
  под музыку с выбором темпов, при появлении вместо приветствия, при наведении курсора, при тряске мышью,
  время суток, при перетаскивании, свой пункт), ограничение по времени суток, плавность `fade`, метки
  каталога (прогулки, работа, приветствие, появление). **«Сбросить к каталогу»** возвращает значения из
  `catalog.json` и снимает активную привязку.

## Экран «Проверить на модели»

- Показывает текущего персонажа и модель: тип (VRM 1.0 / VRM 0.x / не VRM), число морфов, каналы глаз.
- **«Показать на модели»** — аватар перезапустится и сыграет клип; **«Зациклить показ»** (включено по
  умолчанию) повторяет клип по кругу, пока не нажмёшь **«Остановить показ»**.
- Оценка **«Подходит» / «Не подходит»** сохраняется в профиль модели: «Не подходит» скрывает клип при
  фильтре «только подходящие моей модели».
- **Эмоции и мимика**: сила мимики, таймаут, какой морф модели считать эмоцией (если у модели свои названия).
  Каналы глаз и губ мимика эмоций не трогает.

## Экран «Добавить свои»

- Файлы `.glb`, `.vrma` и `.fbx` остаются на этом компьютере и попадают в папку «Мои анимации»
  (`packs/local/...`, отметка `local_only: true` — в раздачу они не попадают).
- При импорте указывается название (для `.glb` со несколькими клипами — какие взять), категория и теги;
  дальше файл живёт в библиотеке как обычный клип.

## Как библиотека пишет в наборы и настройки

- **Блок-дополнение** — `animpacks/anim-studio-plus/animpack.toml`: клипы, состояния `as_lib_<id>`, варианты
  `idle` и `dance_*`, замена `greet`. Если набор контроллера ещё не создан, библиотека скажет об этом.
- **Блок собственного набора персонажа** — состояния `lib_<id>` (однократные, возврат в `idle`) для пунктов
  «Мышь и сон», «Время суток», «при перетаскивании» и своего пункта. Клипы для него — в
  `<набор>/clips/anim-library/`.
- **Раздел `lib` в `animpacks/anim-studio-plus/studio.json`** — скорость, плавность, «от скуки», темпы и
  галочка включения: единый источник правды для контроллера и библиотеки. Библиотека перечитывает файл перед
  записью и меняет только те поля, которые изменило её действие.
- Свой блок библиотека дописывает в **конец** файла между строками `# anim-library: begin` и
  `# anim-library: end`; остальные байты файла не меняются, снятие блока возвращает исходный текст
  байт-в-байт. Перед каждой записью — копия `animpack.toml.bak`, запись атомарная.
- Блок пересобирается при старте плагина, после «Применить» в контроллере (вкладка опрашивает синхронизацию
  каждые 2,5 с, пока открыта), после смены набора или персонажа и при смене части суток.
- Выключение плагина убирает оба блока и клипы `clips/anim-library/` из наборов и возвращает поля
  `studio.json` к прежним значениям; включённые клипы и привязки сохраняются в `data/state.json` и
  возвращаются при следующем включении.

## Разрешения

`[permissions]` пуст: плагин не запрашивает ни одного хостового права. Вкладка общается с плагином через
`CallFromUi` (это возможность `ui_contributions`, а не право), триггеры не запускает, в чат не пишет, на
события не подписывается, модель не вызывает. Файлы читает и пишет сам, под правами пользователя: свою папку
(`packs/`, `data/`) и папку персонажей Astra.

## Сборка и проверка

```
python -m unittest discover -s tests
astra-plugin check . --strict
astra-plugin test .
astra-plugin build .
```

Пакеты анимаций — CC0 1.0 (Quaternius Universal Animation Library, KayKit Adventurers, Vuena Blocky); свои
файлы пользователя остаются на его компьютере. Релизы собирает GitHub Actions
(`.github/workflows/release.yml`) по тегу `v<версия>`.

## Лицензия

MIT — см. файл `LICENSE`.

---

# Библиотека Animation (anim-library) — English

A library of ready-made animations and emotions for the Astra avatar: a catalogue of clips, a check of a clip
on the current model, and importing your own files. It works together with the Animation Controller
(`anim-studio-plus`): the controller's pack receives the clips and `as_lib_<id>` states, and its `studio.json`
receives clip speed, fade, "when bored" and dance tempos. Author — Mio, MIT licence.

## Installing

1. Install the Animation Controller (`anim-studio-plus`) first — the library writes its states into its pack.
2. Astra → **Workshop** → **Plugins** → **Catalogue** → "Библиотека Animation" → **Install**. A release
   `.astraplugin` file can be imported by hand: Workshop → Development → Import plugin.
3. The page itself: ☰ Navigation menu → Plugins → Библиотека Animation.

If the controller is not installed, or its pack has not been created yet, the tab shows a warning with a hint.

## What is inside

- **77 clips** from three CC0 packs: Quaternius Universal Animation Library — 45, KayKit Adventurers — 22,
  Vuena Blocky — 10: dances, idling, sitting, walking and running, workouts, work, combat, sleep, greeting.
- 11 categories; every clip carries tags, duration, a loop flag, its licence and hints for which model it fits.
- No network requests and no language model calls: local files only.

## The Library screen

- Category chips, search by name, tags, id and pack, the "only those that fit my model" and "local only"
  checkboxes, and a "shown N of M" counter.
- A clip card: duration, loop mark, pack, name, category, licence badge (or "local only"), tags, binding
  marks, the model rating, the **"into Anim Studio"** switch, the **"Check on the model"** button and the
  bindings gear.
- **"into Anim Studio"** adds the state `as_lib_<id>` to the pack; turning it off removes only that one. A
  write error is shown as a line at the top of the tab and the checkbox rolls back.
- **The "When to play" gear**: when the clip plays (manual only, on its own when bored with a frequency
  slider, to music with tempo bands, on appearing instead of the greeting, on cursor hover, on mouse shake,
  time of day, when dragged, a custom item), a time-of-day limit for automatic starts, `fade`, and catalogue
  marks (walks, work, greeting, spawn). **"Reset to catalogue"** restores the `catalog.json` values and
  clears the active binding.

## The "Check on the model" screen

- Shows the current character and model: type (VRM 1.0 / VRM 0.x / not VRM), morph count, eye channels.
- **"Show on the model"** restarts the avatar and plays the clip; **"Loop the show"** (on by default) repeats
  it until **"Stop the show"**.
- The **"Fits" / "Does not fit"** rating is stored in the model's profile: "Does not fit" hides the clip under
  the "only those that fit my model" filter.
- **Emotions and facial expression**: strength, timeout and which model morph counts as an emotion (for
  models with their own morph names). Eye and lip channels are not touched by emotion playback.

## The "Add your own" screen

- `.glb`, `.vrma` and `.fbx` files stay on this computer and go into the "My animations" folder
  (`packs/local/...`, `local_only: true` — they are never shared).
- On import you give the animation a name (for a multi-clip `.glb`, which clips to take), a category and tags;
  from then on the file lives in the library as an ordinary clip.

## How the library writes into packs and settings

- **The add-on block** — `animpacks/anim-studio-plus/animpack.toml`: clips, `as_lib_<id>` states, `idle` and
  `dance_*` variants, the `greet` replacement.
- **The character's own pack block** — `lib_<id>` states (one-shot, back to `idle`) for "Mouse and sleep",
  "Time of day", "when dragged" and a custom item; their clips live in `<pack>/clips/anim-library/`.
- **The `lib` section of `animpacks/anim-studio-plus/studio.json`** — clip speed, fade, "when bored", tempos
  and the enabled checkbox: one source of truth for the controller and the library. The library re-reads the
  file before writing and changes only the fields its own action changed.
- The library appends its block at the **end** of the file, between `# anim-library: begin` and
  `# anim-library: end`; the other bytes stay untouched, and removing the block returns the original text
  byte for byte. Before every write it keeps a copy as `animpack.toml.bak`; writes are atomic.
- The block is rebuilt on plugin start, after "Apply" in the controller (the tab polls the sync every 2.5 s
  while it is open), after a pack or character change, and when the time of day changes.
- Turning the plugin off removes both blocks and the `clips/anim-library/` files from the packs and restores
  the `studio.json` fields; enabled clips and bindings are kept in `data/state.json`.

## Permissions

`[permissions]` is empty: the plugin asks for no host permission. The tab talks to the plugin through
`CallFromUi` (a `ui_contributions` capability, not a permission); the plugin fires no triggers, sends no chat
messages, subscribes to no events and calls no model. It reads and writes files itself, with the user's own
rights: its own folder (`packs/`, `data/`) and Astra's characters folder.

## Building and checking

```
python -m unittest discover -s tests
astra-plugin check . --strict
astra-plugin test .
astra-plugin build .
```

Animation packs are CC0 1.0 (Quaternius Universal Animation Library, KayKit Adventurers, Vuena Blocky); the
user's own files stay on their computer. Releases are built by GitHub Actions (`.github/workflows/release.yml`)
on a `v<version>` tag.

## Licence

MIT — see `LICENSE`.
