# Music Control for Astra

**English** | [Русский](#russian)

The plugin turns Astra into a Spotify remote: 33 tools for playback, devices,
queue, search, playlists and library.

Audio is played by the regular Spotify app — the plugin only sends commands to it
through the official Spotify Web API.

---

## What the plugin can do

### Player
- show what is playing: track, artist, album, position, device, volume, shuffle
  and repeat;
- start, resume, pause;
- next and previous track;
- seek to a position (`1:30` or milliseconds);
- volume from 0 to 100;
- shuffle and repeat (`off`, `track`, `context`);
- transfer playback to another device.

### Devices and queue
- list Spotify devices and show which one is active;
- launch Spotify on this computer if it is closed;
- what is playing now and what comes next;
- add a track to the queue.

### Search
- find a track, album, artist or playlist;
- limit the number of results.

### Playlists
- show your playlists and the tracks in them;
- create a playlist, rename it, change its description;
- add and remove tracks;
- reorder tracks;
- add the current track to a playlist;
- start a playlist from a specific track.

### Library
- like and unlike;
- check whether a track is liked;
- show saved tracks and albums.

### Service
- sign in to Spotify;
- finish sign-in manually if the browser did not return a response;
- check status: account, Premium, device, permissions;
- sign out and erase tokens.

### Example phrases

```
"what's playing"
"pause"
"next track"
"seek to 1:30"
"set volume to 40"
"turn on shuffle"
"transfer playback to the computer"
"open Spotify"
"find the track Daft Punk — Get Lucky"
"create a playlist called Best of 2026"
"add the current track to the playlist"
"like this track"
```

---

## Supported OS

| OS | Support |
|---|---|
| Windows (x64) | ✅ |
| Linux | ❌ |
| macOS | ❌ |

The plugin works only on Windows: automatic Spotify launch and device detection
rely on Windows.

---

## Requirements

- **Spotify Premium** — without it, pause, seek, volume and other player commands
  do not work (search and reading work on a free account too);
- **the Spotify app** — installed and signed in to the same account. If it is
  closed, the plugin launches it itself — the **Launch Spotify automatically**
  setting (enabled by default). If Spotify is installed in a non-standard
  location, set the path in **Spotify.exe path**;
- **your own app in Spotify for Developers** — this is where the Client ID comes
  from.

---

## Quick start

1. Launch Spotify and sign in to your account.
2. Create an app at [developer.spotify.com/dashboard](https://developer.spotify.com/dashboard)
   and copy the **Client ID**.
3. Install the plugin from the Astra Workshop and paste the Client ID into its
   settings.
4. Tell Astra **“sign in to Spotify”** and allow access in the browser.

Each step is described in detail below.

---

## Step 1. Prepare Spotify

1. Install and launch the Spotify app.
2. Sign in to the same account you will connect to Astra.
3. Make sure the account has Premium: **Settings → Account** or
   [spotify.com/account](https://www.spotify.com/account/).

If Spotify is closed, the plugin says “Spotify is not running — open the app” —
this is a hint, not an error.

---

## Step 2. Get a Client ID

The Client ID is the identifier of your app in Spotify. It is not secret and can
be stored in settings. A client secret is **not needed**: the plugin uses modern
OAuth 2.0 with PKCE.

1. Open [developer.spotify.com/dashboard](https://developer.spotify.com/dashboard)
   and sign in with the same account that has Premium.
2. Click **Create app**.
3. Fill in the fields:
   - **App name** — any name, for example `Astra Control`;
   - **App description** — any description, for example `Spotify control for Astra`;
   - **Redirect URI** — paste exactly this, character for character:

     ```
     http://127.0.0.1:8888/callback
     ```

   - **Which API/SDKs are you planning to use?** — check **Web API**.
4. Accept the terms and click **Save**.
5. Open the created app → **Settings**.
6. Copy the **Client ID** — a long string of letters and digits.

> Why you need your own app instead of a shared one: each Client ID has its own
> request quota and its own name in Spotify statistics. A shared Client ID must
> not be distributed — under load, Spotify may rate-limit the app, and it would
> break for everyone at once.

---

## Step 3. Install the plugin and enter the Client ID

1. Open the Astra Workshop, find **Music Control for Astra** and click **Install**.
   If the plugin is already installed, update it to the latest version.
2. Open the settings of **Music Control for Astra**.
3. Paste the string you copied in step 2 into the **Client ID** field.
4. You can leave the other fields untouched — the defaults suit most users.

Check the **Redirect URI** field: it must contain
`http://127.0.0.1:8888/callback` — exactly as in the Spotify dashboard.
If you changed the address in the dashboard, change it here too.

You can leave **Device name** empty: the plugin finds the computer itself — first
by the Windows name, then by the “Computer” type.

---

## Step 4. Sign in to Spotify

1. Make sure the Spotify app is running.
2. Ask Astra: **“sign in to Spotify”**.
3. A browser window opens. Allow access.
4. The tab closes by itself, and the plugin saves the tokens.

If the browser could not return a response (for example, port 8888 is busy),
Astra gives you a link. Open it, allow access, copy the full address you were
redirected to, and send it to Astra — the plugin will finish sign-in manually.

---

## Checking that everything works

1. **Status:** “what's the Spotify status” — the account, Premium and the device
   list should appear.
2. **Reading:** “what's playing”, “what devices”, “find the track …”.
3. **Control:** pause, next track, seek, volume — everything should be audible in
   the Spotify client.
4. **Playlists:** create a test playlist, add two tracks, remove one.
5. **Auto-launch:** close Spotify and ask it to play music — the plugin should
   open Spotify and start playback. Pause with the client closed still answers
   “Spotify is not running — open the app”.

---

## Plugin settings

| Setting | Purpose | Default |
|---|---|---|
| **Client ID** | identifier of your Spotify app. Required | — |
| **Redirect URI** | return address after sign-in. Must match the Spotify dashboard | `http://127.0.0.1:8888/callback` |
| **Device name** | how to find your computer among Spotify devices. Empty — auto-detect | `auto` |
| **Device ID** | exact device id. Empty — auto-detect | `auto` |
| **Default playlist** | where to add the current track when no playlist is specified | — |
| **Volume after start** | set the volume when playback starts | leave unchanged |
| **Shuffle after start** | enable shuffle on start | off |
| **Repeat after start** | `off`, `track` or `context` | leave unchanged |
| **Auto-transfer to device** | if nothing is playing, transfer playback to your computer | on |
| **Launch Spotify automatically** | if Spotify is closed, open it before playback | on |
| **Spotify.exe path** | if Spotify cannot be found automatically — specify the file or folder | auto |
| **Launch wait, sec** | how many seconds to wait for Spotify to appear in devices | 60 sec |
| **Search market** | country code (`RU`, `US`) for search. Empty — same as the account | — |
| **Search limit** | how many results to return by default | 10 |
| **Public playlist by default** | make new playlists visible to others | off |
| **Login timeout, sec** | how long to wait for the browser response before offering manual entry | 90 sec |

You can leave **Device name** and **Device ID** empty: the plugin finds the
computer itself — first by the Windows name, then by the “Computer” type. Set them
only if you have several computers and the plugin picks the wrong one.

If Spotify is closed, the plugin finds the installed version (regular or from the
Microsoft Store), launches it and waits up to 60 seconds for the computer to
appear among the devices. This works only for commands that start music; pause
and seek do not open a closed client. If Spotify is playing on a phone or a
home audio device, the plugin does not take over the audio and does not launch
anything.

---

## Limitations

These are Spotify limitations, not plugin limitations:

- audio does not go through the API — the Spotify client itself plays it;
- recommendations, “Made For You”, audio features and similar artists are closed
  to new apps;
- no lyrics, podcasts, Canvas or social features;
- the API does not launch the client by itself — the plugin works around this by
  launching Spotify and waiting for the device; this only works on Windows;
- player control requires Premium;
- an app in Spotify development mode may be limited to a small number of users —
  that is enough for personal use.

---

## Security

Tokens are stored not in the plugin folder, but here:

```
%LOCALAPPDATA%\astra-spotify-control\tokens.bin
```

The file is encrypted with Windows DPAPI with an additional plugin key, and file
permissions are granted only to your Windows user. A file copied to another
computer or opened under another user cannot be decrypted.

Tokens are not returned in tool responses, do not get into plugin settings and are
not written to logs. The “sign out of Spotify” command erases the file and clears
the cache.

For threat-model details and technical details, see
[`docs/TECHNICAL.md`](docs/TECHNICAL.md).

---

## Troubleshooting

| Message | What to do |
|---|---|
| “Enter the Client ID in the plugin settings” | step 2, then the plugin settings |
| “You need to sign in to Spotify again” | tell Astra “sign in to Spotify” |
| “Spotify is not running — open the app” | open Spotify and sign in to the same account |
| “Spotify is not running and was not found on this computer” | install Spotify or specify the path to `Spotify.exe` in the settings |
| “Could not launch Spotify” | check the path in the settings and try opening Spotify manually |
| “Spotify is running but did not appear as a device” | wait up to a minute; if it repeats, increase **Launch wait, sec** |
| “This action requires Premium” | check your Spotify Premium subscription |
| “Too many requests to Spotify” | wait a bit and try again |
| “Spotify is not responding — check your internet connection” | check the network and try again |
| “Could not find that device” | open Spotify and make sure the client is running in the same account |
| The browser did not return a response during sign-in | port 8888 is busy — use manual link entry |
| The plugin does not load | check that the plugin is enabled in Astra settings and restart Astra |
| The browser opened but access was not granted | sign in to Spotify in the browser with the same account |

---

## For developers

- Architecture, endpoints in use and threat model:
  [`docs/TECHNICAL.md`](docs/TECHNICAL.md).
- Development plan and decision history: [`docs/PLAN.md`](docs/PLAN.md).
- Preparing for publication: [`docs/PUBLISHING.md`](docs/PUBLISHING.md).
- How to help the project: [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Change history: [`CHANGELOG.md`](CHANGELOG.md).

Project checks:

```powershell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
ruff check src tests
```

---

## License

MIT. Author — HaruhakuGIT.

---

# Music Control для Астры

[English](#english) | **Русский**

Плагин делает Астру пультом управления Spotify: 33 инструмента для воспроизведения,
устройств, очереди, поиска, плейлистов и библиотеки.

Звук идёт через обычное приложение Spotify — плагин только отдаёт ему команды
через официальный Spotify Web API.

---

## Что умеет плагин

### Плеер
- показать, что играет: трек, исполнитель, альбом, позиция, устройство,
  громкость, шаффл и повтор;
- включить, продолжить, поставить на паузу;
- следующий и предыдущий трек;
- перемотка на нужное время (`1:30` или миллисекунды);
- громкость от 0 до 100;
- шаффл и повтор (`off`, `track`, `context`);
- перевести звук на другое устройство.

### Устройства и очередь
- список устройств Spotify и какое из них активно;
- запустить Spotify на этом компьютере, если он выключен;
- что играет сейчас и что будет дальше;
- добавить трек в очередь.

### Поиск
- найти трек, альбом, исполнителя или плейлист;
- ограничить число результатов.

### Плейлисты
- показать свои плейлисты и треки в них;
- создать плейлист, переименовать, поменять описание;
- добавить и убрать треки;
- поменять порядок треков;
- добавить текущий трек в плейлист;
- включить плейлист с нужного трека.

### Библиотека
- поставить и снять лайк;
- проверить, стоит ли лайк;
- показать сохранённые треки и альбомы.

### Служебное
- войти в Spotify;
- завершить вход вручную, если браузер не вернул ответ;
- посмотреть статус: аккаунт, Premium, устройство, права;
- выйти и стереть токены.

### Примеры фраз

```
«что сейчас играет»
«поставь на паузу»
«следующий трек»
«перемотай на 1:30»
«сделай громкость 40»
«включи шаффл»
«переведи звук на компьютер»
«открой Spotify»
«найди трек Daft Punk — Get Lucky»
«создай плейлист Лучшее 2026»
«добавь текущий трек в плейлист»
«поставь лайк»
```

---

## Поддерживаемые ОС

| ОС | Поддержка |
|---|---|
| Windows (x64) | ✅ |
| Linux | ❌ |
| macOS | ❌ |

Плагин работает только на Windows: автозапуск Spotify и поиск устройства
завязаны на Windows.

---

## Что понадобится

- **Spotify Premium** — без него не работают пауза, перемотка, громкость и другие
  команды плееру (поиск и чтение работают и на бесплатном аккаунте);
- **Приложение Spotify** — установленное и с выполненным входом в тот же аккаунт.
  Если оно закрыто, плагин запустит его сам — настройка **Launch Spotify
  automatically** (включена по умолчанию). Если Spotify установлен в
  нестандартное место, путь можно указать в **Spotify.exe path**;
- **Своё приложение в Spotify for Developers** — из него берётся Client ID.

---

## Быстрый старт

1. Запусти Spotify и войди в свой аккаунт.
2. Создай приложение на [developer.spotify.com/dashboard](https://developer.spotify.com/dashboard)
   и скопируй **Client ID**.
3. Установи плагин из Мастерской и вставь Client ID в его настройки.

---

*This README was truncated. [Read the rest on GitHub](https://github.com/HaruhakuGIT/astra-spotify-plugin).*
