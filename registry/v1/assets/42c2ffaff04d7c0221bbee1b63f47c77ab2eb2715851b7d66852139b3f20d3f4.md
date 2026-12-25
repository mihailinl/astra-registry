# Music Control for Astra

![Music Control for Astra: just say what to play](https://raw.githubusercontent.com/HaruhakuGIT/astra-spotify-plugin/e7c4047842b43c100e4077e27e10c149fd0288d7/docs/images/banner.png)

**English below · Русская версия — во второй половине страницы**

**Say what you want to hear, and it plays.** No switching windows, no searching by hand: Astra finds the track, opens Spotify if it is closed and starts the music.

> “Play Daft Punk” · “Louder” · “Add this to my playlist” · “What's playing?”

## ✨ Why you will like it

- **Music by name.** A track, an album, an artist or your own playlist: one phrase is enough.
- **Spotify opens by itself.** Closed the app? Just ask for music, and the plugin starts it.
- **Lives in Astra's player.** See and control the current track in the music widget and the Dynamic Island.
- **Playlists without the mouse.** Create, rename, reorder, add the track that is playing right now.
- **Picks up where you left off.** Move the sound between your computer, phone and other devices.
- **Your account stays yours.** You sign in on Spotify's own page in your browser; the plugin never sees your password.

## 🎧 Just say it

| You want | Say |
|---|---|
| Music right now | “Play the album Discovery” |
| Your playlist | “Play my running playlist” |
| A track for later | “Add Get Lucky to the queue” |
| Quieter or louder | “Turn it down a little” |
| To skip the intro | “Seek to 1:30” |
| To keep a good find | “Like this track” |
| A new collection | “Create a playlist called Best of 2026” |
| Sound elsewhere | “Move the music to my phone” |

## 🚀 Start in 4 steps

Spotify asks you to get a free key, the **Client ID**. It is a one-time setup, and you do not need to know how to code.

1. Open [developer.spotify.com/dashboard](https://developer.spotify.com/dashboard), sign in with your Spotify account and click **Create app**. Any name will do. Tick **Web API** and paste this into **Redirect URI**: `http://127.0.0.1:8888/callback`.
2. Save, open the app's **Settings** and copy the **Client ID**, a long string of letters and digits.
3. Install the plugin and paste the Client ID into its settings.
4. Tell Astra **“sign in to Spotify”** and allow access in the browser.

That's it. Every step in detail: [setup guide](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/docs/GUIDE.md).

## 📋 What you need

| | |
|---|---|
| **System** | Windows x64 |
| **Astra** | 0.2.8 or newer |
| **Spotify** | the installed app and a Premium account |

Why your own Client ID? Spotify limits how many requests one key can make. With your own key, other people do not use up your limit.

## 🔒 Privacy

- The saved sign-in is kept in the protected Windows password store (Credential Manager).
- The plugin talks only to Spotify and to Astra on your computer. There is no server of ours in between.
- The code is open, under the MIT licence.

Before removing the plugin, tell Astra “sign out of Spotify”: this erases the saved sign-in.

## ❓ Questions

**Does it work with a free account?** Search and playlists may, but playback control needs Premium. This is a Spotify rule.

**Does it play the music itself?** No, the regular Spotify app does. The plugin tells it what to do.

**Something does not work?** See [troubleshooting](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/docs/GUIDE.md#troubleshooting) or [open an issue](https://github.com/HaruhakuGIT/astra-spotify-plugin/issues).

---

# Music Control для Астры

**Скажи, что хочешь услышать, — и оно играет.** Не нужно переключать окна и искать вручную: Астра найдёт трек, откроет Spotify, если он закрыт, и включит музыку.

> «Включи Daft Punk» · «Сделай громче» · «Добавь это в мой плейлист» · «Что играет?»

## ✨ Чем он хорош

- **Музыка по названию.** Трек, альбом, исполнитель или твой плейлист — хватит одной фразы.
- **Spotify открывается сам.** Закрыл приложение? Просто попроси музыку, плагин его запустит.
- **Живёт в плеере Астры.** Текущий трек виден в музыкальном виджете и Dynamic Island, управлять можно оттуда же.
- **Плейлисты без мышки.** Создавай, переименовывай, меняй порядок, добавляй то, что играет прямо сейчас.
- **Музыка идёт за тобой.** Переводи звук между компьютером, телефоном и другими устройствами.
- **Аккаунт остаётся твоим.** Ты входишь на странице самого Spotify в браузере, пароль плагин не видит.

## 🎧 Просто скажи

| Что хочется | Фраза |
|---|---|
| Музыку прямо сейчас | «Включи альбом Discovery» |
| Свой плейлист | «Включи мой плейлист для бега» |
| Трек на потом | «Добавь в очередь Get Lucky» |
| Тише или громче | «Сделай чуть тише» |
| Пропустить вступление | «Перемотай на 1:30» |
| Сохранить находку | «Поставь лайк» |
| Новую подборку | «Создай плейлист Лучшее 2026» |
| Звук в другом месте | «Переведи музыку на телефон» |

## 🚀 Запуск за 4 шага

Spotify просит получить бесплатный ключ, **Client ID**. Это нужно сделать один раз, уметь программировать не надо.

1. Открой [developer.spotify.com/dashboard](https://developer.spotify.com/dashboard), войди в свой аккаунт Spotify и нажми **Create app**. Название любое. Отметь **Web API**, а в поле **Redirect URI** вставь `http://127.0.0.1:8888/callback`.
2. Сохрани, открой **Settings** приложения и скопируй **Client ID** — длинную строку из букв и цифр.
3. Установи плагин и вставь Client ID в его настройки.
4. Скажи Астре **«войди в Spotify»** и разреши доступ в браузере.

Готово! Каждый шаг подробно: [инструкция](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/docs/GUIDE.ru.md).

## 📋 Что понадобится

| | |
|---|---|
| **Система** | Windows x64 |
| **Астра** | 0.2.8 или новее |
| **Spotify** | установленное приложение и аккаунт Premium |

Зачем свой Client ID? Spotify ограничивает число запросов на один ключ. Со своим ключом другие люди не расходуют твой лимит.

## 🔒 Приватность

- Сохранённый вход лежит в защищённом хранилище паролей Windows (Диспетчер учётных данных).
- Плагин общается только со Spotify и с Астрой на твоём компьютере. Нашего сервера между ними нет.
- Код открыт, лицензия MIT.

Перед удалением плагина скажи Астре «выйди из Spotify»: это сотрёт сохранённый вход.

## ❓ Вопросы

**Работает с бесплатным аккаунтом?** Поиск и плейлисты могут работать, но для управления музыкой нужен Premium. Это правило Spotify.

**Плагин сам играет музыку?** Нет, играет обычное приложение Spotify, а плагин им управляет.

**Что-то не работает?** Загляни в [решение проблем](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/docs/GUIDE.ru.md#если-что-то-не-работает) или [напиши в issues](https://github.com/HaruhakuGIT/astra-spotify-plugin/issues).

---

Music Control is an independent project and is not affiliated with Spotify. · Независимый проект, не связан со Spotify.

[Technical docs](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/docs/TECHNICAL.md) · [Changelog](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/CHANGELOG.md) · [Contributing](https://github.com/HaruhakuGIT/astra-spotify-plugin/blob/main/CONTRIBUTING.md)
