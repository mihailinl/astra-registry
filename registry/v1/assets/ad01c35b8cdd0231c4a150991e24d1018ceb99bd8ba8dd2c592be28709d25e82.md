# Valheim Reborn for Astra

An unofficial Astra plugin for **single-player Valheim Reborn on Windows x64**. Commands are designed for Russian conversations. The plugin lets Astra check her bag, follow you, gather resources, manage supplies and help in combat. It can also keep a separate journal for each Viking.

**Requires the separate Reborn Companion game mod.** Plugin 0.4.2 targets RebornCompanion.dll 0.4.2. With game module 0.4.0, automatic startup is unavailable and stopping work can still leave Astra following you. The Workshop package contains only the Astra plugin. The game, modpack, game loader, DLL, avatar integration, animation pack and pairing key are separate. If you do not already have the matching test setup, wait for the game-side installer. The Workshop voice test used plugin 0.4.1 with game module 0.4.0. Version 0.4.2 still needs a live voice test.

This is the same plugin as Reborn Companion for Valheim (ID `reborn-companion`). Keep your existing pairing when updating. The game module was tested in a live world with the 0.4.1 Workshop plugin. The new plugin has been tested with a simulated host.

**Known issues in game module 0.4.2** — Astra can walk through a closed door on the way to an item. She may also overlook a stone dropped by the player and report a missing pickaxe. Check the result of a pickup before repeating it.

## First use

1. Use one matching game mod and one plugin. Keep the old development bridge disabled. Keep Astra's normal plugin security settings.
2. With the game-side setup paired under the same Windows account, load a solo world. Ask «Что у тебя в сумке?» or «Сколько до ночи?».
3. To let Astra change inventory, fight, craft or work on her own, enable game actions in plugin settings. For example, ask «Возьми грубый лук в руки». Throwing spears and taking them back from your bag are separate choices. If a name is ambiguous, give the exact item name.
4. Automatic free mode is optional and off by default. It requires game actions. With both switches on, Astra starts once per solo world visit when ready. Turning off automatic startup leaves a running mode alone. An explicit mode choice takes priority until the next visit.
5. «Стой здесь» or «Стой на месте» asks Astra to wait. «За мной» resumes following. An emergency stop («Останови работу») also pauses new jobs. After this, use «За мной» and «Включи свободный режим» to resume work. If the game loses contact during an order, check the result in game before issuing it again.
6. Ask for progress before assuming an accepted delivery is complete. Use the current chest number for an unnamed chest. Ask about guard status without repeating the order to keep the count of shots across targets.

## Permissions and data

- **By default**, queries, following, looking and stopping are available in a connected solo world. Game actions that change your world or items, memory, automatic chat binding and spontaneous speech start off.
- **Activity state** lets the plugin wait for a quiet moment. It requests only the state change event. It does not subscribe to speech transcripts or record your microphone.
- **Send chat message** lets Astra start a visible conversation in a bound chat. Enable memory, bind a chat, and opt into homecoming conversations first. Travel conversations have a separate switch. These turns can use your model quota.
- **Your AI provider** may receive tool results and conversation prompts through Astra, including item and chest names, game events or optional journal summaries. This depends on the AI provider you selected. The plugin connects to Astra and the game locally. It contains no separate cloud service or telemetry.
- **Local files** under `%LOCALAPPDATA%\AstraValheimRebornLocal` include pairing material and, with memory enabled, visits, journals and chat bindings. Combat observations follow the Viking. World histories remain separate. Disabling memory stops collection and preserves existing records. Unbinding a chat preserves the journal. This setting does not manage Astra's general chat history.
- The plugin runs with your Windows user privileges. The local channel authenticates messages and does not encrypt them. Keep the pairing key private. Never include keys, saves or chat logs in issue reports.

## По-русски

Valheim Reborn for Astra — новое название плагина «Спутница для Valheim Reborn». Идентификатор `reborn-companion` сохранён. При обновлении оставьте действующую привязку. Игровой модуль 0.4.2 проверен в мире с плагином 0.4.1 из Мастерской. Плагин 0.4.2 прошёл проверку на стенде.

**Известные проблемы игрового модуля 0.4.2.** При подборе предмета Астра может пройти сквозь закрытую дверь. Иногда она пропускает выброшенный игроком камень и сообщает об отсутствии кирки. Перед повтором поручения проверьте результат.

**Это дополнение для Astra требует отдельного мода для одиночной игры в Valheim Reborn на Windows x64.** Мастерская устанавливает только плагин. Если у вас ещё нет совместимой игровой части и настроенного подключения, дождитесь установщика. Сохраняйте обычные настройки безопасности Astra. Запускайте только один мост.

С игровым модулем 0.4.2 просите проверить результат доставки отдельно от начала поручения. Для безымянного сундука укажите его номер из последнего списка. Чтобы узнать число выстрелов за приказ, спросите «Сколько раз ты выстрелила за эту охрану?». Повторный приказ охранять начнёт отсчёт заново.

Начните с вопросов «Что у тебя в сумке?» или «Сколько до ночи?». Команды движения и остановки доступны сразу после подключения. Для боя, обмена предметами, крафта и самостоятельной работы включите игровые действия. «Останови работу» прерывает поручение и может оставить свободный режим включённым. Если связь оборвалась, проверьте результат в игре перед повтором команды.

Плагин запрашивает состояние занятости Astra, чтобы дождаться паузы, и разрешение начинать разговор в привязанном чате. Память, автоматическая привязка и самостоятельные реплики по умолчанию выключены. Для реплик разрешите локальную память, привяжите чат и включите разговоры при возвращении домой. Для разговоров в пути есть отдельная настройка.

Astra может передавать выбранному вами ИИ-провайдеру результаты команд, названия предметов и сундуков, игровые события и сводки дневника. Самостоятельные реплики могут расходовать лимит модели. Дневники и привязки остаются на компьютере при отключении памяти. Историей чатов управляет сама Astra. Храните ключ подключения в тайне.

## Credits

Independent community project. Original code copyright © 2026 KnlCE, distributed under the MIT license. AstraPlugins — a Minice project — https://minice.ai. The package includes the unmodified SDK under MPL-2.0. See [LICENSE](LICENSE) and [third-party notices and source information](THIRD_PARTY_NOTICES.txt).
