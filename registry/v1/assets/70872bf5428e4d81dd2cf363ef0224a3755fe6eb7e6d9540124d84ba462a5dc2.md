# TinyASR for Astra

Независимый нативный STT-плагин Astra для Windows x64. Русский язык, CPU, без API-ключа и интернета во время распознавания. Модель TinyASR и Silero VAD встроены в Rust-исполняемый файл. Никаких Python, Гефеста, дополнительного процесса или загрузки моделей при первом запуске.

Установите плагин в Astra и выберите TinyASR for Astra в Настройки → Голос и звук → Распознавание речи (STT). Можно вернуться к штатному локальному STT.

Плагин получает от Astra моно f32 16 кГц, распознаёт речь потоково в RAM, возвращает частичные и финальные транскрипции. Не записывает аудио, не обращается к микрофону напрямую, не запрашивает дополнительных разрешений и не обращается к сети. История чатов и определение конца речи управляются Astra. Одна реплика до 30 секунд; качество зависит от акустики.

## Build
Rust 2024, protoc, official Astra Plugin SDK. `cargo build --release --locked` and `astra-plugin build --target windows-x64 --reproducible`. The TinyASR source and model are included under Apache-2.0; Silero VAD under MIT. See NOTICE and licenses. Independent community project, not affiliated with Astra/Minice or Telegram.

## Third-party notices

TinyASR for Astra — an independent community adapter, not an official Astra or Telegram product.
TinyASR engine and model: https://github.com/dkaraush/tinyasr and https://huggingface.co/TelegramMessenger/TinyASR — Apache-2.0. Rust adapter added for this project.
Silero VAD: https://github.com/snakers4/silero-vad — MIT.
Astra Plugin SDK (installed dependency): https://github.com/mihailinl/AstraPlugins — MPL-2.0.

### Silero VAD (MIT)

MIT License

Copyright (c) 2020-present Silero Team

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
