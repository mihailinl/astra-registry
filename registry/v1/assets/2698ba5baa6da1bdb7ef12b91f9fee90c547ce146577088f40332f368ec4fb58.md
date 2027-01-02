**English and Korean are both supported. Pick the language on the plugin page.**
**영어와 한국어를 모두 지원해요. 플러그인 페이지에서 언어를 고르세요.**

[English](#avatar-speech-bubble) · [한국어](#아바타-말풍선)

# Avatar Speech Bubble

Shows what your character says in a speech bubble over her head. For Windows.

- Chat and voice replies appear as text. Long replies are split into sentences and shown one after another.
- The bubble follows her head and never blocks mouse clicks.
- Choose the colour (white, black, pink), the text size and how long it stays.
- By default nothing is shown over full screen games and videos. You can turn that on.

Open it from the menu (≡): **Speech bubble**.

## Names and language

On the plugin page, **Names and language** sets your character's name, what she calls you, and English or Korean. Set it once and it also applies to Avatar Speech Bubble, PC Status Buddy, Avatar Stay Put and Our Story. Left empty, her name is Astra and she uses no pet name.

## Privacy

Settings and records stay on this PC, in `%APPDATA%\astra\astra\config\avatar-friends`. To show replies, the plugin reads Astra's chat history files on this PC. It sends nothing over the internet.

## Bubbles from other plugins

Add a line to the end of `avatar-friends\say.jsonl` and it shows as a bubble: `{"at": <now, in milliseconds>, "text": "Hi!"}`

Made by MadPenguin. MIT licence.

---

# 아바타 말풍선

캐릭터가 하는 말을 머리 위 말풍선으로 보여 주는 Astra 플러그인이에요. Windows용이고 한국어와 영어 중에 고를 수 있어요.

- 채팅과 음성 대답을 글자로 보여 줘요. 긴 대답은 문장 단위로 나눠서 차례로 떠요.
- 말풍선은 캐릭터의 머리를 따라다니고, 마우스 클릭을 막지 않아요.
- 색(하양, 검정, 분홍), 글자 크기, 떠 있는 시간을 바꿀 수 있어요.
- 전체 화면 게임이나 영상 위에는 기본으로 뜨지 않아요. 켤 수도 있어요.

페이지는 메뉴(≡)의 **말풍선**이에요.

## 이름과 호칭, 언어

페이지의 **이름과 호칭, 언어**에서 캐릭터 이름, 나를 부르는 말, 언어를 정해요. 한 번 정하면 같은 제작자의 말풍선, PC 상태, 자리 지키기, 우리 사이에 함께 적용돼요. 비워 두면 이름은 "아스트라"이고 호칭은 부르지 않아요.

## 개인 정보

설정과 기록은 이 PC의 `%APPDATA%\astra\astra\config\avatar-friends` 폴더에만 저장돼요. 말풍선을 띄우려고 Astra의 대화 기록 파일을 이 PC 안에서 읽기만 해요. 인터넷으로 보내지 않아요.

## 다른 플러그인에서 말풍선 띄우기

`avatar-friends\say.jsonl` 끝에 한 줄을 더하면 말풍선이 떠요: `{"at": <지금 시각, 밀리초>, "text": "안녕!"}`

제작: MadPenguin. MIT 라이선스예요.
