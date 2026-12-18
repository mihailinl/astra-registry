# `asset-gone` — the two listings of 2026-12-17, as they stood

Byte copies of `plugins/dwertyfa-prime-ai/` (five of its versions, 0.2.25 to
0.2.29) and `plugins/game-buddy/` at the commit `bot/lib/asset-gone.mjs`
landed on. On 2026-12-17 GitHub, `registry.minice.ai` and `registry.knice.tech`
answered 404 for dwertyfa-prime-ai 0.2.27 to 0.2.29 and for both archives of
game-buddy 0.1.2, while 0.2.26 was still on GitHub.

`bot/tests/asset-gone.test.mjs` copies this tree into a temporary git
repository and replays that day against a fake network. Not edited by hand: a
listing that changes shape on `main` is a reason to add a fixture, not to
rewrite this one.
