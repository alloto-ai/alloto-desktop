# Third-party notices

Alloto Desktop's own D0 source is covered by the repository's existing
`LICENSE`; this file only records notices for material adapted from other
projects.

## cc-switch

The CI workflow shape in `.github/workflows/ci.yml` (changed-path scoping,
fail-closed aggregate result checks, Windows Defender compilation-directory
exclusion, and the pinned hosted-image matrix) is adapted from
[cc-switch](https://github.com/farion1231/cc-switch), reviewed at commit
`9c4ed61`.

MIT License

Copyright (c) 2025 Jason Young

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

## GPUI

GPUI is used as an unmodified Git dependency and is licensed under
Apache-2.0 by Zed Industries. Its license and bundled-asset notices are
provided by the upstream crate.

## Geist and Geist Mono

The desktop UI bundles four static fonts of the Geist family, the typeface of
the Alloto website:

- Files: `Geist-Regular.ttf`, `Geist-Medium.ttf`, `Geist-SemiBold.ttf`, and
  `GeistMono-Regular.ttf` under `crates/alloto-desktop/assets/fonts/`
- Upstream: <https://github.com/vercel/geist-font>
- License: SIL Open Font License 1.1. The full license text ships with the
  font at `crates/alloto-desktop/assets/fonts/OFL.txt`.

Copyright 2026 The Geist Project Authors
(<https://github.com/vercel/geist-font>).

## Client logos (trademarks)

The SVG marks under `crates/alloto-desktop/assets/logos/` come from two
MIT-licensed projects. The MIT license covers those projects' files, not the
brand marks.

From the local `3rd-cc-switch` checkout
(<https://github.com/farion1231/cc-switch>), supplied by the project owner:

- `claude.svg` (Anthropic Claude; used for Claude Desktop)
- `opencode.svg` (OpenCode; redrawn after the official transparent mark, on a
  square canvas, so it reads in one color)
- `openclaw.svg` (OpenClaw; the eyes are cut out so they show in one color)

From Lobe Icons (<https://github.com/lobehub/lobe-icons>), npm package
`@lobehub/icons-static-svg` 1.107.0:

- `claudecode.svg` (Anthropic Claude Code; `claudecode-color.svg` in the package)
- `chatgpt.svg` (OpenAI ChatGPT; `openai.svg` in the package)
- `codex.svg` (OpenAI Codex; `codex-color.svg` in the package, without its white
  tile)
- `cursor.svg` (Cursor)
- `cline.svg` (Cline)
- `kilocode.svg` (Kilo Code)
- `cherrystudio.svg` (Cherry Studio)
- `hermes.svg` (Hermes Agent)
- `codebuddy.svg` (Tencent CodeBuddy; also used for WorkBuddy, which has the
  same mark. The mark is cut out of the tile of the color version.)
- `pi.svg` (pi coding agent)
- `qwen.svg` (Qwen Code)
- `copilot.svg` (GitHub Copilot CLI)
- `antigravity.svg` (Antigravity)
- `zed.svg` (Zed)
- `kimi.svg` (Kimi Code)
- `grok.svg` (Grok Build)
- `goose.svg` (Goose; the official Goose mark, distributed by Lobe Icons and
  also present in the local `3rd-magpie` copy)
- `openhands.svg` (OpenHands)
- `qoder.svg` (Qoder)

The `qwen.svg`, `copilot.svg`, `antigravity.svg`, `zed.svg`, `kimi.svg`,
`grok.svg`, `goose.svg`, `openhands.svg` and `qoder.svg` marks are taken from the
local `3rd-magpie` and `3rd-cc-switch` copies of Lobe Icons, licensed under the
same MIT terms below.

`omp.svg` is the monochrome omp mark from the local `3rd-magpie` icon set. Its
geometry matches the official omp mark in
<https://omp.sh/favicon.svg> and
<https://github.com/can1357/oh-my-pi>
(`assets/icon.svg`), used under the MIT License:

Copyright (c) 2025 Mario Zechner
Copyright (c) 2025-2026 Can Bölük
Copyright (c) 2026 Stencil Labs, Inc.

The MIT terms reproduced under cc-switch above apply to this mark and its
attribution.

`zcode.svg` is a single-color vector tracing of the official ZCode app icon
(`packages/desktop/build/icon.png` in <https://github.com/zai-org/ZCode>). It
is used here only to identify that client.

`zoocode.svg` is a single-color vector tracing of the official Zoo Code mark
from <https://docs.zoocode.dev/img/zoo-code-logo-dark.png>, also present in the
Zoo-Code-Org/Zoo-Code repository. It is used here only to identify that client.

`strix.svg` is a single-color vector redrawing of the official Strix mark
(`docs/logo/strix.png` in <https://github.com/usestrix/strix>, Apache License
2.0). It is used here only to identify that client.

These marks remain the trademarks of their respective owners. They are used
here only to identify the third-party clients Alloto can configure, which is a
nominative use. The project owner approved this use for public releases on
2026-12-24.

Lobe Icons is distributed under the MIT License:

Copyright (c) 2023 LobeHub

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

## magpie

No magpie source is vendored in D0. If later milestones adapt it, its MIT
notice (Copyright (c) 2026 yetone) must be added here and kept with the
reused code.
