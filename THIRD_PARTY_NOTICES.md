# Third-party notices

Alloto Desktop's own D0 source is covered by the repository's existing
`LICENSE`; this file only records notices for material adapted from other
projects.

## cc-switch

The CI workflow shape in `.github/workflows/ci.yml` (changed-path scoping,
fail-closed aggregate result checks, Windows Defender compilation-directory
exclusion, and the pinned three-platform matrix) is adapted from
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

## magpie

No magpie source is vendored in D0. If later milestones adapt it, its MIT
notice (Copyright (c) 2026 yetone) must be added here and kept with the
reused code.
