# alloto-desktop

Desktop app for Alloto.

Pull requests merge through the MergeSpan queue: add the `queue` label once CI passes.

## 当前状态：D0 仓库骨架

这是 D0 的仓库骨架，只包含：

- 一个最小 Rust workspace；
- 一个真实可运行的 GPUI 窗口（`cargo run -p alloto-desktop`）；
- 一个客户端名单的代码注册表，以及 README 与它的对照测试；
- CI 骨架，以及在三个托管 runner 上自动抓取并校验真实窗口截图的必需检查。

**还没有产品功能。** 配置写入、安装检测、命令行模式、界面流程、自动更新和发布都还没有实现，本仓库当前不声称能配置任何客户端。`LICENSE` 是仓库初始文件，本里程碑没有改动它。

## 目标客户端（13 个）

D0 只登记名单。下表中的名字必须和 `alloto-core` 的 `CLIENTS` 注册表完全一致，由 `readme_clients` 测试检查。

<!-- clients:start -->
- Claude Code
- Claude 桌面端
- Codex
- OpenCode
- Kilo Code
- Cline
- Roo Code
- Cursor
- Cherry Studio
- OpenClaw
- Hermes Agent
- CodeBuddy
- WorkBuddy
<!-- clients:end -->

## 目录结构

```text
Cargo.toml                    workspace 与 GPUI 钉死的 Git rev
Cargo.lock                    锁定全部依赖（含 GPUI 及其传递依赖）
rust-toolchain.toml           固定的 Rust 工具链
.config/nextest.toml          CI 的 nextest 超时与失败汇总
crates/alloto-core/           客户端注册表（D1 在此扩展配置写入）
crates/alloto-desktop/        GPUI 窗口与探针模式
.github/workflows/ci.yml      必过检查与 ci-gate 汇总
.github/workflows/desktop-probe.yml  PR/候选构建调用的必需截图与校验工作流
```

GPUI 来自 `zed-industries/gpui`，固定在完整 commit
`531fd5df2f7fb9c6f8406f885c5254dfa5755ba9`。升级 GPUI 是单独的改动：更新
`Cargo.toml` 的 rev、重新生成 `Cargo.lock`，并在三个 CI 平台验证。

## 本地检查

需要 Rust 1.100.1（`rustup` 会读取 `rust-toolchain.toml`）和
[`cargo-nextest`](https://nexte.st/)。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --profile ci
cargo build -p alloto-desktop
```

运行窗口（会打开真实窗口，请在桌面会话中执行）：

```sh
cargo run -p alloto-desktop
```

D0 只做构建和纯逻辑测试；真实窗口只在 CI 的截图 job 和手动运行时启动。

## CI

`.github/workflows/ci.yml` 保留 MergeSpan 队列需要的 `ci` 检查，并新增真正的汇总检查
`ci-gate`。`ci` 只在 `ci-gate` 成功时通过，所以队列仍然经由 `ci` 间接执行全部检查。

- `changes`：PR 按改动路径决定检查范围；队列候选 push、定时和手动运行一律全量，
  不依赖候选 push 的 diff。路径范围包含 `.cargo/config.toml` 和 `.cargo/config`，
  避免 Cargo 配置改动绕过构建或截图检查；
- `actionlint`：保留原有的 workflow 语法检查；
- `rust`：`ubuntu-22.04`、`windows-2025`、`macos-15` 三平台各跑
  `cargo fmt --all --check`、
  `cargo clippy --workspace --all-targets -- -D warnings` 和
  `cargo nextest run --workspace --profile ci`；
- `readme-parity`：只编译 `alloto-core`，运行 README 与代码注册表的对照测试；
- `screenshots-ubuntu`、`screenshots-windows`、`screenshots-macos`：分别调用可复用的
  `desktop-probe.yml`，在对应平台启动真实 GPUI 探针窗口、抓屏、校验 PNG 里的产品标记，
  并上传截图 artifact。PR 只在桌面相关路径改动时运行，队列候选 push、定时和手动运行
  一律运行三个调用；
- `ci-gate`：`always()` 汇总。普通 job 允许 `success` 或 `skipped`；三个截图 job 必须是
  `success` 且带有非空 artifact URL，唯一例外是作用域解析成功且明确判定为范围外的 PR；
  失败、取消、缺失或没有上传都会失败；
- `ci`：`needs: ci-gate`，复核 `ci-gate.result == success`，作为 MergeSpan 和分支保护要求的检查。

Windows 上只把编译目录 `target` 排除出 Defender 实时扫描，不改用户级
`~/.cargo`。每周一定时全量跑一次。PR 使用 `pull_request`（不是
`pull_request_target`），权限只有 `contents: read`，不读取任何 secret，只使用
GitHub 托管 runner。外部 fork 的 PR 不设分支侧拦截，仍由 GitHub 的
“Approve and run workflows”流程决定是否执行。

## 托管 runner 自动截图与窗口校验（必需检查）

`.github/workflows/desktop-probe.yml` 是可复用工作流，`ci.yml` 用三个具名 job
（Ubuntu、Windows、macOS）各调用一次，用来证明三个托管 runner 都能运行真实 GPUI
窗口并把它画进截图。它：

- 由 `ci.yml` 在桌面相关路径改动的 PR 上调用；MergeSpan 队列候选 push、定时和手动
  运行都会执行三次，因此候选不依赖 diff 也会抓图；
- 也可直接 `workflow_dispatch` 手动运行，并在输入里选择要排查的单个平台；工作流本身
  不再监听 `pull_request`，避免 PR 和可复用调用重复跑两遍；
- 每个平台各自启动 `alloto-desktop --probe-ready-file ... --probe-hold-seconds ...`，
  探针窗口除原有内容外还会画出一排三个产品自有颜色的标记块；
- 用 D0 实验验证过的系统命令抓屏（Linux/Xvfb + `import`、macOS `screencapture`、
  Windows `CopyFromScreen`），随后运行 `check-probe-screenshot` 校验 PNG：必须找到
  探针窗口背景和三个标记块，且三块在同一行、顺序正确、间距合理。空白图、只有 runner
  桌面、或无关桌面图都会失败；
- 通过校验后上传截图和日志；PR 的 Checks 页面里，该 job 的 summary 会直接给出
  artifact 下载链接。上传不到文件或拿不到 artifact URL 都会让 job 失败；
- 不修改任何客户端或用户配置，不读 secret，只有 `contents: read`，没有
  `pull_request_target`，只使用 GitHub 托管 runner；
- 通过代表“截图里确实有探针窗口和标记”，不是完整 UI 测试，也不代替后续功能验收。

本地调试探针本身（不会自动抓屏；仅在需要时手动执行）：

```sh
cargo run -p alloto-desktop -- \
  --probe-ready-file /tmp/alloto-probe-marker.txt \
  --probe-hold-seconds 15
```

校验已有截图（用于排查）：

```sh
cargo run -p alloto-desktop --bin check-probe-screenshot -- path/to/screenshot.png
```

## 许可证

仓库根目录的 `LICENSE` 是初始文件，本里程碑没有新增、修改或删除它。CI 组织方式参考
cc-switch 的部分已记录在 `THIRD_PARTY_NOTICES.md`；后续里程碑若复用 cc-switch 或
magpie 的 MIT 代码，也会保留对应版权声明。
