# alloto-desktop

Desktop app for Alloto.

Pull requests merge through the MergeSpan queue: add the `queue` label once CI passes.

## 当前状态：D0 仓库骨架

这是 D0 的仓库骨架，只包含：

- 一个最小 Rust workspace；
- 一个真实可运行的 GPUI 窗口（`cargo run -p alloto-desktop`）；
- 一个客户端名单的代码注册表，以及 README 与它的对照测试；
- CI 骨架与一个不挡合并的托管 runner 截图探针。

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
.github/workflows/desktop-probe.yml  不挡合并的托管 runner 真窗口截图实验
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

D0 只做构建和纯逻辑测试；窗口本身不在本机 CI 之外自动启动。

## CI

`.github/workflows/ci.yml` 保留 MergeSpan 队列需要的 `ci` 检查，并新增真正的汇总检查
`ci-gate`。`ci` 只在 `ci-gate` 成功时通过，所以队列仍然经由 `ci` 间接执行全部检查。

- `changes`：PR 按改动路径决定检查范围；队列候选 push、定时和手动运行一律全量，
  不依赖候选 push 的 diff；
- `actionlint`：保留原有的 workflow 语法检查；
- `rust`：`ubuntu-22.04`、`windows-2025`、`macos-15` 三平台各跑
  `cargo fmt --all --check`、
  `cargo clippy --workspace --all-targets -- -D warnings` 和
  `cargo nextest run --workspace --profile ci`；
- `readme-parity`：只编译 `alloto-core`，运行 README 与代码注册表的对照测试；
- `ci-gate`：`always()` 汇总，逐个确认上游 job 是 `success` 或 `skipped`，其余结果（失败、取消、缺失）都失败；
- `ci`：`needs: ci-gate`，复核 `ci-gate.result == success`，作为 MergeSpan 和分支保护要求的检查。

Windows 上只把编译目录 `target` 排除出 Defender 实时扫描，不改用户级
`~/.cargo`。每周一定时全量跑一次。PR 使用 `pull_request`（不是
`pull_request_target`），权限只有 `contents: read`，不读取任何 secret，只使用
GitHub 托管 runner。外部 fork 的 PR 不设分支侧拦截，仍由 GitHub 的
“Approve and run workflows”流程决定是否执行。

## 托管 runner 捕获实验（capture-only，不挡合并）

`.github/workflows/desktop-probe.yml` 是 D0 的实验，用来回答：GitHub 托管 runner
能否运行 GPUI app 并用系统截图工具抓取桌面。它：

- 可以手动 `workflow_dispatch`，也会在改动 Rust/构建文件的 PR 上自动运行；
- 三个平台各自启动 `alloto-desktop --probe-ready-file ... --probe-hold-seconds ...`；
- 应用在帧回调触发后写标记文件，workflow 随后用各平台自带截图命令抓屏，并把
  截图和应用日志作为 artifact 上传；
- **标记文件和截图都只是 capture-only 证据**：标记只说明帧回调运行过，不证明窗口
  可见或已经画出内容；截图也可能只有 runner 桌面或全黑。必须人工打开 PNG，
  确认里面确实有可见的 `Alloto Desktop — D0 probe` 窗口，才能算正面证据；
- 不修改任何客户端或用户配置，不读 secret，没有 `pull_request_target`；
- **不是必需检查**，也不自动给 PR 附截图；只有拿到人工确认过的平台证据后，才会
  另开改动决定是否把截图接入必需的 CI。job 变绿不等于窗口可见。

探针也可以本地执行（仅用于调试探针本身，不要在日常桌面自动跑）：

```sh
cargo run -p alloto-desktop -- \
  --probe-ready-file /tmp/alloto-probe-marker.txt \
  --probe-hold-seconds 15
```

## 许可证

仓库根目录的 `LICENSE` 是初始文件，本里程碑没有新增、修改或删除它。CI 组织方式参考
cc-switch 的部分已记录在 `THIRD_PARTY_NOTICES.md`；后续里程碑若复用 cc-switch 或
magpie 的 MIT 代码，也会保留对应版权声明。
