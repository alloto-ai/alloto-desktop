# alloto-desktop

Desktop app for Alloto.

Pull requests merge through the MergeSpan queue: add the `queue` label once CI passes.

## 当前状态：D0 仓库骨架

这是 D0 的仓库骨架，只包含：

- 一个最小 Rust workspace；
- 一个真实可运行的 GPUI 窗口（`cargo run -p alloto-desktop`）；
- 一个客户端名单的代码注册表，以及 README 与它的对照测试；
- CI 骨架，以及在七个固定版本的托管 runner 镜像上自动抓取并校验真实窗口截图的必需检查。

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
`Cargo.toml` 的 rev、重新生成 `Cargo.lock`，并在七个 CI 托管镜像上验证。

## 支持的最低系统与实测范围

- 编译最低系统：macOS 12.0（`MACOSX_DEPLOYMENT_TARGET=12.0`，由
  `.cargo/config.toml` 统一设置，CI 再读实际可执行文件的 minos 复核）；Windows 10
  1903 及以上（支持下限是 1903；应用清单声明 Windows 10/11 兼容，CI 再读实际可执行
  文件里嵌入的清单复核）。只有 64 位：x64 和 ARM64。
- CI 实测的托管镜像：最老的是 `macos-15`（Apple 芯片）、`macos-15-intel`、
  `windows-2022`（Windows Server 2022）；最新的是 `xcode-27`（macOS 27，Apple 芯片）、
  `macos-26-intel`（macOS 26，Intel）、`windows-2025`、`windows-11-arm`。标签写死具体版本，
  不用 `*-latest`；GitHub 下线最老镜像时，换成下一个最老的托管镜像。`xcode-27` 是当前
  GitHub 公开托管提供的 macOS 27（Apple 芯片）镜像标签，所以不以 `macos-` 开头。
- 维护者注意：等 GitHub 提供 `macos-27` 标签后，把 `xcode-27` 换成 `macos-27`。后续 D4
  里程碑使用同一个 `xcode-27` 标签；D4 受依赖门控，本次不创建。
- macOS 12 和 Windows 10 1903 本身没有在 CI 里启动测试；上面的实测范围是当前能拿到的
  最老托管镜像。CI 证明的是“按最低系统编译、并在这些托管镜像上真实运行”，不是“在
  macOS 12 / Windows 10 1903 真机上启动过”。

## 本地检查

需要 Rust 1.100.1（`rustup` 会读取 `rust-toolchain.toml`）和
[`cargo-nextest`](https://nexte.st/)。

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo nextest run --locked --workspace --profile ci
cargo build --locked -p alloto-desktop
```

CI 的依赖解析命令都带 `--locked`，只使用 `Cargo.lock` 里锁定的依赖，不在检查中悄悄
更新锁文件。

运行窗口（会打开真实窗口，请在桌面会话中执行）：

```sh
cargo run -p alloto-desktop
```

D0 只做构建和纯逻辑测试；真实窗口只在 CI 的七个平台 job 和手动运行时启动。

## CI

`.github/workflows/ci.yml` 保留 MergeSpan 队列需要的 `ci` 检查，并新增真正的汇总检查
`ci-gate`。`ci` 只在 `ci-gate` 成功时通过，所以队列仍然经由 `ci` 间接执行全部检查。
`ci` 是唯一需要配置的必需状态，七个平台 job 不单独作为必需检查。

- `changes`：只解析是否需要跑 README 对照检查。PR 读取改动路径；队列候选 push、定时
  和手动运行一律全量。过滤结果为空或异常时按“在范围内”处理（fall closed），不会因为
  范围不明而跳过检查；
- `actionlint`：workflow 语法检查，每个事件都跑；
- `readme-parity`：只编译 `alloto-core`，运行 README 与代码注册表的对照测试；这是唯一
  按路径裁剪的检查，PR 明确判定为范围外时才允许跳过；
- `screenshots-macos-15`、`screenshots-macos-15-intel`、`screenshots-windows-2022`、
  `screenshots-xcode-27`、`screenshots-macos-26-intel`、`screenshots-windows-2025`、
  `screenshots-windows-11-arm`：七个具名 job，各自调用一次可复用的
  `desktop-probe.yml`，镜像标签写死为真实托管镜像。**每个 PR 都跑全部七个镜像，包括
  只改文档的 PR。** 每个 job 在同一台 runner 上按顺序完成：
  `cargo fmt --all --check`、
  `cargo clippy --locked --workspace --all-targets -- -D warnings`、
  `cargo nextest run --locked --workspace --profile ci`、构建真实可执行文件、检查
  可执行文件里写死的最低系统、启动真实 GPUI 探针窗口抓屏并校验 PNG、上传截图。Rust
  检查和截图在同一个 job 内完成，避免同一平台重复构建；
- `ci-gate`：`always()` 汇总全部十个上游结果。`changes` 和 `actionlint` 必须是
  `success`；`readme-parity` 只允许“PR + 范围解析成功 + 明确为范围外”的 `skipped`；
  七个平台 job 必须全部 `success` 且各自带有以 `https://` 开头的非空 artifact URL。
  任一 runner 缺失、job 失败/取消/跳过、可执行文件检查失败、PNG 校验失败或上传缺失
  都会失败；
- `ci`：`needs: ci-gate`，复核 `ci-gate.result == success`，作为 MergeSpan 和分支保护
  要求的唯一必需状态。

Windows 上只把编译目录 `target` 排除出 Defender 实时扫描，不改用户级
`~/.cargo`。每周一定时全量跑一次。PR 使用 `pull_request`（不是
`pull_request_target`），权限只有 `contents: read`，不读取任何 secret，只使用
GitHub 托管 runner。外部 fork 的 PR 不设分支侧拦截，仍由 GitHub 的
“Approve and run workflows”流程决定是否执行。

## 托管 runner 自动截图与窗口校验（必需检查）

`.github/workflows/desktop-probe.yml` 是可复用工作流，`ci.yml` 用七个具名 job 各调用
一次，分别对应 `macos-15`、`macos-15-intel`、`windows-2022`、`xcode-27`、
`macos-26-intel`、`windows-2025`、`windows-11-arm`。它：

- 由 `ci.yml` 在每个 PR、队列候选 push、定时和手动运行上调用，每次跑全部七个镜像；
  候选和只改文档的 PR 都不依赖 diff 跳过截图；
- 也可直接 `workflow_dispatch` 手动运行，并在输入里选择要排查的单个镜像；工作流本身
  不再监听 `pull_request`，避免 PR 和可复用调用重复跑两遍；
- 在每个镜像上先跑 fmt、clippy、nextest，再构建实际可执行文件；macOS 读取
  `LC_BUILD_VERSION` 的 minos（必须是 12.0），Windows 读取可执行文件里嵌入的清单
  （必须声明 Windows 10），不是只检查源文件或编译参数；
- Windows 目标不直接跑 Bash step，也不用基于 Bash 的 `dtolnay/rust-toolchain`：读取
  `rust-toolchain.toml`、用原生 `rustup` 安装固定工具链、校验清单、抓屏和写 summary
  都用 PowerShell，避免 `windows-11-arm` 上 Git Bash 偶发 no-op；macOS 继续用
  `dtolnay/rust-toolchain`。`taiki-e` 的安装 action 在 Windows 上自带 pwsh 重试路径；
- 启动 `alloto-desktop --probe-ready-file ... --probe-hold-seconds ...`，探针窗口除
  原有内容外还会画出一排三个产品自有颜色的标记块；
- 用 D0 实验验证过的系统命令抓屏（macOS `screencapture`、Windows
  `CopyFromScreen`），随后运行 `check-probe-screenshot` 校验 PNG：必须找到探针窗口
  背景和三个标记块，且三块在同一行、顺序正确、间距合理。空白图、只有 runner 桌面、
  或无关桌面图都会失败；
- 只有校验通过后才上传**那一张准确的 PNG**；上传步骤没有 `always()`，校验失败不会
  发布失败或可疑的截图。失败时另传一个只含日志的 diagnostics artifact，不包含 PNG。
  summary 只在截图上传成功后给出链接，artifact 名称和 summary 都带准确镜像名。上传
  不到文件或拿不到 artifact URL 都会让 job 失败；`ci-gate` 再独立确认七个非空链接；
- 不修改任何客户端或用户配置，不读 secret，只有 `contents: read`，没有
  `pull_request_target`，只使用 GitHub 托管 runner；
- 截图来自真实窗口，但通过只代表“截图里确实有探针窗口和标记”，不是完整 UI 测试，
  也不代替后续功能验收。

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
