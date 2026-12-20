# alloto-desktop

Desktop app for Alloto.

Pull requests merge through the MergeSpan queue: add the `queue` label once CI passes.

## 当前状态：D0 仓库骨架 + D1 安装状态

这是 D0 的仓库骨架，加上 D1 的**只读安装状态**里程碑，包含：

- 一个最小 Rust workspace；
- 一个真实可运行的 GPUI 窗口（`cargo run -p alloto-desktop`）；
- 一个客户端名单的代码注册表，以及 README 与它的对照测试；
- `alloto-desktop status`：不开窗口，只输出一个 JSON 安装报告；
- CI 骨架：七个固定版本的托管 runner 镜像都跑编译、测试和实际可执行文件的最低系统检查；
  其中五个已验证镜像的截图抓取与校验是必需检查，另外两个镜像的截图暂时是非阻塞试运行。

**这是安装状态里程碑，不是完整产品。** 目前唯一受支持的安装证据是 Windows 卸载注册表中
匹配的 `DisplayName`（只读，分别查询当前用户、本机的 32/64 位视图）。不会探测任何文件系统
路径，包括应用程序包和 `PATH` 上的命令：只有能在查找前确认路径位于本地文件系统、并能用
固定的句柄逐级查找且不跟随链接时，才会启用这类探测。macOS 和 Linux 的 13 项均返回 `false`；
Windows 上只有匹配到卸载注册表名称的客户端才返回 `true`。它不读客户端配置或凭据、不启动
客户端、不联网、不写文件。

`installed: false` 表示**没有找到受支持的证据**，不是确认“没装”。Cline、Roo Code 是
VS Code 扩展，本里程碑没有经过验证的扩展清单，因此固定为 `false`，不根据 VS Code 或配置
目录猜测。WSL2 清单同样是 `unsupported_or_unverified`，留给 D4 用真实的 WSL2 环境验证。
配置写入、撤销、界面流程、自动更新和发布都还没有实现，本仓库当前不声称能配置任何客户端。
`alloto-core` 里尚未接通的配置写入路径已经包含一项保守的保留规则：被替换的旧文件会留在原目录，
方便编辑器通过已打开的句柄继续写入；这些文件可能含凭据或稍后才写入的编辑，Alloto 不会自动
清理。只有现有文件及其所在目录都能证明仅当前用户可访问（所有者匹配、没有组或其他用户的
权限位，且没有原生 ACL）时才会保留；检查通过固定的文件描述符读取 macOS 扩展 ACL 或 Linux
POSIX ACL，无法证明的平台或路径一律拒绝。拒绝时不会为了通过检查而修改现有文件的权限。
Windows 上的私有保留尚未验证，因此在该平台保守拒绝，不作能力声明。
`LICENSE` 是仓库初始文件，本里程碑没有改动它。

### 安装状态（命令行）

```sh
cargo run -p alloto-desktop -- status
```

输出一个 JSON 对象，按 13 个客户端 id 列出，不含原始路径或显示名称（以下为 Windows 示例，省略部分条目）：

```json
{"schema_version":1,"command":"status","results":[{"client_id":"claude-code","scope":"native","installed":false},{"client_id":"claude-desktop","scope":"native","installed":true},…]}
```

`scope` 目前只有 `native`；WSL2 的发行版清单不在本里程碑猜测或预演。出错时保留同一
外层结构并带 `error`，进程退出码为 1。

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
crates/alloto-core/           客户端注册表与只读安装状态
crates/alloto-desktop/        GPUI 窗口、探针模式与 `status` 命令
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
- 截图是 **临时的 5+2 安排**：`macos-15`、`macos-15-intel`、`xcode-27`、
  `windows-2022`、`windows-2025` 的截图抓取、PNG 校验和上传是必需检查；`macos-26-intel`、
  `windows-11-arm` 的截图只是明确标注的非阻塞试运行。两个试运行镜像的
  fmt、clippy、nextest、构建和实际可执行文件最低系统检查同样是严格必需的，缺一不可。
  等两个镜像的截图证明稳定后，用后续改动把截图重新变成七个全部必需；本地或本次改动
  不会降低编译/测试/最低系统门槛，也不修改任何 GitHub 设置。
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
  可执行文件里写死的最低系统。然后只有五个已验证镜像
  （`macos-15`、`macos-15-intel`、`xcode-27`、`windows-2022`、
  `windows-2025`）必须抓屏、校验 PNG 并上传；`macos-26-intel`、`windows-11-arm`
  也会尝试抓屏，但截图失败只保留日志、不发布无效 PNG、不阻塞 job，
  它们的编译/测试/构建/最低系统检查仍然严格必需。Rust 检查和截图在同一个 job 内完成，
  避免同一平台重复构建；
- `ci-gate`：`always()` 汇总全部十个上游结果。`changes` 和 `actionlint` 必须是
  `success`；`readme-parity` 只允许“PR + 范围解析成功 + 明确为范围外”的 `skipped`；
  七个平台 job 必须全部 `success`；其中五个截图必需镜像还必须各自带有以 `https://`
  开头的非空 artifact URL，两个试运行镜像允许没有截图或截图失败（仍会明确标注为
  试运行）。任一 runner 缺失、平台 job 失败/取消/跳过、可执行文件检查失败、必需截图
  校验失败或必需上传缺失都会失败；
- `ci`：`needs: ci-gate`，复核 `ci-gate.result == success`，作为 MergeSpan 和分支保护
  要求的唯一必需状态。

Windows 上只把编译目录 `target` 排除出 Defender 实时扫描，不改用户级
`~/.cargo`。每周一定时全量跑一次。PR 使用 `pull_request`（不是
`pull_request_target`），权限只有 `contents: read`，不读取任何 secret，只使用
GitHub 托管 runner。外部 fork 的 PR 不设分支侧拦截，仍由 GitHub 的
“Approve and run workflows”流程决定是否执行。

## 托管 runner 自动截图与窗口校验（临时 5 必需 + 2 试运行）

`.github/workflows/desktop-probe.yml` 是可复用工作流，`ci.yml` 用七个具名 job 各调用
一次，分别对应 `macos-15`、`macos-15-intel`、`windows-2022`、`xcode-27`、
`macos-26-intel`、`windows-2025`、`windows-11-arm`。可复用调用的布尔输入
`screenshot_required` 默认 `true`；`ci.yml` 只对 `macos-26-intel`、`windows-11-arm`
传 `false`。它：

- 由 `ci.yml` 在每个 PR、队列候选 push、定时和手动运行上调用，每次跑全部七个镜像；
  候选和只改文档的 PR 都不依赖 diff 跳过任何平台检查。七个镜像的截图都会尝试，
  但只有五个已验证镜像的截图失败会让检查失败；
- 也可直接 `workflow_dispatch` 手动运行，并在输入里选择要排查的单个镜像和是否需要
  截图；工作流本身不再监听 `pull_request`，避免 PR 和可复用调用重复跑两遍；
- `screenshot_required: true` 时，抓屏、PNG 校验、上传和 summary 都 fail-closed；为
  `false` 时，只有这三项截图工作允许失败（step 级 `continue-on-error`），job 的其余
  检查仍然必需，且编译/测试/构建/最低系统失败照样让 job 失败；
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
- 只有校验通过后才上传**那一张准确的 PNG**；上传步骤既没有 `always()`，也要求抓屏
  step 的 outcome 是 success，校验失败不会发布失败或可疑的截图。在五个必需镜像上，
  上传不到文件或拿不到 artifact URL 都会让 job 失败；两个试运行镜像的抓屏或上传失败
  只让截图步骤记为 failure outcome，job 仍可 success。失败时另传一个只含探针
  stdout/stderr 日志的 diagnostics artifact（条件同时识别 job failure 和试运行抓屏的
  outcome=failure），不包含 PNG、进程列表、命令行、环境变量或任何凭据。summary 只在
  截图真正上传成功后给出链接，绝不链接不存在的图片，并明确标注 required 还是 trial；
  `ci-gate` 再独立确认五个必需镜像的非空 `https://` 链接；
- 不修改任何客户端或用户配置，不读 secret，只有 `contents: read`，没有
  `pull_request_target`，只使用 GitHub 托管 runner；
- 截图来自真实窗口，但通过只代表“截图里确实有探针窗口和标记”，不是完整 UI 测试，
  也不代替后续功能验收；试运行通过也还没有把该镜像升级成必需截图。
- 这是临时的 5+2 状态：两个试运行镜像证明截图稳定后，用后续改动把它们的
  `screenshot_required` 改回 `true`，恢复七个截图全部必需。本次不改任何 GitHub
  设置，不使用 secret 或写 token，不发布也不 push。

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
