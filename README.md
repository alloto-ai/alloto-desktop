# alloto-desktop

Desktop app for Alloto.

Pull requests merge through the MergeSpan queue: add the `queue` label once CI passes.

## 下载与安装

只从官方来源下载：[GitHub Releases](https://github.com/alloto-ai/alloto-desktop/releases)
或 [alloto.ai](https://alloto.ai) 的下载页。**如果 GitHub Releases 上还没有带版本号的
安装包，说明正式发布尚未发生**；发布之后，安装包会出现在 GitHub Releases，校验值以官方
`https://dl.alloto.ai/desktop/downloads.json` 为准。不要使用第三方镜像、转载链接或
重新打包的安装器。

正式发布包含四个安装包，按系统和架构选择：

| 系统 | 架构 | 安装包 |
| --- | --- | --- |
| macOS 12.0 及以上 | Apple 芯片 | `.dmg` |
| macOS 12.0 及以上 | Intel | `.dmg` |
| Windows 10 1903 及以上 | x64 | per-user `-setup.exe` |
| Windows 10 1903 及以上 | ARM64 | per-user `-setup.exe` |

发布后从官方 `https://dl.alloto.ai/desktop/downloads.json` 读取每个文件的 SHA-256；
GitHub Releases 提供安装包本体。下载后先核对：macOS 用
`shasum -a 256 <下载的文件>`，Windows 用 PowerShell 的
`Get-FileHash <下载的文件> -Algorithm SHA256`。和官方清单的值不一致就停止：不要运行、
不要安装，也不要用其它方式绕过系统保护。

Windows 安装包目前没有代码签名，首次运行时 SmartScreen 可能显示「Windows 已保护你的
电脑」。只有文件确实来自上面的官方来源、且 SHA-256 与官方清单一致时，才点「更多信息」→
「仍要运行」。不要全局关闭 SmartScreen 或 Defender，也不要对来源不明或校验失败的文件
选择运行。

安装后能配置的范围见下一节；Windows 目前可对 Claude Code 和 Codex 的原生配置写入和撤销，
WSL 目标的写入仍返回不支持。

## 当前状态：安装状态与设置写入

这是最初的 D0 仓库骨架，加上后续的安装检测和设置写入，包含：

- 一个最小 Rust workspace；
- 一个真实可运行的 GPUI 窗口（`cargo run -p alloto-desktop`）；
- 一个客户端名单的代码注册表，以及 README 与它的对照测试；
- `alloto-desktop status`：不开窗口，只输出一个 JSON 安装报告；
- CI 骨架：七个固定版本的托管 runner 镜像都跑编译、测试和实际可执行文件的最低系统检查；
  其中五个镜像还必须抓到并校验一张真实窗口截图。

**这是安装状态与设置写入的里程碑，不是完整产品。** `status` 是只读的安装清单：macOS
检查 `/Applications` 和 `~/Applications` 里的应用程序包、`PATH` 命令以及 VS Code 系
扩展目录；Linux 检查 `PATH` 命令和 VS Code 系扩展目录；Windows 检查卸载注册表、
`PATH`、VS Code 系扩展目录和 WSL2 注册状态。它不读客户端配置或凭据、不启动客户端、
不联网、不写文件。

`installed: false` 表示**没有找到受支持的证据**，不是确认“没装”。某个来源读不全时，
依赖它的客户端会从报告里省略并带 `error`，不会把“检测不完整”写成“没装”。WSL2 证据
按发行版分别报告。

配置写入和撤销在 macOS、Linux 和 Windows 的原生范围对 Claude Code 和 Codex 启用；其余
客户端没有写入路径，Claude 桌面端只有尚未启用的 profile 编辑准备，WSL 目标的写入返回
不支持。自动更新和发布流程仍未接通。当前写入把被替换的旧文件移入 Alloto 状态目录下
仅当前用户可访问的私有回滚目录，不保证与客户端文件相邻，以方便编辑器通过已打开的
句柄继续写入；这些副本可能含凭据或稍后写入的编辑，不能自动清理。旧版记录留在原
文件旁的副本保持原位，不会自动迁移或清理。
`LICENSE` 是仓库初始文件，本里程碑没有改动它。

### 安装状态（命令行）

```sh
cargo run -p alloto-desktop -- status
```

输出一个 JSON 对象，按 13 个客户端 id 列出，不含原始路径或显示名称（以下为 Windows 示例，省略部分条目）：

```json
{"schema_version":1,"command":"status","results":[{"client_id":"claude-code","scope":"native","installed":false},{"client_id":"claude-desktop","scope":"native","installed":true},…]}
```

`scope` 是 `native`，或在 Windows 上为 `wsl:<发行版>`；WSL2 只报告已注册的发行版，
不扫描发行版内部文件系统。出错时保留同一外层结构并带 `error`，进程退出码为 1。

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
.github/workflows/desktop-probe.yml  单个托管镜像的检查与截图，由 ci.yml 调用
.github/mergespan.toml        合并队列要求的检查（`ci-full`）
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
- `macos-15-intel`、`windows-2022`、`windows-2025` 的截图抓取、PNG 校验和上传是必需
  检查；`macos-15`、`xcode-27` 仍是真实托管镜像，但只在每天 `main` 的定时运行里各跑一次，
  不参与 PR 或合并队列，也不计入必需结果。`macos-26-intel`、`windows-11-arm` 不截图
  （试运行两百多次没有一次成功），它们的 fmt、clippy、nextest、构建和实际可执行文件
  最低系统检查同样严格必需。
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

D0 只做构建和纯逻辑测试；真实窗口只在 CI 的平台 job 和手动运行时启动。

## CI

GitHub 托管的 macOS 机器整个组织同时最多用五台，还经常缺货，所以只在决定能不能合并的
地方跑：

| 改动 | PR | 合并队列的候选 |
| --- | --- | --- |
| 产品代码 | Linux + 3 个 Windows job | Linux + 3 个 Windows job + 2 个 macOS job |
| 只改 `scripts/`、`packaging/`、其他 workflow | 只有 Linux | 只有 Linux |

每天定时运行跑全套（含只在定时运行里跑的 `macos-15`、`xcode-27`）；手动运行只跑必需矩阵。

- `changes`：判断改动范围。候选和 PR 的检出都是以 `main` 为第一父提交的合并提交，所以
  直接看它相对第一父提交改了哪些文件。只有全部文件都在豁免名单里才跳过七个平台 job；
  名单外的路径、空 diff 或命令失败一律按产品代码处理。豁免名单写在这个 job 里，平台 job
  或 Rust 测试开始读取 `scripts/`、`packaging/` 下的文件时，要把它从名单里去掉；
- `actionlint`：workflow 语法检查，每个事件都跑；
- `readme-parity`：只编译 `alloto-core`，运行 README 与代码注册表的对照测试；PR 明确
  判定为范围外时才允许跳过；
- `screenshots-macos-15`、`screenshots-macos-15-intel`、`screenshots-windows-2022`、
  `screenshots-xcode-27`、`screenshots-macos-26-intel`、`screenshots-windows-2025`、
  `screenshots-windows-11-arm`：七个具名 job，各自调用一次可复用的
  `desktop-probe.yml`，镜像标签写死为真实托管镜像。每个 job 在同一台 runner 上按顺序
  完成：`cargo fmt --all --check`、
  `cargo clippy --locked --workspace --all-targets -- -D warnings`、
  `cargo nextest run --locked --workspace --profile ci`、构建真实可执行文件、检查
  可执行文件里写死的最低系统，再抓屏、校验 PNG 并上传（`macos-26-intel`、
  `windows-11-arm` 除外）。`screenshots-macos-15-intel` 是必需的 macOS job，另外跑无窗口的
  UI harness 和 25 项写配置测试；`screenshots-macos-15`、`screenshots-xcode-27` 只在每天
  `main` 的定时运行里各跑一次，不在 `ci-gate.needs` 里，不能阻塞或满足合并；
- `ci-gate`：`always()` 汇总全部必需上游结果。它按事件和改动范围算出每个必需 job 应该是
  `success` 还是 `skipped`，不符就失败；三个必需截图镜像跑了就必须带有以 `https://` 开头的
  非空 artifact URL，`macos-15-intel` 跑了就必须 UI harness 和 25 项写配置测试都通过；
- `ci`：复核 `ci-gate.result == success`，是 `main` 的 ruleset 对 PR 要求的必需状态；
- `ci-full`：同样复核 `ci-gate`，但只在候选上产生，是 MergeSpan 要求的检查。PR 上没有
  成功的 `ci-full`，所以 MergeSpan 不会拿没跑过 macOS 的 PR 结果直接合并。

Windows 上只把编译目录 `target` 排除出 Defender 实时扫描，不改用户级
`~/.cargo`。每天 UTC 03:41 定时全量跑一次。PR 使用 `pull_request`（不是
`pull_request_target`），权限只有 `contents: read`，不读取任何 secret，只使用
GitHub 托管 runner。外部 fork 的 PR 不设分支侧拦截，仍由 GitHub 的
“Approve and run workflows”流程决定是否执行。

## 托管 runner 自动截图与窗口校验

`.github/workflows/desktop-probe.yml` 是可复用工作流，`ci.yml` 用七个具名 job 各调用
一次，分别对应 `macos-15`、`macos-15-intel`、`windows-2022`、`xcode-27`、
`macos-26-intel`、`windows-2025`、`windows-11-arm`（其中 `macos-15`、`xcode-27` 只在
每天定时运行里调用）。可复用调用的布尔输入
`screenshot` 默认 `true`；`ci.yml` 只对 `macos-26-intel`、`windows-11-arm` 传 `false`。
它：

- 由 `ci.yml` 按上面的表调用；也可直接 `workflow_dispatch` 手动运行，在输入里选择要排查
  的单个镜像。它是独立的诊断工作流，有自己的并发组，和 `ci.yml` 的定时/普通运行分开，
  不能作为 `ci.yml` 的镜像选择入口，也不会取消或阻塞定时 CI；工作流本身不监听
  `pull_request`，避免重复跑两遍；
- `screenshot: true` 时，抓屏、PNG 校验、上传和 summary 都 fail-closed；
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
  step 的 outcome 是 success，校验失败不会发布失败或可疑的截图。上传不到文件或拿不到
  artifact URL 都会让 job 失败。失败时另传一个只含探针 stdout/stderr 日志的 diagnostics
  artifact，不包含 PNG、进程列表、命令行、环境变量或任何凭据。summary 只在截图真正上传
  成功后给出链接，绝不链接不存在的图片；`ci-gate` 再独立确认三个必需截图镜像的非空
  `https://` 链接；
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
