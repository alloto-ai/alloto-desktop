# 参与开发

给改代码的人看。怎么安装和使用见 [README](README.md)。

- PR 标题用 Conventional Commits，英文，带 scope，例如 `fix(install): …`。
- PR 走 MergeSpan 队列合并：CI 通过后加 `queue` 标签，不要手动合并。
- `README.md` 里的客户端名单必须和 `alloto-core` 的 `CLIENTS` 注册表完全一致，由
  `readme_clients` 测试检查。改用户能看到的内容时，`README.md` 和 `README.en.md` 一起改。

## 目录结构

```text
Cargo.toml                    workspace 与 GPUI 钉死的 Git rev
Cargo.lock                    锁定全部依赖（含 GPUI 及其传递依赖）
rust-toolchain.toml           固定的 Rust 工具链
.config/nextest.toml          CI 的 nextest 超时与失败汇总
crates/alloto-core/           客户端注册表、安装检测、配置写入和撤销
crates/alloto-credentials/    把 Key 存进系统钥匙串或凭据管理器
crates/alloto-desktop/        GPUI 窗口、命令行和探针模式
crates/alloto-desktop-ui-harness/  不开真实窗口的 UI 测试
crates/alloto-updater/        自动更新（还没接进发布版）
packaging/                    安装包配置
scripts/                      发布、验收和客户端核对脚本
.github/workflows/ci.yml      必过检查与 ci-gate 汇总
.github/workflows/desktop-probe.yml  单个托管镜像的检查与截图，由 ci.yml 调用
.github/workflows/desktop-release.yml  推送版本标签后打包、签名和发布
.github/mergespan.toml        合并队列要求的检查（`ci-full`）
```

GPUI 来自 `zed-industries/gpui`，固定在完整 commit
`531fd5df2f7fb9c6f8406f885c5254dfa5755ba9`。升级 GPUI 是单独的改动：更新
`Cargo.toml` 的 rev、重新生成 `Cargo.lock`，并在七个 CI 托管镜像上验证。

## 命令行

```sh
cargo run -p alloto-desktop -- status
```

`status` 不开窗口，只输出一个 JSON 对象，按 13 个客户端 id 列出，不含原始路径或显示名称
（以下为 Windows 示例，省略部分条目）：

```json
{"schema_version":1,"command":"status","results":[{"client_id":"claude-code","scope":"native","installed":false},{"client_id":"claude-desktop","scope":"native","installed":true},…]}
```

`scope` 是 `native`，或在 Windows 上为 `wsl:<发行版>`。Windows 上，`status` 冷启动时会
完成一轮有界的 WSL2 自动发现（第一次不需要先有缓存）：先读注册表，没有任何可用 WSL2 注册
时不运行 `wsl.exe`；有注册时运行一次不启动发行版的 `wsl.exe -l --running -q`（最多 10 秒），
只对这次成功列表里写着正在运行的发行版各探测一次固定脚本（每个最多 30 秒）；每次探测前和
探测结束后，如果运行列表已经超过 3 秒（`RUNNING_MAX_AGE`），会重新确认运行列表，重新确认
失败就停止探测。刚查完恰好停掉、因此被重新启动的极少见情况可以接受。已经停着的发行版不会
被检测或刷新启动：只显示按注册 GUID 记下的上次客户端 id（不含路径），只有非启动的运行列表
确认已停止时才标为没有运行；没有上次记录或探测失败的发行版不显示行。探测成功只记录客户端
id 到按 GUID 索引的最小缓存，不保存路径。窗口进程用另一条非阻塞路径：只读缓存的发现快照并
最多启动一轮后台发现，不等待 `wsl.exe`，下一次状态刷新或「重新检测」再显示结果。被动检测和
批量 `undo --all` 都不会启动停着的发行版，也不会把 `--all` 拆成按发行版的目标；依据运行确认
读取发行版内文件前必须确认它不超过 3 秒，不能拿过期的运行确认去读文件。没有任何已注册的
WSL2 发行版时不运行 `wsl.exe`。

显式指定范围的 `configure --client ID --wsl DISTRO --key-stdin` 和 `undo --client ID --wsl
DISTRO` 在读取标准输入里的 Key 或联网之前，先校验给的客户端、`wsl:` 范围和注册表里的注册
GUID；只对这一个「客户端 + 发行版」目标操作，不会改成操作本机目标。WSL 替换/撤销只在
Windows 上可用，只有这类显式操作（以及窗口里对那一行点「替换」或「撤销」）才可能启动指定
的已注册、已停止发行版；状态读取永远不会启动它。测试用 `test-endpoint` 构建在 Windows 上
走共享守卫校验过的 `HostedRoot`，不接受用环境变量放宽发行版/注册校验。WSL 的界面和命令行
入口已接好，但核心在 Windows 上的实际写入通路尚未接通时，`configure --wsl` / `undo --wsl`
仍返回 `unsupported_replace`，这只是本地候选；必须在 GitHub 托管的 `windows-2025` 上实际跑
过 `.github/workflows/wsl2-setup-acceptance.yml` 的端到端验收并写明结果，才能说 WSL 替换和
撤销验收通过，在那之前不要写成已通过。出错时保留同一外层结构并带 `error`，进程退出码为 1。

WSL2 范围只包括命令行工具：Claude Code、Codex、OpenCode、Kilo Code、OpenClaw、CodeBuddy、
pi、Qwen Code、Copilot CLI、Antigravity 的 `agy`、Kimi Code、Grok Build、Hermes Agent、
oh-my-pi、Goose；桌面应用、VS Code 扩展和只提供手动步骤的客户端不处理。发行版内按默认 Linux
路径写（例如 `~/.claude/settings.json`、`~/.codex/config.toml`）；在发行版里给客户端设的
目录环境变量（如 `CODEX_HOME`）读不到，按默认目录写。每个「客户端 + 发行版」有独立的备份和
撤销记录，和本机那一行分开。只针对 WSL 的替换和撤销不会同步本机的 Codex 旧会话；本机目标
保持原来的同步行为。密钥只从标准输入读取，不放进 `wsl.exe` 参数，也不写进参数、日志、报告
或诊断信息；备份在私有目录里，可能含凭据或之后的编辑，同样不写进日志，也不自动清理。

`status` 只读：macOS 检查 `/Applications` 和 `~/Applications` 里的应用程序包、命令行程序
以及 VS Code 系扩展目录；Linux 检查命令行程序和 VS Code 系扩展目录；Windows 检查卸载
注册表、`PATH`、VS Code 系扩展目录，以及 WSL2 的注册、运行状态和上次记录的客户端 id。
它不读客户端配置或凭据、不启动客户端或已停着的发行版、不在已停着的发行版里运行命令、不打开
`\\wsl.localhost` 共享路径、不联网；只对运行列表刚确认正在运行的发行版运行固定只读探测
脚本，并可能更新按 GUID 记下的最小客户端 id 缓存（不含路径或密钥）。

`installed: false` 表示**没有找到受支持的证据**，不是确认“没装”。某个来源读不全时，
依赖它的客户端会从报告里省略并带 `error`，不会把“检测不完整”写成“没装”。

`configure` 和 `undo` 会改当前用户真实的客户端配置，不要拿自己的电脑做测试。

写入时，被替换的旧文件移入 Alloto 状态目录下仅当前用户可访问的私有回滚目录，不保证与
客户端文件相邻，以方便编辑器通过已打开的句柄继续写入；这些副本可能含凭据或稍后写入的
编辑，不能自动清理。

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
- 维护者注意：等 GitHub 提供 `macos-27` 标签后，把 `xcode-27` 换成 `macos-27`。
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

上面几条只做构建和纯逻辑测试；真实窗口只在 CI 的平台 job 和手动运行时启动。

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
- 用系统命令抓屏（macOS `screencapture`、Windows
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
