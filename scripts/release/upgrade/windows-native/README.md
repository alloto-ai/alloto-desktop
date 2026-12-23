# Windows 原生 NSIS 安装位置与 synthetic 见证试验（I 切片）

本目录只做一件事：在**一次性托管的 Windows 主机**上，用仓库当前钉死的
`cargo-packager 0.11.8` 打包真实 Alloto，再由**实际镜像/钉死 Chocolatey 的 `makensis`**
重新编译 cargo-packager 已渲染的钉死 NSIS 模板（仅试验适配），安装这个未签名安装包，
实测 per-user 安装器的**默认**和**自定义**安装目录，并与
`FOLDERID_LocalAppData\AllotoData\desktop` 这个私有数据根对照，确认二者互不包含；
同时在数据根放一个合成 synthetic 见证文件，确认**普通覆盖安装不会删除或改写它**。

这是对续单第 26 行 Windows 项的独立试验，不接管 #46/#49 的文件：

- 不修改 `packaging/windows/Packager.toml`、`scripts/release/upgrade/README.md`、
  `scripts/release/upgrade/check-install-layout.py`、`rehearse-replace.py` 或它们的测试；
- 不修改 `.github/workflows/desktop-upgrade.yml` 或 `scripts/upgrade-tests/`；
- 不修改 #17 的路径或运行时状态根；
- 只允许在全新托管 Windows runner 或一次性 Windows VM/测试账户里运行。安装试验在任何读取
  账户状态或写入之前，先要求 `GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT=github-hosted` 和
  非空 `RUNNER_TEMP`，因此普通 Windows 账户和自托管机器即使溯源闸门已取消也会被拒绝；
  检测到已有 Alloto 安装目录、`AllotoData` 目录、HKCU 安装键、原生开始菜单 Alloto 目标，或任何
  安装/数据路径上的 symlink/junction/reparse point 时，原生脚本在**任何写入之前拒绝**，
  不碰真实用户数据。观测文件只能写到 runner 临时根下的全新空目录，并以独占方式创建，
  拒绝路径也不会跟随 symlink 覆盖调用方指定的文件。

## 文件

```text
scripts/release/upgrade/windows-native/
  layout_contract.py      纯 Python 契约与裁决：Windows 路径语义、期望安装根/数据根、
                          托管 NSIS 接受策略（镜像优先/钉死 choco，不再用溯源闸门）、
                          synthetic 见证与观测裁决
  preflight_windows.py    Windows 专用只读预检：原生 FOLDERID_LocalAppData、默认/自定义位置
                          及现有键/开始菜单/重定向状态；不读包字节、不装、不启动应用
  run_native_trial.py     Windows 专用：读原生已知文件夹、创建 synthetic 见证、跑四次静默安装/覆盖、
                          读注册表和文件、写原始观测 JSON（从不启动应用）
  external_nsis.py        Windows 专用（仅托管试验）：用镜像/钉死 Chocolatey 的 makensis 重新编译
                          cargo-packager 已渲染的钉死模板（`!addplugindir` 引入独立插件），
                          隔离 cargo-packager 自己的构建，写出外部编译器证据
  build_overlay_pair.py   Windows 专用（仅托管试验）：历史模式按显式 reviewed dispatch SHA 把
                          钉死的旧 commit 与该 SHA 的新 commit 各自快照；隔离分支实验模式则把同一
                          钉死 main 源 commit（5a3f4639…，含 #134）快照两次。仅在一次性快照内注入
                          0.1.0/0.1.1：只改 workspace 继承版本成员（alloto-core / alloto-credentials /
                          alloto-desktop）的 lock 条目与依赖引用，以及 Windows、macOS 两份
                          Packager.toml；独立 excluded workspace alloto-updater 的版本、lock 条目和
                          引用都不改。跑未改动的 package-windows.ps1，再用 external_nsis.py 重建；
                          旧侧完成后移走 `.cargo-packager` 缓存，让新侧使用全新缓存；写出 manifest
                          和观测插件摘要
  run_overlay_trial.py    Windows 专用：装旧版、读注册版本/路径和已装 EXE 摘要、零参数启动
                          普通可见窗口并按精确 PID 结束、在计划的原生数据布局放合成 settings
                          文件、同路径覆盖新版、再启动新版普通可见窗口；任何 alloto-desktop.exe
                          进程已存在或进程列表不可读时拒绝安装，覆盖前还要求旧 PID 确认已结束；
                          从不启动 probe、从不传 /R 或 /D=、从不杀任意进程。分支实验模式额外：
                          仅当实际 preferences 不存在时以独占创建写入真实 v1 schema；旧版安装后
                          调用 runner-only `windows_overlay_credential_probe` 完成固定目标的
                          preflight→seed→read-old（overlay 前后各一次）→replace→remove→cleanup；
                          仅对新版普通启动捕获一张经实时 PID/HWND 验证的 CopyFromScreen 裁剪 PNG，
                          停止精确 PID 后复核 digest 不变，并写出无秘密的 evidence.json
  overlay_contract.py     纯 Python 两版本 overlay 契约与裁决：显式 reviewed SHA 必须等于
                          GITHUB_SHA、本仓库、可信 ref 以及检出 HEAD；历史模式保留原 main/
                          历史分支与钉死旧 ref；分支实验模式只接受精确隔离分支和精确 workflow
                          身份，并要求同一钉死 main 源、实际 v1 preferences 精确 digest、固定目标
                          helper 生命周期、唯一新版 PID/HWND 裁剪 PNG 与 pending human review；
                          证据目录会重新哈希 PNG 并比对 allowlist metadata；语言不从启动/hash/
                          digest 单独标记，UI Key recovery/read/write 不声称
  tests/                  上述帮助脚本周边的离线回归和 workflow 静态契约
.github/workflows/desktop-windows-native-preflight.yml
                          手动、无输入、只读、仅 windows-2022 的原生主机预检 lane（默认手动预检）
.github/workflows/desktop-windows-native-install-layout.yml
                          只能手动触发、只读权限；历史 main/历史分支模式保持原两版本 overlay、
                          无上传；精确隔离分支 `desktop-retention/windows-preferences-key-overlay`
                          运行分支实验（真实 v1 preferences、固定目标 credential 生命周期、新版
                          唯一 PID/HWND PNG + sanitized metadata，仅 verdict 通过后上传 pinned
                          artifact；不 push、不改 main）
```

## 事实来源：钉死的 NSIS 模板

证据不是文档转述，而是 `cargo-packager 0.11.8` 归档里的真实模板。哈希与 #46 记录一致：

| 项目 | 值 |
| --- | --- |
| crates.io 归档 | `cargo-packager-0.11.8.crate`，sha256 `9aa0f5056c4191007702931dce47054c98fe78cbbebbaff8c7c39d5ebeed123d` |
| 模板 | `src/package/nsis/installer.nsi`，sha256 `3ff5fde09ae24dfc031ab91f939b290f394e2c6d3549f2c43c37414716a47b7a` |
| per-user 默认安装根 | 模板第 404–406 行：`StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCTNAME}"` |
| 自定义安装位置 | 第 298–299 行始终插入 `MUI_PAGE_DIRECTORY`；静默模式用 `/D=` |
| 复用上次位置 | 第 408 行 `Call RestorePreviousInstallLocation`，第 652–656 行读 `HKCU\Software\Alloto\Alloto` 默认值 |
| 静默覆盖不跑目录页 | 目录/重装页都被 `SkipIfPassive` 等页回调包住；`/S` 下不显示页面，也不会先执行旧卸载器 |
| 覆盖时重写卸载器 | 第 511 行 `WriteUninstaller "$INSTDIR\uninstall.exe"`；本试验用它的修改时间推进证明覆盖步骤真的执行 |
| 应用启动 | 第 555–566 行：只有 GUI 完成页或静默 `/R` 会启动应用；本试验永不传 `/R` |
| 递归删除用户数据 | 只在可选的 `appdata_paths` 块内（第 637–645 行）；仓库配置没有该键，本试验也不运行卸载器 |

上游模板的 `$LOCALAPPDATA` 是 shell 已知文件夹，不是当前进程的环境变量。因此本试验：

- 用 Win32 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` 读**原生**路径；
- 只把 `LOCALAPPDATA` 环境变量作为观测记录，**不用它推导任何期望值**；
- 期望的默认安装根固定为 `<原生 FOLDERID_LocalAppData>\<productName>`；
- 期望的数据根固定为 `<原生 FOLDERID_LocalAppData>\AllotoData\desktop`。

`layout_contract.py` 会拒绝：等于、包含或被包含于数据根的安装根；从环境变量伪造出来
的“默认根”；带 `%LOCALAPPDATA%` 未展开标记或 UNC/相对/含糊写法的路径。

## 独立只读主机预检（与安装/打包路径分离）

`preflight_windows.py` 是 #62 中单独的一条只读 lane，专门回答“这台一次性托管 Windows
当前的原生 LocalAppData 是什么、默认/自定义安装位置是否为空”而不触碰安装包。它：

- 只调用原生 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` 得到基准路径，再用已提交的
  `productName` 推导 `<LocalAppData>\Alloto` 与 `<LocalAppData>\AllotoData\desktop`；
  `LOCALAPPDATA` 环境变量只记录说明，从不参与推导；
- 记录 `RUNNER_TEMP` 下的自定义目标、四个路径是否存在、HKCU 两个 Alloto 安装键在
  默认/32 位/64 位视图是否存在、每用户/公共开始菜单是否已有 Alloto 目标，以及安装/
  数据路径上是否有 symlink/junction/reparse point；
- **不读取任何安装包或 cargo-packager 缓存字节，不探测 packager，不运行安装器，不启动
  应用，不创建 `AllotoData` 或 synthetic 见证文件**；唯一写入是 runner 临时根下一个全新
  空目录中的 preflight observation（独占创建，拒绝覆盖/跟随 symlink）；
- 非 Windows、非 `GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT` 不是 `github-hosted` 或没有
  `RUNNER_TEMP` 时拒绝，因此这条 lane 只用于手动托管的一次性 `windows-2022` 作业，不在自
  托管 runner、开发机或真实用户账户上跑；
- 报告只打印到 stdout，由 workflow 追加到 step summary；脚本不接受调用方提供的任意
  summary 文件路径，也不写任何调用方指定的输出文件。

这条 lane 是独立的、无输入的 `desktop-windows-native-preflight` workflow，与安装/打包
workflow（`desktop-windows-native-install-layout`）完全分开：默认手动预检不安装 Rust、不
安装 cargo-packager、不构建安装包、不运行安装器，也不接受任何安装器输入，在干净主机上
正常完成并留下“该次运行的原生 LocalAppData 路径 + 默认/自定义位置为空”的只读观测。
即使完整试验现在会实际打包并安装，这条预检也不经过打包路径，也不变成安装证据。它**不能**证明
NSIS 实际安装位置、数据根写入/覆盖行为、应用运行时路径、卸载/升级或真实用户数据安全；
这些仍只由后续完整试验和 separate slices 负责。

## NSIS 来源：镜像优先，其次钉死 Chocolatey 包；不再用自定义溯源闸门

2026-12-21 起，托管验收按用户要求**取消 NSIS 测试的自定义溯源闸门**：

- 优先使用 runner 镜像自带的 NSIS（`windows-2022` 镜像含 NSIS 3.10，
  `C:\Program Files (x86)\NSIS\makensis.exe`）；
- 镜像没有时，回退到钉死的 Chocolatey `nsis` 包（本目录固定为 `3.10.0`）；
- 不再因为 `ApplicationID.dll` / `nsis_tauri_utils.dll` / `nsis-3.09.zip`
  没有复核过的上游 SHA-256 而拒绝打包或安装。

上游身份仍作为**只读诊断**保留：`NSIS_PLUGIN_PROVENANCE` /
`NSIS_TOOLCHAIN_PROVENANCE` 和 `provenance_gaps()` 继续记录“没有可钉死的
SHA-256”；`--check-trial-readiness` 现在只打印策略并返回 0，不再拒绝。

**镜像/Chocolatey 的 NSIS 不能作为 cargo-packager 的输入，但可作为本次试验的编译器。**
钉死的 `cargo-packager 0.11.8` 没有外部 NSIS 输入：它总是把工具链和插件下载到
`<LocalAppData>\.cargo-packager\NSIS`，再用自己的 `makensis.exe` 编译。因此：

- 托管 workflow 在 `RUNNER_TEMP` 下创建独立工作树，打包仍走未改动的
  `scripts/release/package-windows.ps1`，它用钉死模板渲染出
  `<attempt>\out\.cargo-packager\nsis\x64\installer.nsi`，并用 cargo-packager 自己的编译器
  产出一个构建；
- 随后 `external_nsis.py`（仅托管试验）先确认暂存与证据路径位于现有 `RUNNER_TEMP` 下，
  才查询原生账户路径并使用镜像优先、其次钉死 Chocolatey `nsis 3.10.0`
  的 `C:\Program Files (x86)\NSIS\makensis.exe`，对**同一份已渲染脚本**重新编译，
  用 `!addplugindir` 指向 cargo-packager 已下载的独立插件；
- cargo-packager 自己的构建被移动到 `cargo-packager-built\` 隔离，**从不安装**；
  试验只安装外部编译器重建的那个包，并记录编译器路径、`/VERSION` 观测值、已渲染模板摘要、
  两个安装包摘要；
- 编译器路径、版本、产品名或布局不符时整条 lane 直接失败（fail closed），
  不会回退到 cargo-packager 的私有下载编译器；
- 该选择只是**试验适配**：生产打包、`Packager.toml`、pin 与发布路径都不变。

插件字节仍没有复核过的上游 SHA-256：`ApplicationID.dll` 没有任何上游摘要，
`nsis_tauri_utils.dll` 只有 SHA-1 `53A7CFAE…130A`。这些插件字节仍只是**试验观测值**，
不是复核过的 pin，也不在验证后声称它们来自已验证的插件。按 2026-12-22 的验收要求，
插件 SHA-256 已**不再**是 readiness 或 match 闸门：观测到的摘要只写进证据/日志；
编译器路径/版本、渲染模板、crate 归档、产物和已装 EXE 的检查仍然保留。

## 两版本 overlay 试验（item 6；当前 workflow 运行的 lane）

`desktop-windows-native-install-layout.yml` 现在在 `windows-2022` x64 和
`windows-11-arm` ARM64 上**分别独立**跑两版本 overlay。每个目标只使用匹配 PE 架构的
本轮原生 runner；不使用交叉编译产物。

1. **两版本独立 scratch**：`build_overlay_pair.py` 把钉死旧 commit（0.1.0）和显式
   `reviewed_sha`（必须等于 `GITHUB_SHA`、本仓库、可信 main/本批准分支和检出 HEAD）
   分别 `git archive` 到 `RUNNER_TEMP` 下的独立目录，只在快照内注入 0.1.1（旧侧保持
   0.1.0）；workspace 清单/lock 与 Windows、macOS 两份 `Packager.toml` 都要改，因为
   未改动的 `package-windows.ps1` 会校验两份配置。两侧都调用
   `scripts/release/package-windows.ps1`，再调用 `external_nsis.py` 用镜像/钉死
   Chocolatey 3.10.0 的 `makensis` 重建实际安装包。旧侧完成后把
   `%LOCALAPPDATA%\.cargo-packager` 移到 scratch 旁，让新侧使用全新缓存（打包校验器
   拒绝同账户第二次运行非空缓存）。
2. **旧版安装**：`setup.exe /S /NS`（不传 `/R`、不传 `/D=`）。安装前要求没有任何
   正在运行的 `alloto-desktop.exe` 进程，且进程列表可读；不可确认时直接拒绝，因为
   钉死 NSIS 模板可能按可执行文件名结束进程。从
   `HKCU\...\Uninstall\Alloto` 读 `DisplayVersion`/`InstallLocation`，并与
   `HKCU\Software\Alloto\Alloto` 对照；记录已装 `alloto-desktop.exe` 的 SHA-256 和 PE 架构。
3. **普通可见启动**：零参数启动已装 `alloto-desktop.exe`，用 Win32
   `EnumWindows` + `GetWindowThreadProcessId` + `IsWindowVisible` 找**精确 PID** 的
   可见顶层窗口，要求标题是普通窗口 `Alloto Desktop`（不是 probe），记录 PID/hwnd/标题，
   再按精确 PID 结束进程。
4. **合成 settings 文件**：在
   `<FOLDERID_LocalAppData>\AllotoData\desktop\preferences` 写入明确标注
   `synthetic_trial = true` 的计划原生格式记录，并记录随机 nonce、SHA-256 和字节数。
5. **同路径新版覆盖**：旧进程确认退出后（未确认则不跑覆盖），再次要求没有匹配的
   `alloto-desktop.exe` 进程，然后 `<new>setup.exe /S /NS` 覆盖同一默认路径；观察
   注册版本变成 0.1.1、`InstallLocation` 不变、已装 EXE 摘要变成新版构建产物。
6. **新版普通可见启动**：同样零参数启动、精确 PID 可见窗口、精确 PID 结束；settings
   摘要必须仍与初始值一致。
7. **独立裁决**：`overlay_contract.py` 重算两版本 digest 不同、PE 架构匹配、编译器/模板/
   crate/产物检查、注册版本/路径、已装 EXE 摘要、普通可见窗口，以及 synthetic settings
   文件在每一步的 SHA-256/字节数不变。

**只声称什么**：两版真实安装包、同架构旧装→普通可见启动→合成 settings→同路径新版覆盖→
普通可见启动，以及注册版本/路径、已装 EXE 摘要和合成文件存活。**不声称**应用级 Windows
settings 持久化：两版都没有普通 Windows preferences provider，合成文件只证明文件级存活。
也**不声称**自动更新、更新器交接、回滚、中断恢复、卸载清理、跨架构/OS 最低版本升级、
签名、上传或发布。

## Windows preferences/key 分支实验（`preferences-key-overlay`；仅隔离分支）

`desktop-windows-native-install-layout.yml` 增加一个**仅限精确隔离分支**的实验模式；main 与历史
`desktop-retention/round6-windows-overlay` 仍走上面的历史两版本 overlay，行为、无上传和“无
preferences provider、仅合成文件存活”的声明都保持不变。workflow 没有新增 `mode` 输入：
`OVERLAY_MODE` 只由 `github.ref` 是否为
`refs/heads/desktop-retention/windows-preferences-key-overlay` 决定；guard、`overlay_contract.py`
和 helper 都再次要求同一仓库、精确 workflow 名/ref、`workflow_dispatch`、`GITHUB_SHA = reviewed_sha =
检出 HEAD`。不 push、不改 main；只有该分支实验在独立 verdict 通过后上传证据 artifact。

1. **同一钉死 main 源快照两次**：`build_overlay_pair.py --mode preferences-key-overlay` 把已复核
   main `5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408`（包含 #134）分别
   `git archive` 到独立 scratch，旧侧 0.1.0、新侧 0.1.1。版本只注入 workspace 中声明
   `version.workspace = true` 的成员（`alloto-core`、`alloto-credentials`、`alloto-desktop`）的
   lock 条目/依赖引用、根 `Cargo.toml` 与 Windows/macOS 两份 `Packager.toml`。**独立 excluded
   workspace `alloto-updater` 的显式版本、lock 条目和依赖引用一律不改**（不能按“四个本地包”
   一刀切）。`package-windows.ps1`、`external_nsis.py`、`.cargo-packager` 缓存隔离和 `/S /NS`
   流程保持未改。
2. **真实 UTF-8 flat v1 preferences seed**：在原生 `FOLDERID_LocalAppData` 下的
   `AllotoData\desktop\preferences` 仅当文件不存在时以独占方式创建，内容精确为
   `version = 1`、`language = chinese`、`sync_new_models = false`、`auto_update = false`、
   `remember_key = false`、`selected_model =`（空）、`target_scope = native`，无 BOM、无
   `synthetic_trial` 扩展。沿用现有全部 runner 围栏（数据/安装目录、注册表、开始菜单、reparse、
   运行中进程检查），每一步记录精确字节数和 SHA-256，最后再记录 `final_sha256`；任何变化即失败。
3. **固定目标 synthetic credential 生命周期**：旧版安装成功后，由 exact trial checkout 检出构建的
   runner-only Rust example 执行
   `cargo build --locked -p alloto-credentials --example windows_overlay_credential_probe --target <native target>`
   （x64 `x86_64-pc-windows-msvc` / ARM64 `aarch64-pc-windows-msvc`），产物必须是
   `target/<triple>/debug/examples/windows_overlay_credential_probe.exe` 且 PE 架构匹配。helper
   （`crates/alloto-credentials/examples/windows_overlay_credential_probe.rs`）自己 guard 精确
   workflow/repo/branch/native runner，且不打印任何 A/B 明文。runner 只接受该 helper 每个命令
   精确的规范 stdout 状态行（exit 0），任何未知、矛盾或近似输出都拒绝，并记录固定目标
   `ai.alloto.desktop/api-key` 的命令顺序：
   `preflight`（在任何 mutation 前证明 exact item missing）→ `seed`（合成 A）→ 旧版普通启动后
   `read-old`（overlay 前）→ 同路径新版覆盖后 `read-old`（overlay 后）→ 新版普通启动后
   `replace`（A→B 并验证）→ `remove`（B→missing 并验证）→ `cleanup`（仅安全清理 exact fixture）。
   失败路径在已经 seed 后也会尝试 cleanup；preflight 失败则不碰 credential。
4. **新版唯一 PID/HWND 裁剪 PNG**：仅新版已安装 `alloto-desktop.exe` 以零参数普通启动时，在停止
   精确 PID 之前，对已由 `EnumWindows`/`GetWindowThreadProcessId`/`IsWindowVisible` 验证的 PID
   所拥有 HWND，用现有 `System.Windows.Forms`/`System.Drawing` `CopyFromScreen` 全屏捕获后裁剪，
   保存唯一 `new-window.png`；PowerShell 捕获前后再次验证窗口 live/visible/PID/title/非最小化。
   Python 在精确 PID 停止后重新计算 PNG SHA-256，必须与捕获时一致。只产生这一张 PNG（旧启动
   禁止捕获）；`evidence.json` 是 allowlist 元数据（target/arch/版本/digest、preferences
   digest、credential 规范状态、PID/HWND/rect/PNG digest），不含 helper stdout/stderr、原始环境、
   注册表转储或任何凭据明文。
5. **独立裁决与人工复核边界**：`overlay_contract.py --mode preferences-key-overlay` 校验两版
   digest、PE、注册表/路径、已装 EXE、真实 v1 seed digest、helper 生命周期顺序、唯一 PNG 的
   PID/HWND 绑定和 `evidence.json`；workflow verdict 步骤传入 `--evidence-dir`，重新哈希 PNG 并
   比对 allowlist metadata。每个架构 job 独立报告，`fail-fast: false`。PNG 仅上传为
   `alloto-windows-preferences-key-overlay-<target>` artifact（pinned `upload-artifact`，仅 verdict
   成功后）；**语言仍为 `pending human visual review`，绝不由启动、文件 hash 或 PNG digest 单独
   标记**。没有点击、Settings UI 编辑、应用 test seam、OCR/Vision、UI Key recovery/read/write、
   真实凭据、自动更新、回滚、卸载、签名、发布或生产请求的声称。

## 旧单版本安装布局试验步骤（保留 helper 与离线契约）

以下四步静默安装布局仍由 `run_native_trial.py`/`layout_contract.py` 和离线测试保留，
用于安装根/数据根/覆盖修改时间的独立契约；当前 workflow 不再运行它，托管 lane 已改为
上面的两版本 overlay。

1. **托管 lane 与前置检查**：先要求 `GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT=github-hosted`
   和非空 `RUNNER_TEMP`，并把观测目录限制在该临时根下的全新空目录（独占创建）；之后才读取
   账户状态。crate 归档和 NSIS 模板摘要、原生缓存中的两个插件摘要以及 cargo-packager 版本
   探测全部匹配后，才准备观测目录。插件摘要只是本机观测值，没有复核过的 pin，不再据此拒绝。
   还要求：`AllotoData` 不存在、默认安装根 `<LocalAppData>\Alloto` 不存在、自定义目标及其父目录
   不存在、HKCU 两个 Alloto 安装键在默认/32 位/64 位三个注册表视图都不存在、原生开始菜单
   （每用户与公共）没有 Alloto 目标、安装/数据路径没有 symlink/junction/reparse point
   别名；并且外部编译器证据（模板摘要、编译器路径/版本、隔离的 cargo-packager 构建）必须
   与实际文件一致。
2. 显式创建 `<LocalAppData>\AllotoData\desktop` 和
   `synthetic-witness.json`（含随机 nonce，内容明确标注
   synthetic 测试数据），记录 SHA-256 与字节数。
3. 静默默认安装：`setup.exe /S /NS`，观察真实选中的安装根（从
   `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Alloto` 的
   `InstallLocation`，并与 `HKCU\Software\Alloto\Alloto` 的默认值对照）。
4. 普通覆盖：再次 `setup.exe /S /NS`（不带 `/D=`）。观察它恢复上一次默认位置；比较
   卸载器修改时间确实推进；检查 synthetic 见证摘要不变。
5. 自定义静默安装：`setup.exe /S /NS /D=<RUNNER_TEMP 下独立目录>`。`/D=` 必须最后且
   路径不含空白；观察真实选中根等于自定义目录，且与数据根不重叠。
6. 自定义安装后的普通覆盖：再次 `setup.exe /S /NS`（不带 `/D=`）。观察安装器从
   `HKCU\Software\Alloto\Alloto` 恢复上一次**自定义**位置并覆盖它；卸载器修改时间推进；
   synthetic 见证摘要不变。
7. 写出原始观测 JSON；`layout_contract.py` 独立重算所有期望并给出 PASS/FAIL。

注意：第 3 步装到默认目录后再用 `/D=` 装到自定义目录，是静默模式下的“另一个目录安装”；
模板在静默模式不执行旧卸载器，所以早先的默认目录文件会留在 runner 上。这是本序列的
已知行为，不表示自定义安装替换了默认安装；每一步只裁决**当次真实选中**的安装根与
数据根的关系。

## 绿了能说明什么 / 仍不能说明什么

**一次托管 overlay 运行的 PASS 只说明（且都来自该次真实观测）：**

- 本轮构建了钉死旧 0.1.0 与显式 reviewed dispatch SHA 的新 0.1.1 两个**不同**安装包；旧 ref
  必须等于钉死值，新 ref 必须等于该 reviewed SHA，而且 reviewed SHA 必须等于
  `GITHUB_SHA`、本仓库、可信 main/本批准分支和检出 HEAD；旧/新安装包与暂存
  `alloto-desktop.exe` 摘要不同，且两个 PE 架构都与本 runner 目标一致；
- 两侧安装包都由 witnessed 镜像/钉死 Chocolatey `makensis` 从 cargo-packager 渲染的
  钉死模板重建，cargo-packager 自己的构建被隔离、从未安装；cargo-packager 版本、crate
  归档摘要和 NSIS 模板摘要精确匹配钉死值；观测到的旧/新插件 SHA-256 写进该架构的
  summary/log，只是观测值，不是 pin，也不是通过闸门（缺失插件字节仍会让真实编译器失败）；
- 旧版 `/S /NS` 安装落在 `<原生 LocalAppData>\Alloto`，注册版本/路径与已装 EXE 摘要
  等于旧版构建产物；
- 零参数启动已装旧版，找到**精确 PID** 的普通可见窗口 `Alloto Desktop`（不是 probe），
  并按精确 PID 结束；
- 计划的原生数据布局 `<原生 LocalAppData>\AllotoData\desktop\preferences` 中的合成
  settings 文件（明确标注 synthetic）在旧版安装、旧版启动、新版覆盖、新版启动后
  SHA-256 和字节数不变；
- 新版 `/S /NS` 覆盖同一路径后，注册版本/路径和已装 EXE 摘要变成新版构建产物；
- 新版零参数启动也出现精确 PID 的普通可见窗口，并按精确 PID 结束。

**旧单版本布局 helper 的 PASS 另外说明：** 默认/自定义 `/S /NS` 安装根、四次覆盖恢复、
数据根与安装根互不包含，以及 `synthetic-witness.json` 摘要不变；它不启动应用。

**没有做、不能从绿结果推断：**

- 两版都没有普通 Windows preferences provider。合成 settings 文件只证明文件级存活，
  不证明应用读取或写入 Windows settings；#17 采用后的路径也没有验证。
- 没有运行卸载器，因此卸载清理、`appdataPaths` 勾选删除、回退都没有验证。
- 没有自动更新、更新器交接、中断恢复或回滚；只做同一架构、同一路径的手动 NSIS 覆盖。
- 只覆盖 `windows-2022` x64 与 `windows-11-arm` ARM64 的各自原生结果；没有跨架构或
  OS 最低版本升级。
- 没有签名、公证、上传、发布或生产请求；没有证明 SmartScreen/Gatekeeper 行为。
- 没有修改 #46/#49/#17 的任何文件；本试验通过只读地复用现有打包入口和当前配置工作。

**分支实验（`preferences-key-overlay`）的 PASS 只额外说明：** 同一已复核 main 源的两版安装包、
真实 v1 preferences seed 的精确 before/after digest 不变、固定目标 synthetic credential 的
preflight/seed/read-old（overlay 前后）/replace/remove/cleanup 顺序通过、以及新版唯一 PID/HWND
裁剪 PNG 与 allowlist evidence metadata 的 digest 一致。它**不**说明窗口语言已由自动检查确认
（人工目视复核仍 pending），也不说明 UI Key recovery/read/write 或 Settings UI 操作。

## 本地/托管运行

离线测试（任意宿主，不安装、不联网）：

```sh
python3 -B -m unittest discover -s scripts/release/upgrade/windows-native/tests -p 'test_*.py' -v
python3 -B scripts/release/upgrade/windows-native/layout_contract.py --check-trial-readiness  # 现在打印策略并返回 0
python3 -B scripts/release/upgrade/windows-native/overlay_contract.py --help
```

`preflight_windows.py`、`run_native_trial.py` 与 `run_overlay_trial.py` 在非 Windows、非托管
GitHub Actions、`RUNNER_ENVIRONMENT` 不是 `github-hosted` 或缺少 `RUNNER_TEMP` 时会拒绝；
本地只能跑离线测试，不能伪造 native witness 或可见窗口。需要真实观测时，只能在一次性托管的
Windows 环境里手动触发无输入的 `desktop-windows-native-preflight`（只读预检）或
`desktop-windows-native-install-layout`（两版本 overlay）。安装布局 lane 现在要求一个必填
`reviewed_sha` 输入：完整 reviewed commit，必须等于触发提交、本仓库、可信 main/本批准分支
与检出 HEAD；它不是任意 ref/SHA 覆盖。

**两版本 overlay 现在可在一次性托管 Windows 环境里手动触发；仍不要在真实在用账户上运行。**
该 lane 只计划使用一次性 Windows 环境；托管 workflow 只使用免费标准 `windows-2022` /
`windows-11-arm`、`contents: read`，无 secrets/environment/发布；历史 main/历史分支模式仍
不上传任何 artifact。只有从精确隔离分支
`desktop-retention/windows-preferences-key-overlay` 手动 dispatch（`reviewed_sha` 必须是该分支
精确 reviewed HEAD = `GITHUB_SHA`）且独立 verdict 通过时，才上传每目标唯一的新版窗口 PNG 与
`evidence.json` 供之后人工目视复核；不 push、不改 main。旧配置的 `windows-2022` 自定义 `/D=`
步骤只保留在离线 helper/契约中。

不要在真实在用的账户上运行：默认安装会写入 HKCU 安装键，并会写开始菜单快捷方式。
`/NS` 只抑制静默模式额外创建的桌面/开始菜单快捷方式；钉死模板的 GUI 分支仍会写
`$SMPROGRAMS\<文件夹>\Alloto.lnk`，所以本试验把原生（每用户和公共）开始菜单 Alloto
目标列为写入前必须为空的前置条件。脚本会在发现已有 Alloto 安装/数据/开始菜单目标时
拒绝，但这只是最后一道保护，不是隔离环境。
