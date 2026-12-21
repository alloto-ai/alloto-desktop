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
  tests/                  上述帮助脚本周边的离线回归和 workflow 静态契约
.github/workflows/desktop-windows-native-preflight.yml
                          手动、无输入、只读、仅 windows-2022 的原生主机预检 lane（默认手动预检）
.github/workflows/desktop-windows-native-install-layout.yml
                          只能手动触发、仅 windows-2022、只读权限、无上传/发布；安装试验与打包路径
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
不是复核过的 pin，也不在验证后声称它们来自已验证的插件。

## 试验步骤（同一次全新 runner 内）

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

**一次托管运行的 PASS 只说明（且都来自该次真实观测）：**

- 这台 Windows 上原生 `FOLDERID_LocalAppData` 的实际路径；
- 默认 `/S /NS` 安装真的落在 `<原生 LocalAppData>\Alloto`；
- 自定义 `/S /NS /D=...` 安装真的落在给定目录；
- 两次不带 `/D=` 的普通覆盖都恢复了上一次位置（默认和自定义各一次）；
- 数据根 `<原生 LocalAppData>\AllotoData\desktop` 与默认/自定义安装根都互不包含；
- synthetic 见证在四次步骤后仍在，SHA-256 与字节数不变；
- 已安装 `alloto-desktop.exe` 的摘要等于打包暂存目录里的构建产物，说明测的是本次钉死
  打包工具产出的真实载荷；
- 安装的安装包是外部编译器重建的：`layout_contract.py` 用这次运行的证据核对编译器路径、
  `v3.x` 版本、`!addplugindir`、已渲染模板摘要、隔离的 cargo-packager 构建摘要，
  并确认安装的安装包摘要等于重建摘要、且不等于 cargo-packager 自己的构建；
- 使用的 cargo-packager 版本、crate 归档摘要和 NSIS 模板摘要精确匹配本目录的钉死值；
  插件摘要作为本次观测记录，**不是**复核过的 pin。

**没有做、不能从绿结果推断：**

- 没有启动打包后的应用。应用实际使用的运行时数据根、#17 采用后的路径、真实用户
  配置/凭据都没有验证；这里的数据根是试验自己创建的合成目录。
- 没有运行卸载器，因此卸载清理、`appdataPaths` 勾选删除、回退都没有验证。
- 没有跨版本升级、更新器交接、重启确认或回滚；四次都是同一未签名版本的安装/覆盖。
- 只覆盖 `windows-2022` x64；Windows 11 ARM64 原生安装仍待实机。
- 没有签名、公证、上传、发布或生产请求；没有证明 SmartScreen/Gatekeeper 行为。
- 没有修改 #46/#49/#17 的任何文件；本试验通过只读地复用现有打包入口和当前配置工作。

## 本地/托管运行

离线测试（任意宿主，不安装、不联网）：

```sh
python3 -B -m unittest discover -s scripts/release/upgrade/windows-native/tests -p 'test_*.py' -v
python3 -B scripts/release/upgrade/windows-native/layout_contract.py --check-trial-readiness  # 现在打印策略并返回 0
```

`preflight_windows.py` 与 `run_native_trial.py` 在非 Windows、非托管 GitHub Actions、
`RUNNER_ENVIRONMENT` 不是 `github-hosted` 或缺少 `RUNNER_TEMP` 时会拒绝；本地只能跑离线
测试，不能伪造 native witness。需要真实的只读 preflight 观测时，只能在一次性托管的
Windows 环境里手动触发无输入的 `desktop-windows-native-preflight` workflow：它不安装
Rust、不打包、不运行安装器，在干净主机上正常完成。

**完整安装试验现在可在一次性托管 Windows 环境里手动触发；仍不要在真实在用账户上运行。**
该试验只计划使用一次性 Windows 环境；托管 workflow 只使用免费标准
`windows-2022`、`contents: read`，无 secrets/environment/artifact 上传或发布。

不要在真实在用的账户上运行：默认安装会写入 HKCU 安装键，并会写开始菜单快捷方式。
`/NS` 只抑制静默模式额外创建的桌面/开始菜单快捷方式；钉死模板的 GUI 分支仍会写
`$SMPROGRAMS\<文件夹>\Alloto.lnk`，所以本试验把原生（每用户和公共）开始菜单 Alloto
目标列为写入前必须为空的前置条件。脚本会在发现已有 Alloto 安装/数据/开始菜单目标时
拒绝，但这只是最后一道保护，不是隔离环境。
