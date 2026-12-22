# Alloto 桌面端打包原型（D3 第一切片）

本目录只做**打包**：`cargo-packager` 0.11.8 的固定配置、静态校验工具、macOS 的
DMG 与**按架构命名**的更新包 `.app.tar.gz`、Windows 的 per-user NSIS x64/ARM64
载荷，以及一个只能手动触发、只构建不发布、只记录载荷大小证据的托管原型 workflow。

**本切片不做**：签名与密钥生成、更新器集成、更新清单/目录生成、真实签名、真实
tag/Release、R2 上传、DNS、secret/environment 创建、付费 runner、GUI 运行时验证。
发布流程的设计见后文「未来的 tag-only 发布设计」，实现要等 updater 的 wire
contract 定稿并经过协调者复核；本切片新增的离线顺序演练（rehearsal）只校验计划，
不实现也不激活发布流程。

> 签名格式已由独立的 updater 切片写定为**普通 Ed25519 原始 detached 字节**
> （待独立复核），不是 Minisign 信封。生产用的标准库 keygen/sign helper 会与
> 审查通过的 wire contract 一起在**另一个切片**交付。本切片不包含、也不推荐
> `cargo-packager signer` 或 Minisign 作为生产签名方案。

## 文件

```text
packaging/macos/Packager.toml             cargo-packager 0.11.8 的 macOS 配置
packaging/windows/Packager.toml           cargo-packager 0.11.8 的 Windows 配置
scripts/release/check-packaging-config.py 共享静态检查、受保护的打包入口与载荷大小证据（无参数仅检查）
scripts/release/dry-run-packaging.sh      只打印命令和产物名，不构建、不打包
scripts/release/rehearse-release.py       离线演练 tag-only 发布顺序，不发布
scripts/release/package-macos.sh          macOS 实际构建、DMG、暂存按架构命名的 .app.tar.gz
scripts/release/package-windows.ps1       Windows 实际构建、per-user NSIS
scripts/release/resolve-packaging-python.ps1 为 Windows 脚本选定唯一的 python.exe
scripts/release/tests/                    以上工具的静态/离线测试
.github/workflows/desktop-packaging-prototype.yml  手动、免费 runner、只构建不发布
```

## 固定版本与产物名

- 打包工具：`cargo-packager` **0.11.8**（`cargo install cargo-packager --version '=0.11.8' --locked`）。
  脚本从 PATH 查找独立的 `cargo-packager` 可执行文件，要求其版本**恰好**是 `0.11.8`，
  并直接使用同一路径打包（不通过 Cargo 别名）。配置按 0.11.8 的 camelCase schema 写。
- 两个配置都显式写 `name = "alloto-desktop"`，静态检查会核对。
- 应用版本：当前配置固定为 `0.1.0`，必须与根 `Cargo.toml` 的
  `[workspace.package].version` 一致。未来发布工具会在不提交的临时副本里注入 tag
  版本；本切片不实现该注入。
- macOS（Apple 芯片或 Intel 原生构建，**未签名**），在 `target/packager/macos-<随机>/out/`：
  - `Alloto.app`
  - `Alloto_<version>_aarch64.dmg`（Apple 芯片）或 `Alloto_<version>_x64.dmg`（Intel）
  - `Alloto_<version>_aarch64.app.tar.gz`（Apple 芯片）或
    `Alloto_<version>_x64.app.tar.gz`（Intel）：更新包载荷，本切片只暂存，不签名。
    两个架构的文件名不同，满足未来扁平 release asset 与清单 `path` 的唯一性要求。
- Windows（原生 x64 或 ARM64 构建，**未签名**），在 `target/packager/windows-<随机>/out/`：
  - `alloto-desktop_<version>_x64-setup.exe` 或 `alloto-desktop_<version>_arm64-setup.exe`
  - `installMode = "currentUser"`：per-user 安装，不要求管理员权限。

macOS 的 `minimumSystemVersion` 固定为 `12.0`，与 D0 的编译最低系统一致。Windows
安装器本身不改变 D0 已验证的 Windows 10 清单。

## 更新载荷大小证据（配置值与本次观测分开）

更新器 trial transport 的**配置上限**是 128 MiB（`134217728` 字节，见独立 updater
切片的 `TRIAL_MAX_IN_MEMORY_BYTES`）。打包原型在自己的脚本里保留同一数值，用来比较
**本次实际产出**的 updater 载荷，不导入或修改 updater 的源码：

| 平台 | updater 载荷 |
| --- | --- |
| macOS | `Alloto_<version>_<arch>.app.tar.gz` |
| Windows | `alloto-desktop_<version>_<arch>-setup.exe` |

打包脚本在产出后立即检查载荷非空且不超过 128 MiB，超过则以非零状态失败。托管
workflow 会再对该 job 唯一的新鲜暂存目录运行一次：

```sh
python3 scripts/release/check-packaging-config.py --verify-payload macos-arm64 \
  --github-summary "$GITHUB_STEP_SUMMARY"
```

`--verify-payload` 接受四个 matrix 目标：`macos-arm64`、`macos-x64`、
`windows-x64`、`windows-arm64`。它在 job summary 中分别写：

- **配置契约（本 job 未测量）**：128 MiB 上限；macOS 另有 `minimumSystemVersion = 12.0`；
- **本次观测（未签名、未发布）**：载荷文件名、精确字节数、MiB、SHA-256、剩余额度；
  并明确标注只做了打包，没有安装、启动、签名、上传或发布。

这样不会把配置的最低系统/内存预算说成已经实际运行验证通过。`--verify-payload`
要求暂存目录里恰好有一个对应平台的 attempt；有旧 attempt 时先人工移走再重跑。

## 本地静态检查（不构建、不联网、不读密钥）

```sh
python3 scripts/release/check-packaging-config.py
bash scripts/release/dry-run-packaging.sh
```

预期：第一条输出 `PASS  packaging configs are safe for cargo-packager 0.11.8 ...`；
第二条打印打包计划后输出 `ok    dry run complete; nothing was built...`。
`--require-tool` 只探测独立可执行文件的版本，不触发构建、签名或上传。静态检查拒绝原型
不需要的键、`targetTriple`、偏离暂存布局的路径、重定向的配置路径，以及看起来像密钥的值。

离线测试：

```sh
python3 -m unittest discover -s scripts/release/tests -p 'test_*.py'
bash scripts/release/tests/test_dry_run.sh
```

测试只做静态/假工具验证，不生成密钥，不访问网络。

## 本地实际打包

请从受信任的本地检出目录运行，并使用受信任的 PATH 和 Rust 工具链。

macOS（需要 Xcode 命令行工具和 Python 3.11+，未签名）：

```sh
cargo install cargo-packager --version '=0.11.8' --locked   # 只需一次
bash scripts/release/package-macos.sh
# 或者 --dry-run
```

Windows（PowerShell 7 + Python 3.12.4+，未签名）：

```powershell
cargo install cargo-packager --version '=0.11.8' --locked
pwsh -NoProfile -File scripts/release/package-windows.ps1
# 或者 -DryRun
```

两个脚本在打包前都会：

- 使用同一个 `scripts/release/check-packaging-config.py` 验证配置并执行打包；不要直接
  运行配置模板；
- 拒绝任何继承来的 `CARGO_PACKAGER_SIGN_PRIVATE_KEY` /
  `CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD`（0.11.8 会把它们当成签名配置），也拒绝
  `CARGO_BUILD_TARGET`；
- 在私有的全新暂存目录中以显式的原生 Rust target 构建，不打包以前的二进制。打包同一份
  已经通过 D0 的 macOS 最低版本检查及 Mach-O 架构检查，或 Windows 清单及原生 PE 检查
  的二进制；
- 构建后复制已验证的配置，按 cargo-packager 实际使用的规范路径再次检查配置、二进制
  和空输出目录；拒绝符号链接、Windows 重解析点和重定向路径；
- 要求 `.app`、DMG、按架构命名的 `.app.tar.gz`（或 NSIS setup.exe）全部存在；若出现
  `.sig` 则失败；updater 载荷必须非空且不超过配置的 128 MiB。

脚本保留暂存目录（包括构建中间产物）；不递归删除以前的输出。Windows 上游工具使用
系统 LocalAppData 下的 `.cargo-packager`，可能重建 NSIS 缓存。脚本只允许使用本次新建
的空缓存；若已有该目录（包括本次运行后），请先检查并手动移走，再运行。macOS 将工具
缓存隔离在本次暂存目录中。首次打包时上游工具可能下载 DMG/NSIS 辅助工具。

脚本打印 SHA-256，**不读密钥、不签名、不上传、不创建 Release**。macOS 脚本用标准 `tar`
把 `Alloto.app` 暂存为 `Alloto_<version>_<arch>.app.tar.gz`，
作为未来更新器签名的唯一载荷；签名 helper 由独立切片提供。

## 签名与密钥（不在本切片）

- 不在本仓库生成、读取、打印或提交任何生产密钥。
- 不提供 Minisign 兼容层；上游 0.11.8 的 `signer` 输出**不是**生产 handoff。
- 生产 helper 将使用标准库实现普通 Ed25519 原始 detached 签名，并以独立 updater
  切片审查通过的 `crates/alloto-updater/WIRE_FORMAT.md` 为准（待独立复核）。
  secret 名称、签名覆盖范围、清单字段都由那个切片定义。
- 在那之前，`Alloto_<version>_<arch>.app.tar.gz` 和 NSIS 安装包只有未签名的字节，
  不能用于真实发布。

## 托管原型构建路径

`.github/workflows/desktop-packaging-prototype.yml` 只能 `workflow_dispatch` 手动触发，
用四个**免费标准**托管镜像：

| 目标 | runner 标签 |
| --- | --- |
| macOS Apple 芯片 | `macos-15` |
| macOS Intel | `macos-15-intel` |
| Windows x64 | `windows-2022` |
| Windows ARM64 | `windows-11-arm` |

不使用 `xlarge`/付费镜像、不用 self-hosted、不读 secrets、没有 environment、没有
artifact 上传、没有 Release 或 R2 步骤，也不改任何机器级设置（不添加 Defender 排除项）。
各 job 用 `actions/setup-python` 装 Python 3.12，并运行同一配置检查；产物只留在 runner 上。
打包完成后每个 job 都运行一次 `--verify-payload`，把**配置的** 128 MiB 上限、macOS
最低系统与**本次实际观测**的载荷字节数、MiB、SHA-256 和剩余额度分开写进 job summary；
不安装、不启动、不上传。
这是原型验证；真正发版 workflow 必须是 tag-only，且在本切片里**不创建**。
当前 `50580367310` 的 hosted run 属于独立基线，不作为本切片的观测证据；本切片没有
手动触发过新 workflow。首次手动运行若在某个 ARM/Intel 镜像上暴露工具链差异，
按实际输出记录并在后续切片修正，不影响主 CI 的 `ci-gate`。

## 未来的 tag-only 发布设计（只记录，不实现）

满足 D3 原文的约束，等 updater wire contract 和协调者复核后再写 workflow/脚本：

1. 只由 `v*` tag 触发；四个平台并行构建：Windows x64、Windows ARM、macOS 两个架构。
2. 上传 R2 照 `cc-switch` 的 `sync-r2.yml`：
   - 带版本号的目录缓存一年；
   - `latest.json` **最后**上传、缓存 5 分钟；
   - 上传前再次确认该 tag 仍是最新稳定版；
   - 同时发版时串行排队（`concurrency`，不取消）；
   - 清理旧版本；
   - 上传和切换 `latest.json` 的 job 挂 `environment: release`，需要用户批准。
3. 更新清单在 `https://dl.alloto.ai/desktop/latest.json`，GitHub Releases 作备用。
   签名使用独立切片定稿的 Ed25519 原始 detached 签名；每个平台条目写
   `version`、`url`、`signature`、`format`（macOS `app`、Windows `nsis`），并额外写
   该版本要求的最低系统。**最低系统字段是上游 0.11.8 清单没有的扩展，必须先在
   wire contract 里定稿**；老系统停在最后一个能用的版本。
4. CI 端到端（后续）：构建新旧两版，本机起清单服务，静默装旧版、触发更新、确认
   跑起来的是新版；被篡改的包和指向不存在文件的清单必须拒绝并保持旧版。
5. 本切片不生成更新清单、不构造目录、不写 promotion 脚本、不生成密钥。

## 离线发布演练（rehearsal，不是发布 workflow）

`scripts/release/rehearse-release.py` 是不联网、不读密钥的状态机，用于在写正式
workflow 前演练上面的第一版 D3 顺序。默认不写文件；只有显式传入
`--downloads-out` 时才写一份下载清单样例。它只接受 `mode = "rehearsal"` 的计划，
并检查：

- 只接受 `v<稳定 SemVer>` 的 tag 触发；SemVer 只允许 ASCII 数字，tag 必须精确等于
  `v` 加运行版本，且四个产物和 `latest.json` 的版本也必须一致；
- `environment: release` 的审批必须发生在任何上传之前；
- 同一并发组必须串行（`cancel_in_progress = false`）；活动运行期间到达的新 tag
  只是排队，不取消当前运行，必须在当前运行结束后才开始。提前开始或启动已撤回
  （yank）的排队 tag 都会被拒绝；
- 每个平台目标必须记录一个独立的、以 `v<version>/` 开头的上传路径；四个平台产物
  （macOS arm64/x64、Windows x64/arm64）全部上传后才允许发布 `latest.json`，清单
  必须逐字重复这些路径，且发布后不能再上传产物；
- 计划带 `downloads` 段时，用四个版本化上传路径对应的本机暂存文件生成一份
  `downloads.json` 样例：固定 `macos/aarch64`、`macos/x86_64`、`windows/x86_64`、
  `windows/aarch64` 四行和顺序，URL 固定为 `https://dl.alloto.ai/desktop/v<version>/…`，
  `size`/`sha256` 取最终暂存字节，`published_at` 必须是带 `Z` 的 UTC 秒，只接受稳定
  SemVer。它不签名、不替代 `latest.json`，也不依赖更新签名私钥；
- 拒绝过期版本、乱序或重复的 `latest.json`、缺少产物或清单不完整；
- 拒绝 `mode = "live"`、非 tag 触发，以及结束前没有完成或没有发布 `latest.json` 的运行。

计划是只读 JSON：`mode` 为 `rehearsal`，`concurrency` 声明不取消的并发组，`events`
按顺序列出 `run-start`、`approval`、四个带版本化 `path` 的 `artifact-upload`、
`publish-latest` 和 `run-complete`；活动运行期间的新 tag 用 `tag-arrival` 排队，
用 `tag-yank` 演练撤回。可选的 `downloads` 段提供 `published_at` 和相对计划文件的
`artifact_dir`，演练用其中的四个本机文件计算样例。

提交的样例在
`scripts/release/tests/fixtures/downloads-manifest/downloads.json`，配套计划和小文件在
同目录；官网可以直接拿它当测试数据。`--downloads-check` 只读比较已提交样例，
`--downloads-out` 才显式重写：

```sh
# 只读比较：生成字节必须和已提交样例逐字节一致
python3 scripts/release/rehearse-release.py \
  --plan scripts/release/tests/fixtures/downloads-manifest/plan.json \
  --downloads-check scripts/release/tests/fixtures/downloads-manifest/downloads.json

# 显式重新生成样例（不会上传，也不会自动覆盖测试快照）
python3 scripts/release/rehearse-release.py \
  --plan scripts/release/tests/fixtures/downloads-manifest/plan.json \
  --downloads-out scripts/release/tests/fixtures/downloads-manifest/downloads.json
```

输出不会打 tag、创建 Release、激活 workflow、访问网络、上传、读取 secret 或做任何
签名。成功和拒绝的输出都会明确写着 “nothing was tagged, released, published, or
downloaded”。正式的 tag-only 发布 workflow 仍不在本切片中创建；演练通过只代表顺序
和样例自洽，不代表已经发布。正式的发布 workflow 若在别的仓库，仍需在四个安装包
都上传后调用同一个生成函数并上传 `downloads.json`；那部分接线不在本仓库。

## 不做代码签名时的首次打开

第一版不买证书。文档要写清（README 正文落地时同步）：

- macOS：应用未签名/未公证，首次可能被 Gatekeeper 拦。可在 Finder 里右键
  「打开」→「打开」，或到「系统设置 → 隐私与安全性」点「仍要打开」。不建议全局
  关闭 Gatekeeper；不要建议 `spctl --master-disable`。
- Windows：SmartScreen 可能提示「Windows 已保护你的电脑」。点「更多信息」→
  「仍要运行」。不建议关闭 Defender/SmartScreen。
- 不签名安装包不等于不校验更新；更新包仍需按最终 wire contract 校验 Ed25519 签名。

## 应用内原地更新 trial（macOS Intel，仅本地分支）

这一节只描述 `desktop-product/mac-inplace-trial` 的候选格式和托管 Intel 观察接口，
不新增任何 workflow、不签名、不发布。产品路径仍只在有受信更新 key 时可达；当前
trial 分支没有编入生产 key，因此普通构建不会执行更新。

### 候选载荷格式

- 文件名必须以 `.app.tar.gz` 结尾，字节数 1–128 MiB。
- gzip 解压后必须是普通 tar，顶层恰好一个 `Alloto.app/` 目录；只允许普通文件和
  目录，不允许符号链接、硬链接、设备、FIFO、绝对路径、`..`、重复路径。
- 解压上限：512 MiB、128 个成员、单文件 256 MiB、路径 1,024 字节、深度 8。
- 包内必须有普通的 `Contents/MacOS/alloto-desktop`、`Contents/Info.plist`，且
  `CFBundleIdentifier=ai.alloto.desktop`、`CFBundleExecutable=alloto-desktop`、
  `CFBundlePackageType=APPL`、`CFBundleShortVersionString` 等于签名目录里的确切
  版本、`LSMinimumSystemVersion=12.0`。
- 生产候选还必须通过严格 Developer ID Application 校验，Team 必须等于当前已
  安装应用的已验证 Team；文件头必须是 thin 原生 64 位 `MH_EXECUTE`，架构等于
  目录条目，macOS platform/minos 为 12.0.0。

候选解压到已安装 `Alloto.app` 同卷、同父目录的 owner-only `.alloto-inplace-*`
目录，不覆盖已安装包；确认候选后才用一次 `renamex_np(RENAME_SWAP)` 交换。

fixture 的 ad-hoc 包也要先给 `Contents/MacOS/alloto-update-helper` 签名（identifier
为 `ai.alloto.desktop.update-helper`），再给外层 `Alloto.app` 做 ad-hoc 签名，否则
严格 `codesign --verify --strict` 会把未签名的嵌套可执行文件判为无效。

候选包解压由安全解析器完成：gzip 总解码流（含 tar 头、扩展数据、文件数据、填充与
结尾零块）有固定上限；只接受普通文件和目录，拒绝链接、设备、FIFO、绝对路径、
`..`、重复/大小写冲突、超过 128 个成员、256 MiB 单文件、512 MiB 展开量、1,024 字节
路径或 8 层深度；总头数另有上限。PAX 本地扩展头必须不超过 64 KiB 且只携带被忽略
的元数据键（时间、属主、创建时间、xattr 等），`path`/`size`/`linkpath` 或其它扩展
一律拒绝；GNU longname/longlink/sparse/global 头也拒绝。写入使用相对 owner-only
根目录的 `openat(O_NOFOLLOW|O_EXCL)`/`mkdirat` 创建新文件/目录，路径先做 ASCII、
尾斜杠和组件规范化；不得覆盖或跟随任何既有路径。

### 更新 helper

`packaging/macos/Packager.toml` 把 `alloto-update-helper` 作为第二个 binary 放进
`Alloto.app/Contents/MacOS/alloto-update-helper`。它是独立的 Mach-O，签名时先用
同一个 Developer ID 和 Team 以 `ai.alloto.desktop.update-helper` 签名，再签外层
app。运行时只从**当前已签名 app** 复制到一个 owner-only 私有 transaction root，
逐字节比较 SHA-256，校验其原生架构与签名（生产为 Developer ID/Team，fixture 为
严格 ad-hoc），再启动。helper 在**任何写入或交换前**重新执行与 app 相同的编译期
信任上下文检查：生产构建在缺少受信更新 key 时直接拒绝；fixture 构建只接受正向
托管 Intel 标记、`RUNNER_TEMP` 下 owner-only case root、非零 loopback 端口与唯一
合法 case，不读取普通用户数据。它从已验证的环境、受信输入和继承的私有 IPC 推导
状态根、事务根、已安装包、候选包（同父目录 `.alloto-inplace-<txn>/Alloto.app`）
与自身 helper 路径，并与父进程通过私有继承 socket 发送的 ARM 信息逐项核对，而不
只信任 `state.json`。它验证继承的 fd 4 就是打开的 `current.lock` 且确实持有独占
锁；验证当前旧进程的 PID/start/uid 与可执行路径；验证运行中的 helper 自身路径、
摘要、架构与签名；并在武装前、实际 `RENAME_SWAP` 前以及回滚换回前再次执行严格
的当前/候选安装身份配对预检（Developer ID/fixture ad-hoc、Team、确切版本、原生
架构、canonical 无符号链接路径、同卷），换回后再核对 canonical 无跟随/同卷身份。
任何一项不确定都保留两个包和 durable 记录，
持久写入 `recovery-required` 并只报手动恢复。候选包里的 helper 永远不用于本次交换。

### 托管 Intel 观察接口（非默认 feature）

显式 feature 是 `inplace-update-test`（它启用同一份 `update-test` seam，保留
#118 的 `update-test` ABI）。只有该构建才编译这个路由，且要求
`GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT=github-hosted`、`RUNNER_OS=macOS`、
`RUNNER_ARCH=X64`、`GITHUB_REPOSITORY=alloto-ai/alloto-desktop`，以及：

| 变量 | 含义 |
| --- | --- |
| `ALLOTO_UPDATE_TEST_ROOT` | `RUNNER_TEMP` 下已存在、owner-only（`mode & 077 == 0`）的 case root |
| `ALLOTO_UPDATE_TEST_PORT` | 非零 loopback 端口 |
| `ALLOTO_UPDATE_TEST_CASE` | `ready` / `no-ready` / `tampered` |

`scripts/release/package-macos.sh --inplace-test` 用这个 feature 构建并仍然产出
普通命名的 `Alloto_<version>_x64.app.tar.gz`。该 feature 的**每个**带任一
`ALLOTO_UPDATE_TEST_*` 变量的入口（含 helper 重新拉起的新/旧 app）都先验证上述
标记和“当前可执行文件是 case root 下规范的
`Alloto.app/Contents/MacOS/alloto-desktop`”，不满足即固定拒绝退出；`status` /
`configure` / `undo` 在这个构建里也直接拒绝。没有任何 case 变量的普通启动（观察者
的 baseline）只使用内存里的 synthetic session，不附加 backend（不读偏好、凭据、
Keychain、用户安装清单，也不联网），照常画出窗口。更新只走 literal loopback +
inert fixture key；helper 只把上述 `ALLOTO_UPDATE_TEST_*` 和
`GITHUB_*`/`RUNNER_*` 白名单变量传给子进程。

观察者用 case root 里已安装的旧 fixture app，以**零参数**启动并在环境里带三个
`ALLOTO_UPDATE_TEST_*` 变量；这条普通启动就是触发入口（`--inplace-test` 是打包
脚本参数，不是必需的 app 参数；`alloto-desktop --inplace-test` / `update-trial`
只作为等价调试入口保留）。它只会走普通的 check → download → restart：

- `tampered`：产品在 download 校验阶段固定拒绝，且**只有**带类型的实际制品校验
  失败（确切大小/SHA-256/签名不匹配）才输出
  `ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download reason=artifact-integrity`；
  post-fetch 接受状态冲突、404、网络、IO 或状态/回放冲突只输出各自的
  `ALLOTO_UPDATE_TEST_REFUSED`，绝不输出 `INTEGRITY_REJECTED`。旧 app 保持存活并
  继续打开普通窗口（不创建 activation 事务、不 handoff）。同理 catalog 的真实
  签名/封套校验失败才输出 `ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=check`，
  replay/状态冲突不输出；
- `no-ready`：新子进程带继承的 ready fd 时**不画窗口、不发送 READY**，只打印
  `ALLOTO_UPDATE_TEST_NO_READY` 后保持存活，直到 helper 真实的 30 秒单调绝对期限
  超时将其停止；helper 以唯一权威的精确子进程 `waitpid` 状态确认回收后，重新校验
  身份、换回旧包并重新打开旧 app 的普通窗口，窗口显示固定可见失败提示；
- `ready`：新子进程只有在普通首窗**真正绘制并呈现之后**的 frame 回调中，且
  GPUI 可见性（AppKit `NSWindow.occlusionState`）与直接 AppKit 检查
  （`isVisible`、非最小化、`windowNumber > 0`、不透明、正尺寸）全部成立时，才发送
  精确的 `READY <txn> <pid>`；拿不到证据则失败关闭（超时/回滚），没有定时器式或
  伪造的就绪。helper 只在单调绝对 30 秒期限内接受完整且精确匹配的子进程应答。

固定、已脱敏的标记（stdout/stderr）：

```text
ALLOTO_UPDATE_TEST_CHECK available|current|no-compatible
ALLOTO_UPDATE_TEST_STAGED version=...
ALLOTO_UPDATE_TEST_RESTART_ARMED version=...
ALLOTO_UPDATE_TEST_REFUSED stage=check|download|restart|guard reason=<ErrorCode>
ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=check
ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download reason=artifact-integrity
ALLOTO_UPDATE_TEST_NO_READY
ALLOTO_UPDATE_WINDOW_READY
ALLOTO_INPLACE_ARMED
ALLOTO_INPLACE_COMMITTED
ALLOTO_INPLACE_ROLLED_BACK
ALLOTO_INPLACE_RECOVERY_REQUIRED reason=<category>
ALLOTO_INPLACE_ERROR reason=<category>
```

### 持久事务记录与时间基准

私有根 `<ALLOTO_UPDATE_TEST_ROOT>/updater/activation/` 下：

- `current.lock`：每安装 `flock(LOCK_EX|LOCK_NB)`，在创建事务记录前获取；旧 app、
  helper、新 app/恢复旧 app 依次继承同一打开文件描述，跨越整个事务直到终态；
  helper 必须确认继承的 fd 4 就是该 owner-only 文件、以读写打开且确实持有锁。
  子进程继承的 ready/lock fd 都设置 close-on-exec，任何后代子进程都不会继承私有
  IPC 或锁的副本。
- `<txn>/state.json`（`alloto-desktop-in-place-trial/v1`，`deny_unknown_fields`）：
  `schema, txn, phase, version, installed_app, candidate_app, payload_sha256,
  payload_size, helper_sha256, old_pid, old_start_sec, old_start_usec,
  child_pid, child_start_sec, child_start_usec, helper_pid, helper_start_sec,
  helper_start_usec, failure`（19 个键）。`helper_*` 在 `prepared` 中为 `null`；
  helper 验证完自身运行镜像后在写入 `armed` 时用实际运行 helper 的 PID/start 填满，
  并在整个终态保留，供观察者独立核对 helper 自然退出/消失。
- `phase` 顺序：`prepared` → `armed` → `swapping` → `swapped` → `spawned` →
  (`committed` | `child-stopped` → `rolling-back` → `rolled-back`)；不确定时
  `recovery-required`，交换失败 `swap-failed`。`failure` 是固定类别
  `window-timeout` / `child-exited` / `invalid-ack` / `spawn-failed`。
- 只有严格在单调绝对期限内收到完整精确的 `READY <txn> <exact child pid>` 才写
  `committed`；超时/无效应答先由唯一权威的精确子进程 `waitpid` 状态确认停止/回收，
  再写 `child-stopped` 并换回旧包。已回收的子进程永不再发信号，身份不匹配时绝不
  猜 PID。
- 时间基准是单调时钟 `std::time::Instant`：`ARM` 等待 15s；helper 在回复 `ARMED`
  前对已验证存活的旧 PID/start 武装 kqueue `EVFILT_PROC|NOTE_EXIT` 并要求真实
  `NOTE_EXIT` 事件（等待上限 30s；超时只写 `recovery-required`），不再依赖控制
  管道 EOF 或身份轮询。**窗口贡献时限 30s 从 `posix_spawn` 新进程前一刻起算**，
  读取与接受都使用同一个绝对期限；停止子进程 `SIGTERM` 宽限 3s 后仅在仍未回收且
  身份匹配时 `SIGKILL` 再等 `waitpid` 最多 5s。记录里不写墙钟时间。helper 的退出
  码：0 = committed 或 rolled-back 后旧 app 已成功启动（helper 随后自然退出），
  2 = 早于事务的固定错误，6 = 需手动恢复。

helper 使用继承的私有 fd（3 = 控制/首个窗口，4 = 每安装 flock），fd 传递先把所有
源描述符移到高编号临时描述符再 dup2 到固定目标，绝不覆盖锁/控制源。旧进程在
kqueue 正向 `NOTE_EXIT` 事件后才只做一次原生 `renamex_np(RENAME_SWAP)`，用
`posix_spawn` 启动精确的新可执行文件。失败时先重新校验双方身份再换回旧包，换回后
核对 canonical 无跟随/同卷路径，再以带 `ALLOTO_UPDATE_FAILED` 的环境重新打开旧
app，使其在普通首屏显示固定可见失败提示（全局提示条）。旧 app 重新启动失败、记录/交换/身份/子进程
不确定或丢失 supervisor 时，保留两个包和 durable 记录，持久写入
`recovery-required` 并只报 `RECOVERY_REQUIRED`，不猜。

## 已知限制

- 只有打包配置和工具，没有 updater 集成；按架构命名的 `.app.tar.gz` 目前只是按正确
  格式暂存，尚未被任何程序消费。若最终 wire contract 要求由更新器工具链自己生成
  tar.gz，这个暂存步骤会替换；当前只保证 `.app` 目录内容、按架构命名与 128 MiB
  上限内的载荷大小。
- 128 MiB 是 updater trial 的配置上限，不是已经完成的运行时验证；本切片只比较实际
  打包出的字节，且没有安装、启动或执行更新流程。
- 未配置图标、资源、文件关联、深链、hook；静态检查会拒绝这些键，避免原型悄悄
  执行命令或引用不存在的文件。
- 代码签名、公证、Windows 安装包签名都未实现。
- 不含任何 Zed GPL 代码；`cargo-packager` 以工具方式使用（MIT/Apache-2.0）。
