# I 切片第一版：Windows 安装范围与替换/回退演练

本目录是「安装与回退」（I）在等 U（更新器）和 J（应用接入）之前能独立完成的部分：

1. 从**钉死的打包工具源码**确认 Windows NSIS 安装器的实际默认安装范围、路径和清理范围；
2. 给出私有数据目录必须落在安装目录之外的约束，并提供可重复的静态检查；
3. 在**脱离真实安装的合成暂存目录**里演练文件级替换与回退（含中断注入），作为后续
   平台安装辅助程序和 J 接入的可执行验收基线。

**本切片不**安装、启动、替换或回退真实应用，不读写真实用户配置或凭据，不签名、
不发布、不接更新器、不改动现有打包/烟测脚本与 workflow。下面「已验证 / 未验证」
分开写，避免把合成演练当成真实安装结果。

## 一、Windows NSIS 安装范围（从钉死源码确认）

事实来源不是打包文档的文字描述，而是 `cargo-packager 0.11.8` 的 NSIS 模板源码：

| 项目 | 值 | 证据 |
| --- | --- | --- |
| crates.io 归档 | `cargo-packager-0.11.8.crate` | sha256 `9aa0f5056c4191007702931dce47054c98fe78cbbebbaff8c7c39d5ebeed123d`，与 crates.io 索引里 0.11.8 的 `cksum` 一致（未 yanked） |
| 模板文件 | `src/package/nsis/installer.nsi` | sha256 `3ff5fde09ae24dfc031ab91f939b290f394e2c6d3549f2c43c37414716a47b7a` |
| 安装范围 | per-user，无提权 | 模板第 70 行 `RequestExecutionLevel user`（`installMode = "currentUser"`） |
| 默认安装目录 | `%LOCALAPPDATA%\Alloto` | 模板第 404–405 行：`!else if "${INSTALLMODE}" == "currentUser"` → `StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCTNAME}"`；`PRODUCTNAME` 来自配置的 `productName = "Alloto"` |
| 自定义安装目录 | 可以 | 第 298–299 行始终插入 `MUI_PAGE_DIRECTORY` |
| 升级时复用旧位置 | 是 | 第 408 行调用 `RestorePreviousInstallLocation`；第 652–655 行从 `HKCU\Software\Alloto\Alloto` 的默认值读回上次 `$INSTDIR` |
| 覆盖升级 | 先卸载旧版再装（默认选项）或直接覆盖 | 第 133–295 行 `PageReinstall`；默认选中「先卸载」；卸载以 `UninstallString /P _?=<上次安装目录>` 原地运行；同一版本、升级、降级分别提示 |
| 旧程序在运行 | 会检测并处理 | 第 441–470 行 `CheckIfAppIsRunning`：交互模式询问是否结束进程，静默模式直接结束，无法结束时中止 |
| 卸载会删除什么 | 只删它知道的文件 | 第 578–633 行：`alloto-desktop.exe`、配置的资源/外部二进制、`uninstall.exe`，以及开始菜单/桌面快捷方式和 HKCU 卸载项 |
| 安装目录本身 | 非递归删除 | 第 616 行 `RMDir "$INSTDIR"`（只在目录已空时成功），**不是** `RMDir /r` |
| 递归删除用户数据 | 仅当配置了 `appdataPaths` 且用户在卸载器里勾选 | 第 637–645 行 `{{#if appdata_paths}}` 包住 `RmDir /r`，复选框默认不勾选；本仓库 `packaging/windows/Packager.toml` **没有**配置 `appdataPaths`（钉死的打包工具也接受 `appdata_paths` / `appdata-paths` 拼写，检查器复用现有打包校验器的精确键白名单，一并拒绝） |

`[windows] allowDowngrades` 未配置，取上游默认 `true`（`src/config/mod.rs`），因此手动
装回旧版不会被安装器版本检查挡住；`[windows]` 表本身也被现有
`scripts/release/check-packaging-config.py` 禁止，本切片不改这个默认。

### 对数据目录的含义

按上面的源码，**本切片这一版安装器不会递归删掉安装目录里的任意子目录**。这不能
变成「数据可以放在安装目录里」的理由：

- 安装目录归安装器所有，用户可以选到任何位置（包括可移动盘、网络盘），不是一个稳定
  的私有数据根；
- 用户手动删除「Alloto 文件夹」或第三方清理工具按安装目录名清理时，数据会一起没；
- 后续只要有人配置 `appdataPaths` 或换用递归删除（上游默认模板就可能变化），数据就
  进入卸载器的删除范围；
- 卸载后残留的数据子目录会让安装目录无法整体删除，下一次装到别处时数据与程序位置
  不一致。

**建议**：Windows 私有数据放在 `%LOCALAPPDATA%\Alloto` **之外**。本切片记录的建议值
是 `%LOCALAPPDATA%\AllotoData\desktop`（保留 Local 语义，不动 Roaming，避免漫游/网络
重定向影响状态与备份）；只要不是 `%LOCALAPPDATA%\Alloto` 本身或其子目录即可。

**与 #17 的冲突（P 必须先处理）**：#17 的 `crates/alloto-core/src/setup/paths.rs`
`state_root` 把 Windows 状态放在 `%LOCALAPPDATA%\Alloto\desktop`，正好是默认安装目录的
子目录。P/I/#17 需统一改成安装目录之外的路径，再在本目录的检查里用真实路径跑一遍。
macOS 的 `~/Library/Application Support/Alloto/desktop` 与 `.app` 分离，不受这条影响。

## 二、`check-install-layout.py`

离线、只读、不联网、不安装、不读真实用户目录。

```sh
python3 scripts/release/upgrade/check-install-layout.py
python3 scripts/release/upgrade/check-install-layout.py \
  --windows-data-root '%LOCALAPPDATA%\AllotoData\desktop'
python3 scripts/release/upgrade/check-install-layout.py \
  --upstream-root /path/to/extracted/cargo-packager-0.11.8
```

- 默认：解析 `packaging/windows/Packager.toml`，键集合和值复用
  `scripts/release/check-packaging-config.py` 的精确白名单（因此
  `appdataPaths` 以及钉死打包工具接受的 `appdata_paths` / `appdata-paths`
  别名都会被拒绝）；要求 `currentUser`、`formats = ["nsis"]`、没有 `template` /
  `preinstallSection` / app-data 删除设置、没有 `[windows]` 表；推导出**默认**安装目录
  `%LOCALAPPDATA%\Alloto`；检查传入的数据根（默认是上面的建议值）在词法上不落在该
  默认安装目录之内。数据路径只接受以 `%LOCALAPPDATA%` 或 `%APPDATA%` 开头，比较时忽略
  大小写和斜杠方向，拒绝 `..`、空组件、尾随点/空格、设备名、备用数据流、通配符、
  组件中间的 `%` 等 Windows 会改写或解析成别名的写法，因此不需要 Windows 主机也能判定。
- `--upstream-root`：对本地解出的钉死 crate 目录核对 crate 版本、`installer.nsi` 的精确
  sha256，以及上表依赖的关键模板行和「递归删除只能在 `appdata_paths` 块内」。

退出码 0 表示全部通过，1 逐条打印失败。**这是词法检查**：只证明「默认安装目录」和
「建议数据根」满足隔离约束；安装器允许用户选自定义目录、也会从 HKCU 恢复上次安装位置，
这些都不在检查范围内。**默认通过也不证明** P/#17 已经采用建议值；等实际路径合入后，用
`--windows-data-root` 传真实值作为验收。它不运行安装器，不证明 Windows 原生路径解析或
真实用户最终看到的位置。

复核上游源码（只下载一次，不安装）：

```sh
curl -sSfL -o cargo-packager-0.11.8.crate \
  https://static.crates.io/crates/cargo-packager/cargo-packager-0.11.8.crate
shasum -a 256 cargo-packager-0.11.8.crate   # 9aa0f505…eed123d
tar xzf cargo-packager-0.11.8.crate
python3 scripts/release/upgrade/check-install-layout.py \
  --upstream-root cargo-packager-0.11.8
```

## 三、`rehearse-replace.py`

在 POSIX 系统 `/tmp` 下的**全新私有暂存目录**里演练；先只读校验临时根及其祖先，再用
`mkdtemp` 创建空的 0700 目录，不使用 `TMPDIR`、`TEMP` 或 `TMP`。没有 `--stage-root` 或
`--json-out` 之类可指向任意路径的选项；stdout 只有证据 JSON，状态提示走 stderr：

1. 假想「安装」v1，写入私有数据文件（显式 0600 并断言实际模式），记录摘要；
2. 把 v2 载荷先暂存到安装目录旁的同卷位置（Windows 换可执行文件 / macOS 换整个
   `.app` 目录），再 `rename` 旧单元为备份、`rename` 新单元就位并 fsync 目录；
3. 可注入一种中断：`before-swap`、`mid-swap`、`after-swap`、`after-verify`。演练在中断
   点**观察并断言**当时的 `unit` / 备份 / 待替换单元状态（不是只捕获异常），再区分
   「只清理待替换单元」（`before-swap`，`cleanup-pending`）和「恢复备份」
   （`restored-backup`）。只有 `after-verify` 的 `verified_unit_sha256` 包含回退前已核验的
   已安装单元摘要；`after-swap` 尚未执行该核验，因此为 `null`；
4. 中断后回退：断言 v1 字节完全一致、数据文件字节和 0600 模式不变、没有残留
   `.alloto-old` / `.alloto-new`、暂存目录里没有符号链接；
5. 成功路径断言 v2 生效、备份已删除、数据仍不变。

```sh
python3 scripts/release/upgrade/rehearse-replace.py --layout windows-exe
python3 scripts/release/upgrade/rehearse-replace.py --layout macos-app --fail-at after-swap
python3 scripts/release/upgrade/rehearse-replace.py --fail-at mid-swap > /tmp/i-evidence.json
```

导出的是**合成演练证据**（`"synthetic": true`、`"host_semantics": "posix-synthetic"`），
不是真实安装结果。这是 **POSIX 合成 fixture**：Windows 形状的路径名在 POSIX 文件系统上
模拟，`0600` / `0700` 是 POSIX 权限位，不代表 NTFS ACL 或 Windows 原生文件语义。该工具
是后续平台安装辅助程序的参照实现：真实实现仍要由 U 交付的已验证更新包驱动，并在替换后
从实际安装路径启动新版本、确认能读到原状态，才算完成；启动确认与迁移失败路径不在本
演练里。

## 四、`macos_archive_stage.py`

只验证发布产物里的 **macOS `.app.tar.gz` 更新载荷**，不安装、不挂载、不启动、不替换、
不激活应用。支持的形状直接来自受信打包器
`scripts/release/check-packaging-config.py`：在全新 `out/` 目录里执行
`/usr/bin/tar -czf - Alloto.app`（并设置 `COPYFILE_DISABLE=1`），因此归档只有唯一顶层
`Alloto.app/` 树。当前真实包里只有 `Alloto.app/`、`Contents/`、`Contents/MacOS/`、
`Contents/Info.plist`、`Contents/MacOS/alloto-desktop` 五项；验证器允许
`Alloto.app` 内出现额外普通文件和目录，以便以后加入资源，但不接受任何离开 bundle 的
内容。

```sh
python3 scripts/release/upgrade/macos_archive_stage.py \
  --archive /absolute/Alloto_0.1.0_aarch64.app.tar.gz \
  --archive-sha256 <64 位小写 hex> \
  --archive-size <字节数> \
  --expected-version 0.1.0 \
  --expected-executable-sha256 <64 位小写 hex>
```

步骤与顺序：

1. 输入必须是规范的绝对文件路径。保留原始路径，不解析符号链接；从根目录起逐级用
   `O_NOFOLLOW` 打开目录，最后用 `O_NOFOLLOW|O_NONBLOCK` 打开文件一次。普通文件、
   大小和 SHA-256 均基于这个描述符核对，不先对路径做无边界哈希；大小必须与参数一致且
   不超过更新器试验的 128 MiB 内存预算；
2. 同一描述符按块复制到受信临时根下新建的 0700 私有目录，边复制边计算 SHA-256，并
   在复制后的字节上再次核对大小和摘要；只有这份已核验快照会被解压；
3. 仅接受一个无可选头字段的 gzip 成员（包括不接受头部 CRC 字段），验证该成员的 CRC、
   长度和结束标记；其后必须结束，或只有补齐到 10240 字节记录边界的零填充。解压总量
   （含 tar 头、终止块和零填充）不超过 512 MiB；之后按 512 字节块校验连续 tar 布局，
   在 tar 解析前拒绝 pax / GNU 扩展元数据和稀疏头，要求目录大小为零，且至少有两个
   零块的规范终止符，终止符后只允许有界零填充；
4. 解压边界为成员 128 个、单文件 256 MiB、路径 1024 字节、深度 8；只接受目录和普通
   文件，拒绝符号链接、硬链接、设备、FIFO、稀疏成员、绝对路径、`..`、重复成员和额外
   顶层项；
5. 解压后要求 `Alloto.app` 是真实目录，`Contents/Info.plist` 和
   `Contents/MacOS/alloto-desktop` 是普通文件，`Info.plist` 的
   `CFBundleIdentifier=ai.alloto.desktop`、`CFBundleExecutable=alloto-desktop`、
   `CFBundlePackageType=APPL`、`CFBundleShortVersionString=<期望版本>`、
   `LSMinimumSystemVersion=12.0`；可执行文件必须有 owner 执行位，并且若提供
   `--expected-executable-sha256` 则必须逐字节匹配；
6. 成功返回前删除整个私有暂存目录。流程不写 `/Applications`、真实安装路径、真实用户
   配置或凭据，不联网，不调用子进程，不验证 Ed25519 签名，也不改变信任或更新策略。
   stdout 只有一个 JSON 证据文档，失败时退出码非 0。

`extract_archive_to_candidate()` 是同一验证器给 #68 应用驱动的扩展：它仍在
`O_NOFOLLOW` 快照上重验大小和 SHA-256，解压到 `--workspace` 同卷的全新 0700 目录，
只把已核验的 `Alloto.app` 重命名到调用方指定且尚不存在的同卷 candidate 路径，然后
删除暂存目录。它不交换、不保留、不启动、不激活应用。

签名归档试验使用的 `.app.tar.gz` 必须从**已批准的新 bundle**按受信 recipe 在隔离
scratch 或一次性 guest 里生成：`COPYFILE_DISABLE=1 /usr/bin/tar -czf - Alloto.app`。
对 #64/#72 已评审 pair 的新侧（0.1.72 @ `0a8c74b`，新 DMG 中的
`Alloto.app`）生成 `Alloto_0.1.72_aarch64.app.tar.gz`，记录为
sha256 `3e0236dfda0d93f9c7ac2ca397768eac278a4517fec228db14f9905ae1de9009`、
size `6401259`、可执行文件 sha256
`2b0b5f3db0c5b23506bfcb404a8946080231966ca8423d970c05e1b33e5d938d`。它不是已发布
产物；试验只用本地 loopback fixture 签名，不声明任何其他 main 版本或发布包。

复核时只在隔离 scratch 只读挂载已批准 DMG、复制 `Alloto.app`，不安装、不启动：

```sh
S=$(mktemp -d /private/var/folders/.../T/opencode/archive-repro.XXXXXX)
mkdir -p "$S/mnt" "$S/out"
hdiutil attach -nobrowse -readonly -mountpoint "$S/mnt" <approved-new.dmg>
ditto "$S/mnt/Alloto.app" "$S/out/Alloto.app"
COPYFILE_DISABLE=1 /usr/bin/tar -czf "$S/out/Alloto_0.1.72_aarch64.app.tar.gz" \
  -C "$S/out" Alloto.app
hdiutil detach "$S/mnt"
python3 -B scripts/release/upgrade/macos_archive_stage.py \
  --archive "$S/out/Alloto_0.1.72_aarch64.app.tar.gz" \
  --archive-sha256 3e0236dfda0d93f9c7ac2ca397768eac278a4517fec228db14f9905ae1de9009 \
  --archive-size 6401259 --expected-version 0.1.72 \
  --expected-executable-sha256 2b0b5f3db0c5b23506bfcb404a8946080231966ca8423d970c05e1b33e5d938d
```

复用 `rehearse-replace.py` 的受信临时根、0700 暂存校验、containment、摘要和删除辅助
函数；不复制也不修改它们。测试：
`python3 -B -m unittest discover -s scripts/release/upgrade/tests -p 'test_*.py'`。

## 五、`macos_hosted_signed_trial.py`（GitHub-hosted macOS ARM64 / x86_64）

`macos_signed_trial.py` 的宿主契约是「一次性 Tart guest」，本文件是同一套已验证
安装/启动/回退流程在 **GitHub-hosted macOS runner** 上的测试专用适配器。
它按路径只读加载原驱动（内存编译，不写 `__pycache__`），不复制、不修改归档校验、
同卷原子交换、PID/窗口/版本证明、精确 exit 23 故障注入与旧版恢复；只替换宿主证明：

- 必须同时满足 `GITHUB_ACTIONS=true`、`RUNNER_ENVIRONMENT=github-hosted`、
  `RUNNER_OS=macOS`、`GITHUB_REPOSITORY=alloto-ai/alloto-desktop`，并有数字
  `GITHUB_RUN_ID`/`GITHUB_RUN_ATTEMPT` 和普通 `GITHUB_JOB`；
- `RUNNER_ARCH` 只接受 `ARM64`（`macos-15`）或 `X64`（`macos-15-intel`），
  并归一到同一原生 Mach-O 名（`arm64` / `x86_64`）和产物后缀
  （`aarch64` / `x64`）；标记与 `platform.machine()` 不一致时拒绝；
- 同时带 `TART_CI=1` 的环境被拒绝，本地 shell 或自托管 runner 无法只靠一个变量进入；
- `--workspace` 必须是 `RUNNER_TEMP` 的严格子目录，且不在 `GITHUB_WORKSPACE`
  内；工作区仍须与 `/` 共享本机 APFS container，并要求 GUI 会话和可用空间。

命令行与原驱动完全一致，另可加 `--retention-seed`（只读观察，不点击）：

- 用 Darwin 账户数据库（`getpwuid`，不是 `HOME`）解析真实 runner 账户 home，并要求
  继承的 `HOME` 和 passwd home 都是字面相同的规范路径（否则拒绝 seed；真实启动、sandbox
  和最终 home guard 因而使用同一路径）；**每条 lane 的 bootstrap** 要求
  `Library/Application Support/Alloto` 整棵树初始不存在，并写入固定的 v1 偏好文件
  （`language = chinese`、两个开关 `false`、`selected_model =` 空、
  `target_scope = native`，0600，0700 的 `Alloto`/`desktop` 目录）并核对文件 SHA-256；
  已存在的 `Alloto`（即使空目录或字节完全相同）只被检查、绝不被 adopt 或清理；
  seed 从独占 `mkdir`/`open` 起记录每个新建条目的 dev/inode，失败时只删除这次
  确实创建且身份仍匹配的条目；**该 lane 的 apply/fail 阶段只读取同一份文件**，不重写、
  不重新 seed，并依据 bootstrap 启动应用前写入 lane 工作区的 `retention-seed-checkpoint.json`（UID、passwd home、
  root/desktop/preferences 的 dev/inode、文件 SHA-256）验证所有权后才复用；缺失或
  未知 checkpoint 一律拒绝而不是 adopt；进程停止后除 SHA-256 外还核对同一 dev/inode，
  证明"No-write relaunch"没有替换文件；lane 结束时只删除可证明属于本次 seed 的树；
- 以 `LANG=LC_ALL=en_US.UTF-8`（系统语言 English）启动真实安装的
  `Alloto.app`，在窗口存活期间抓取该 PID 的窗口截图并用 Vision OCR 读取；
  只要出现精确英文标题/动作就判定矛盾并失败，缺截图或 OCR 结果则记录
  `unproven`，绝不当作通过；进程停止后再核对文件 SHA-256 完全未变；
- 结束时只删自己创建的 `Alloto`/`desktop`/`preferences`（以及产品文档化的
  `.preferences.lock`）；发现任何其他条目就拒绝删除并失败；没有 click、
  键盘输入、Accessibility 提示、TCC 修改或 Settings 自动化。

两条 lane 各自使用独立工作区：

```sh
# 成功 lane
python3 -B scripts/release/upgrade/macos_hosted_signed_trial.py --phase bootstrap \
  --staged-dmg /…/RUNNER_TEMP/lane-success/old.dmg --staged-sha256 <hex> \
  --staged-size <bytes> --workspace /…/RUNNER_TEMP/lane-success --expected-version <old-version> \
  --retention-seed

python3 -B scripts/release/upgrade/macos_hosted_signed_trial.py --phase apply \
  --staged-archive /…/RUNNER_TEMP/lane-success/Alloto_0.1.72_aarch64.app.tar.gz \
  --staged-sha256 3e0236dfda0d93f9c7ac2ca397768eac278a4517fec228db14f9905ae1de9009 \
  --staged-size 6401259 --workspace /…/RUNNER_TEMP/lane-success \
  --expected-version 0.1.72 \
  --expected-executable-sha256 2b0b5f3db0c5b23506bfcb404a8946080231966ca8423d970c05e1b33e5d938d \
  --retention-seed

# 失败 lane：同一 bootstrap，然后在第二个工作区跑 --phase fail
python3 -B scripts/release/upgrade/macos_hosted_signed_trial.py --phase fail \
  --staged-archive … --staged-sha256 … --staged-size … \
  --workspace /…/RUNNER_TEMP/lane-failure --expected-version 0.1.72 … \
  --retention-seed
```

stdout 只有一个 JSON 文档；证据用 `host`（含 runner 身份、`RUNNER_TEMP` 工作区、
OS/build、APFS container、GUI/空间和 `proof`）替代原驱动的 `guest`，`kind` 为
`alloto-macos-hosted-signed-trial`。`bootstrap` 的 checkpoint 仍是最后一步写入；
`apply`/`fail` 只接受同一工作区里已记录的旧 bundle，`fail` 只有在 exit 23、窗口
确定不存在、旧版恢复到原路径并重新启动成功后才报告 `restored`。

Rust 侧 `crates/alloto-updater/src/proxy_tests/signing_trial.rs` 的两个 opt-in
真实归档/DMG 试验同样接受「一次性 Tart guest **或** 上述正向 GitHub-hosted
marker」；原 Tart 路径与 #85 行为不变，两套 marker 同时出现时拒绝而不是猜测。
这里没有任何生产 key、环境、更新源、签名、发布或部署路径。**真实 GitHub-hosted
运行尚未发生**，所以下面的「已验证 / 未验证」不把它算作已验收。

### hosted archive-only 输入与验收 CLI

`macos_hosted_archive_input.example.json` 是可信 workflow 交给
`macos_hosted_archive_trial.py` 的调用方示例：只有摘要/大小/版本事实，没有测试端点、
签名信任层或生产 key。`.github/workflows/desktop-hosted-arm64-acceptance.yml` 的唯一
`signed_archive` job 用 `build_pair.py --retain-archive` 保留钉死打包器实际产出的
新 `.app.tar.gz`，再由 `scripts/upgrade-tests/macos-overlay/archive_input.py` 依据本次
run/attempt 和 manifest 生成这份输入；本 CLI 只消费它，不自行生成事实。

事实要求：`source` 固定为 `reviewed-regular-build-pair`；`run.id`/`run.attempt`
必须等于本次 `GITHUB_RUN_ID`/`GITHUB_RUN_ATTEMPT`；`old`/`new` 的 `commit` 与
`version` 各自不同且旧版更旧；`old.dmg` 记录 sha256/size；`new.archive` 记录
sha256/size/executable_sha256，文件名必须是 `.app.tar.gz`。示例：

```json
{
  "schema": "alloto-hosted-macos-archive-input/v1",
  "source": "reviewed-regular-build-pair",
  "run": { "repository": "alloto-ai/alloto-desktop",
           "workflow": "desktop-hosted-arm64-acceptance",
           "id": "9876543210", "attempt": "2" },
  "old": { "version": "0.1.64", "commit": "1111…40 hex…",
           "dmg": { "file_name": "Alloto_0.1.64_aarch64.dmg",
                    "sha256": "…64 hex…", "size": 100000000 } },
  "new": { "version": "0.1.72", "commit": "0a8c…64 hex…",
           "dmg": { "file_name": "Alloto-new-0.1.72-0a8c74bd95e7-aarch64.dmg",
                    "sha256": "…64 hex…", "size": 100000001,
                    "executable_sha256": "…64 hex…", "artifact_arch": "aarch64" },
           "archive": { "file_name": "Alloto_0.1.72_aarch64.app.tar.gz",
                        "sha256": "…64 hex…", "size": 6401259,
                        "executable_sha256": "…64 hex…" } }
}
```

调用：

```sh
python3 -B scripts/release/upgrade/macos_hosted_archive_trial.py \
  --input "$RUNNER_TEMP/hosted-archive-input.json" \
  --old-dmg "$RUNNER_TEMP/Alloto_0.1.64_aarch64.dmg" \
  --archive "$RUNNER_TEMP/Alloto_0.1.72_aarch64.app.tar.gz" \
  --new-dmg "$RUNNER_TEMP/Alloto-new-0.1.72-0a8c74bd95e7-aarch64.dmg" \
  --scratch-parent "$RUNNER_TEMP"
```

行为：

1. 为 success/failure 两条归档 lane 各建一个全新的 0700 工作区，复制并逐字节核对旧 DMG
   与新归档的 size/SHA-256；
2. 在每条 lane 里运行零退出的 Rust staging（`cargo test --locked --manifest-path
   crates/alloto-updater/Cargo.toml --lib -- --ignored --exact
   proxy_tests::signing_trial::signed_archive_facts_trial_stages_the_workflow_facts_for_the_installer`），
   复用 signed-loopback 路径和进程内临时测试签名；该 lane 的 staging 父目录必须恰好
   出现一个全新的 `signed-archive-facts-trial.json` receipt，且 workspace、staged
   路径、size、SHA-256、版本与输入事实一致；
3. 只有 receipt 通过后才调用 `macos_hosted_signed_trial.py` 的 bootstrap 与
   apply/fail（始终带 `--retention-seed`），用 receipt 的路径/大小/摘要完成真实安装
   和 exit-23 恢复；每个 native phase 还必须带回对应 role 的 retention 证据：
   seed 路径/0600 值/SHA-256、English 系统语言、真实 PID 窗口的截图 + Vision OCR、
   停止后的同摘要同 dev/inode 文件、checkpoint ownership、以及已删除的自有目录。
   缺截图/OCR 记录为 `unproven`；seed 摘要跨四个 phase 必须相同，文件和 seed 摘要
   必须逐字节相等；
4. 另建一个**独立**的 manual-overlay lane：不经过 Rust archive staging，逐字节核对
   `new.dmg` 的 size/SHA-256/executable/architecture 后，先 bootstrap 旧 DMG，再把
   真实的 reviewed new DMG 安装到**同一路径**；它同样要求旧/新两次窗口 OCR 的 seeded
   Chinese 与停止后完全相同的文件 digest，并显式标记 `independent: true`、
   `archive_staging: false`、`developer_id: false`、`signed_evidence: false`。
   它不是 archive staging 证据，也不是 Developer ID/签名证据。

`--window-evidence-dir <绝对 RUNNER_TEMP 子目录>` 是显式 opt-in：当前只有
`desktop-hosted-arm64-acceptance.yml` 的 Intel（`x86_64`）leg 传入，ARM64 leg 完全保持
原行为。它只把 native driver 已经捕获、已按真实 PID 绑定窗口的六个 lane 截图——两条归档
lane 的 `success_old_bootstrap`、`success_new_apply`、`failure_old_bootstrap`、
`failure_restored_old`，以及独立 manual-overlay lane 的
`manual_overlay_old_bootstrap`、`manual_overlay_new_apply`——复制到固定的
`screenshots/<phase>.png`，并写一份
`schema/kind/arch/mode/retention_mode/commit/windows[mode,role,phase,version,pid,sha256,bytes]`
manifest。它不复制 lane 里的 DMG、`.app.tar.gz`、配置、日志、OCR 输出、凭据或桌面截图；
缺截图只记为 `missing`，不会补图。workflow 只按清单上传这份 manifest 与六张 PNG（无
glob，缺失的 phase 图保持缺席，7 天保留），因此人工可以核对窗口语言；**图片存在不等于
语言通过，也不改变 OCR 结论**。签名/Developer ID workflow 以后可直接调用同一个
`export_window_evidence()` helper（传入自己的 mode）并沿用同样的上传 allowlist，但不得把
任何签名产物放进该 artifact。

stdout 只有一个 JSON 文档。成功时 `signed_evidence: true` 仅指两条归档 lane，并分别记录
run/attempt、old/new 的 SHA/版本/old DMG/new DMG/new archive + executable digest、两条
归档 lane 的 receipt、native 证据、独立的 `manual_overlay`/`manual_overlay_retention`，
以及顶层 `retention`（四个独立 phase 的 `proven` 或 `unproven`）；Rust 的 synthetic
catalog rollback 单列为 `is_native_evidence: false`。直接给
`macos_hosted_signed_trial.py` 传 `--staged-archive` 只是 raw-archive 宿主证据；本 CLI
绝不把它算作 signed evidence，缺少/陈旧/不匹配的 receipt 会在任何 native 阶段之前失败。
若 bootstrap 调用或后续 phase 失败，编排器仅使用 bootstrap 启动应用前写在固定 lane 路径的
checkpoint，核对 workspace、UID、passwd home 及 root/desktop/file dev+inode 后清理该 lane 的
seed，不使用子进程的输出作为删除依据。缺少 checkpoint 或校验不通过时拒绝删除。

### `desktop-macos-signing` 预构建验收接口（休眠，未接线）

这一条是给**未来**的 main-only `desktop-macos-signing` job 的窄接口：它只消费
`seal.py` 同 job 实际产出的 `sealed-manifest.json`，以及 build 侧已经构建好的 helper，
**不在 sign job 里运行 `cargo test`，也不使用 `swiftc` 或 `swift` 解释器**。默认的
#90/#105 临时路径和 Tart 历史路径完全不变；只有同时提供下面四个参数才进入此模式：

```sh
python3 -B scripts/release/upgrade/macos_hosted_archive_trial.py \
  --sealed-manifest "$SEALED/sealed-manifest.json" \
  --sealed-sha256 "$SEALED_SHA256" \
  --sealed-root "$SEALED" \
  --prebuilt-tools "$TOOLS/prebuilt-tools.json"
```

- `--sealed-sha256` 必须是 `seal.py` 退出后从 manifest 文件实际算出的 SHA-256，
  不是 manifest 正文里的字段；run/attempt、runner/native 架构、`refs/heads/main`、
  `GITHUB_SHA`、old/new commit、sealed DMG/archive 的名称/大小/摘要都会重新核对。
- `--sealed-manifest` 必须是 `--sealed-root` 同目录下的 `sealed-manifest.json`；
  `--sealed-root` 只能指向同一 job 的 sealed 输出目录。old DMG、new DMG 和
  new `.app.tar.gz` 在进入任何 lane 之前逐个重新计算大小和 SHA-256。缺文件、链接、
  摘要/大小不符一律失败，且不会创建 scratch lane。
- `--prebuilt-tools` 必须是 build 侧对四个 helper 的显式 handoff；缺项、脚本、fat/
  universal binary、错误的 thin Mach-O 架构、跨 commit 或摘要不符都会在任何 lane
  写盘前失败，不会退回 cargo 或 Swift。
- 两个 archive lane 仍使用同一个 Rust staging receipt；manual-overlay lane 仍使用
  sealed old/new DMG 在同一路径覆盖。bootstrap 和 overlay 在挂载 DMG 后、复制或启动前
  即核对 expected executable SHA-256。失败 lane 不再改写已签名的 app/可执行文件：
  它从 bundle 外启动一个只 `exit 23` 的 launcher，证明该 launcher PID 没有窗口，
  并在前后用内容敏感（逐文件 SHA-256 + 根目录 dev/inode）的同一树 witness 和可执行
  文件摘要核对 signed bundle 完全不变。结果明确标为
  `external-launcher-exit-23` / `external_launcher_fault: true` /
  `product_crash: false` / `signed_artifact_intact: true`。

build 侧（secret-free、native macOS）只负责构建并记录四个固定文件名的 helper；
精确命令由 `prebuilt_tools.py plan` 打印（同时给出 `cargo ... --no-run` 的 selected
path 和 runtime CLI）。运行时调用就是选中的可执行文件后接与该 lib 测试相同的
`--ignored --nocapture --exact` 参数和 `ALLOTO_SIGNED_ARCHIVE_FACTS_*` 环境变量；
sign job 因此从不启动 cargo。manifest 必须和四个 helper 在同一目录；下载到 sign VM 后整目录
一起移动，manifest 只含相对文件名、build commit、大小、摘要和 mode，不会根据下载内容
重新生成信任：

```sh
cargo test --locked --manifest-path crates/alloto-updater/Cargo.toml \
  --lib --no-run --message-format=json | \
  python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py select-rust-test

cp "$RUST_TEST" "$TOOLS/alloto-updater-lib-tests"
xcrun --sdk macosx swiftc -O -o "$TOOLS/window-id" \
  scripts/release/macos-window-id.swift
xcrun --sdk macosx swiftc -O -o "$TOOLS/window-foreground" \
  scripts/release/macos-window-foreground.swift
xcrun --sdk macosx swiftc -O -o "$TOOLS/ocr-text" \
  scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift

python3 -B scripts/upgrade-tests/macos-overlay/prebuilt_tools.py manifest \
  --arch x86_64 \
  --source-commit "$GITHUB_SHA" \
  --rust-test "$TOOLS/alloto-updater-lib-tests" \
  --window-id "$TOOLS/window-id" \
  --window-foreground "$TOOLS/window-foreground" \
  --ocr-helper "$TOOLS/ocr-text" \
  --output "$TOOLS/prebuilt-tools.json"
```

sign job 的 native driver 只接受已复核的 helper 路径（`--window-id`、
`--window-foreground`、`--ocr-helper`）和上述 sealed 参数；不提供这些时，历史路径
仍按原样使用 `cargo test`、`swift` 解释器和 #90 临时测试签名。该模式没有运行过真实
Developer ID 签名/公证、没有 Gatekeeper/TCC 修改、没有上传/发布；签名与 Gatekeeper/Key
验收仍由独立 worker 负责，本文不声称任何 live verified signed package。

## 六、已验证 / 未验证

本机（macOS 宿主）实际做到并可由下列命令复核：

- 从 crates.io 钉死归档解出的模板源码核对上述路径、清理范围和递归删除位置；
- 用现有打包校验器的精确键白名单加载/解析当前打包配置，验证默认安装范围与建议数据根的
  词法隔离约束；
- 两个平台形状 × 五种失败点的替换/回退矩阵（POSIX 合成）；中断点观察并断言
  `unit` / 备份 / 待替换单元状态，并区分清理与恢复；数据模式在 umask 022 和 077 下都保持
   0600；临时目录缓存未初始化且环境变量指向不可信目录时，审计钩子记录的所有写入
   （绝对路径）仍都在暂存根内；
- `.app.tar.gz` 支持的归档形状由钉死打包源码的 `tar -czf - Alloto.app` 直接导出；
  合成归档测试覆盖 BSD tar 的 10240 字节零填充、真实五项形状、额外资源、路径穿越、
  绝对路径、额外顶层项、重复成员、符号链接/硬链接/FIFO 成员、各级边界和
  Info.plist/可执行文件校验；新增回归覆盖截断 gzip、CRC/长度损坏、终止符后非零字节、
   单零块/缺失终止符、超大零填充、gzip 可选头/额外成员、pax/GNU 扩展元数据、稀疏头，
   以及拒绝符号链接（含父目录）和 FIFO 输入；审计钩子证明所有写入都在私有暂存根内、
   没有联网或子进程；
- 对一份本机已有的受信打包产出真实 `.app.tar.gz`（约 6.45 MB）做了一次只读验证并通过；
  没有安装、挂载或启动它；
- 全部新测试：`python3 -B -m unittest discover -s scripts/release/upgrade/tests -p 'test_*.py'`。

**没有做、也不能从本机推断**：

- 没有在 Windows 主机或 VM 上运行 NSIS 安装器，因此「实际弹出目录页 / 读取上次安装
  位置 / 静默升级结束进程 / 卸载只删已知文件」这些行为只有模板源码证据，没有运行证据；
  检查器只覆盖**默认**安装目录的词法值，用户选的自定义目录和从 HKCU 恢复的上次位置都
  不在检查范围内；
- 没有安装或启动真实应用，没有验证 macOS DMG 覆盖、Windows 现有 NSIS 覆盖、自定义
  安装目录、`appdataPaths` 勾选、签名或更新清单；`.app.tar.gz` 验证器只证明归档形状和
  解压边界，不验证 Ed25519 签名，也不把解压结果送进安装入口；
- 没有接更新器、没有替换入口、没有真实回退；U 的 `VerifiedUpdate`、J 的启动确认和
  互斥、V 的四平台矩阵仍是后续工作。

## 七、接入缺口

- **P / #17**：把 Windows `state_root` 移出 `%LOCALAPPDATA%\Alloto`（建议
  `%LOCALAPPDATA%\AllotoData\desktop`），合入后用
  `check-install-layout.py --windows-data-root '<真实值>'` 验收；macOS 保持
  Application Support 与 `.app` 分离。
- **U**：只交付已验证更新包与提交身份；本目录的替换/回退基线要与它的接口对齐，
  替换前的「配置/撤销/迁移进行中推迟」和单实例互斥还没实现。
- **J**：在 U 就绪后按仓库约定接入替换入口；替换后必须从实际安装路径启动并确认读到
  原状态，失败时恢复旧版与兼容数据。不得先用本演练工具接进产品入口。
- **V**：Windows 的真实安装/覆盖/中断恢复只能在隔离 Windows runner/VM 上验收；现有
  `desktop-installed-smoke.yml` 明确不跑 Windows 安装器，这是已记录的能力限制，本切片
  没有绕过它。
