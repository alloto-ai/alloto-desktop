# macOS Developer ID 签名（休眠切片：build + seal）

本目录是第一片**休眠**的 macOS Developer ID 签名工具。它只新增 build/seal
两侧的工具、离线测试和文档，**还没有**接进任何 workflow，也不启用任何 secret、
environment、上传或发布。它复用现有受信打包路径，不修改
`build_pair.py`、`package-macos.sh`、`no-click` 或其它共享脚本。

## 文件

```text
scripts/release/macos-signing/signing_contract.py  源产物契约、摘要、相对 prebuilt manifest 与校验（纯离线）
scripts/release/macos-signing/prepare-source.py    build 侧：受信构建 + 组装源产物 + 编译 ocr-text
scripts/release/macos-signing/source_artifact.py   保留权限的 unsigned tar 打包/安全解包/同 run 绑定
scripts/release/macos-signing/main_ancestry.py     两个 job 的 reviewed SHA/origin-main 祖先证明（只读本地 git）
scripts/release/macos-signing/seal.py              seal 侧：动态 Developer ID、Keychain、签名/公证/装订
scripts/release/macos-signing/verify.py            seal 后只读 Apple seal 校验（app + DMG）
scripts/release/macos-signing/accept-key.py        seal 后同 job Keychain 探针验收
scripts/release/macos-signing/acceptance_report.py 独立的 proof/非声明汇总（disabled Gatekeeper 不是 pass）
scripts/release/macos-signing/tests/               离线、inert 测试
scripts/release/macos-signing/.gitignore
.github/workflows/desktop-macos-signing.yml        仅 workflow_dispatch 的 build → protected seal 接线（休眠）
```

## 一、源产物契约

`prepare-source.py` 只构建、只组装，不签名、不公证、不装订、不挂载、不安装、
不启动、不上传、不发布。它在 secret-free 构建上下文里调用仓库已有的受信
`scripts/upgrade-tests/macos-overlay/build_pair.py`，产出：

```text
<output>/
  manifest.json
  old/Alloto.app
  new/Alloto.app
  bin/probe-old
  bin/probe-new
  bin/window-id
  bin/window-foreground
  bin/ocr-text
  bin/alloto-updater-lib-tests
  bin/prebuilt-tools.json        # 由 build workflow 的 sibling v2 manifest 生成
```

`manifest.json` 固定：

- `schema = "alloto-macos-signing-source/v1"`、`kind = "alloto-macos-signing-source"`；
- `regular = true`、`test_endpoint = false`（**拒绝** test-endpoint 构建）；
- `run.repository = "alloto-ai/alloto-desktop"`、`run.arch ∈ {"arm64", "x86_64"}`
  （必须与执行 seal 的 hosted runner 原生架构一致）、数字 `run.id` / `run.attempt`；
- `old` / `new` 各自的 `commit`、`version`（不同且旧版更旧）、`app`、
  `executable`、`app_bundle_identifier = "ai.alloto.desktop"`、
  `app_executable_architectures`（必须等于 `run.arch`），以及可执行文件与整个
  `.app` 树的 SHA-256 和字节数；
- `bins` 恰好六项（含 `ocr-text` 与固定的 `alloto-updater-lib-tests`），每项
  `file_name`、`sha256`、`bytes`；`bin/prebuilt-tools.json` 是 sibling v2 handoff，
  记录固定文件名、build 时的 `mode` 与 `source_commit`。

两侧都必须是**普通（regular）**、`ai.alloto.desktop` 的原生 `arm64` 或 `x86_64`
`.app`（与 `run.arch` 一致）；任何
`test-endpoint` 名称或标志都会被拒绝。所有摘要/大小由 `seal.py` 在消费前重新
核对。

### build 侧 CLI

```sh
# 只打印计划，不写文件
python3 -B scripts/release/macos-signing/prepare-source.py --plan --output "$OUT"

# 校验一个已有源产物（离线，不调用 Apple 工具）
python3 -B scripts/release/macos-signing/prepare-source.py --verify-source "$OUT"

# 在 secret-free 上构建两个受信来源并组装（真实的 probe/#90 输入就绪后）
python3 -B scripts/release/macos-signing/prepare-source.py \
  --output "$OUT" \
  --cargo-packager-bin "$(command -v cargo-packager)" \
  --old-commit 0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f \
  --old-version 0.1.0 \
  --new-commit "$REVIEWED_SHA" --new-version 0.1.1 \
  --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT" \
  --probe-old "$PROBE_OLD" --probe-new "$PROBE_NEW" \
  --rust-test "$RUST_TEST"

# 从已产出的受信 pair 组装（不重新构建）
python3 -B scripts/release/macos-signing/prepare-source.py \
  --pair "$PAIR" --output "$OUT" \
  --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT" \
  --probe-old "$PROBE_OLD" --probe-new "$PROBE_NEW" \
  --rust-test "$RUST_TEST"
```

- 构建上下文必须 **secret-free**：只要 `APPLE_*` 五个签名 secret、两个
  `CARGO_PACKAGER_SIGN_PRIVATE_KEY*` 或 `CARGO_BUILD_TARGET` 任一被设置就拒绝；
- 两个来源必须不同且受信：build 模式由 `build_pair.py` 的“祖先必须属于
  `origin/main`”检查保证；`--pair` 只接受该受信构建产出的 manifest；
- **待交付输入**：`probe-old/probe-new` 依赖另一个 worker 的
  `keychain-probe.swift`，`alloto-updater-lib-tests` 依赖随后交付的 #90 预构建验收
  接口。缺少任一项时以退出码 3 明确 `PENDING`，绝不伪造成功；`--bins-dir`
  只用于测试或调用方显式提供的六个已构建 helper。

## 二、seal 侧

`seal.py` 只消费上面的源产物。实际执行（`--execute`）**只用随系统提供的
Apple 工具**（`security`、`codesign`、`xcrun notarytool/stapler`、`ditto`、
`hdiutil`、`tar`、`openssl`），不编译、不安装依赖。

### 执行前边界（读取任何 secret 之前）

`--execute` 在读取 `APPLE_*` 之前先完成以下 fail-closed 检查：

- **正身份 hosted runner**：`GITHUB_ACTIONS`（值 `true`）、
  `RUNNER_ENVIRONMENT`（值 `github-hosted`）、`RUNNER_OS=macOS`、
  `GITHUB_REPOSITORY=alloto-ai/alloto-desktop`，并拒绝本机 Tart guest 标记
  `TART_CI=1`；不满足任一项就拒绝（不接受“仅缺省”或 self-hosted）；
- **原生架构**：`RUNNER_ARCH` 必须是 `ARM64` 或 `X64`，`platform.machine()`
  必须与之匹配，且源 manifest 的 `run.arch` 与 Mach-O 实际架构必须一致；
- **同 run/ref/SHA 绑定**：要求 `GITHUB_REF=refs/heads/main`；源 manifest 的
  `run.id` / `run.attempt` 必须等于本次 `GITHUB_RUN_ID` / `GITHUB_RUN_ATTEMPT`，
  `new.commit` 必须等于 `GITHUB_SHA`。源 manifest v1 格式不变；sealed manifest
  记录已校验的 manifest 原始字节摘要和本次 ref；
- **scratch 边界**：只允许 macOS `runner` 账户的标准临时目录
  `/Users/runner/work/_temp`，必须与绝对、规范的 `GITHUB_WORKSPACE` 不重叠。
  `--source` / `--out` / `--scratch` 必须是该临时目录下没有符号链接的绝对子路径；
  读取源文件前拒绝链接的 `old` / `new` / `bin`；`--out` / `--scratch` 必须全新、
  互不嵌套且不在源目录内；
- **真实可执行文件**：两侧 `Alloto.app` 的 EXE 与两个 `probe-old/probe-new` 都不许
  包含 `ALLOTO_TEST_ENDPOINT_PORT`；文件头必须是原生 thin `MH_EXECUTE`，且
  `xcrun lipo -archs` 必须成功并仅报告与 `run.arch` 一致的架构；
  `codesign -d --verbose=4` 只接受明确的未签名诊断（退出码 1）或成功的 linker
  ad-hoc（`flags=0x20002(adhoc,linker-signed)`、`Signature=adhoc`、无 `Authority=`、
  `TeamIdentifier=not set`），
  **绝不覆盖已由 Developer ID 签名的输入**；
- 以上通过后才读取五个 secret；`--plan` / `--verify-source` 仍然完全离线，
  不需要 hosted 环境或 secret。

### 五个签名输入（精确名称）

| 变量 | 含义 |
| --- | --- |
| `APPLE_CERTIFICATE` | Developer ID 证书 p12 的 base64 |
| `APPLE_CERTIFICATE_PASSWORD` | p12 密码 |
| `APPLE_API_KEY_P8` | App Store Connect API `.p8` 内容（PEM 或 base64） |
| `APPLE_API_KEY_ID` | API Key ID |
| `APPLE_API_ISSUER` | API Issuer（UUID） |

只使用这五个；seal 阶段拒绝 `CARGO_PACKAGER_SIGN_PRIVATE_KEY*` 和
`CARGO_BUILD_TARGET` 等构建变量。所有 Apple 工具都只拿到显式最小环境
（固定 `PATH`、`HOME` 为 runner home、`TMPDIR` 为校验过的 runner temp / scratch），不会继承 `APPLE_*`、
`CARGO_*`、`GITHUB_TOKEN` 或其它父进程变量。

### 动态 Developer ID 与 mask 顺序

1. 在 hosted scratch 里新建 **显式** 临时 keychain，导入 p12，并用
   `security set-key-partition-list -S apple-tool:,apple:,codesign: -s`
   只授权 codesign/apple 工具使用私钥（不使用 `-A` 或 `all`，不削弱 ACL）；
2. 执行期间把临时 keychain 放在用户 search list 首位（signing 期间可见），
   结束后恢复**完全相同**的原始列表并核对；`default-keychain` 从不切换，
   只核对未变；
3. 用 `security find-identity -v -p codesigning <keychain>` 动态解析**恰好一个**
   `Developer ID Application: Name (TEAMID)`；零个或多个都拒绝（不猜）；
4. 必须成功提取唯一证书的 RFC2253 subject，且 CN / OU 分别匹配 identity / Team ID；
   不回退到 identity 字符串。签名前对完整 subject、每个 `key=value`/裸值、name、
   full identity 和 Team ID 发出 GitHub `::add-mask::`；
5. 之后任何日志都经过脱敏；任何 Apple 工具失败都只报告 label 和退出码，
   **不输出原始工具文本**（无论是否做过字面量替换），失败路径也不打印 secret。

### 签名 / 公证 / 装订 / 重新打包

- 两个 `Alloto.app`：`codesign --options runtime --timestamp`（hardened
  runtime + 安全时间戳），用临时 zip 提交 `notarytool`，`Accepted` 后
  `stapler staple` 并 `validate`；
- 用**实际已签名并装订**的 `.app` 重新打包
  `Alloto_<version>_<arch-tag>.dmg` 和 `Alloto_<version>_<arch-tag>.app.tar.gz`
  （arm64 → `aarch64`，x86_64 → `x64`；`COPYFILE_DISABLE=1 tar -czf - Alloto.app`）；
- 两个 DMG 再分别 `codesign`、`notarytool`、`stapler staple`；
- 两个专用探针 `bin/probe-old`、`bin/probe-new` 只在
  `--identifier ai.alloto.desktop.keychain-test` 下签名，**绝不**使用
  `ai.alloto.desktop`；签完校验其 identifier。

### 专用 Keychain 探针（已合入，本目录不复制/不修改）

探针源码是 `scripts/release/macos-signing/keychain-probe.swift`。
`prepare-source.py` 只**按只读路径**编译它，从不复制或编辑：

```sh
xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target x86_64-apple-macos12.0 -D PROBE_OLD \
  scripts/release/macos-signing/keychain-probe.swift -o probe-old
xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target x86_64-apple-macos12.0 -D PROBE_NEW \
  scripts/release/macos-signing/keychain-probe.swift -o probe-new
```

- 两个二进制都在开发者命令行接受 `probe-old|probe-new --scratch-keychain PATH`，
  合成字节只从 **stdin** 进入，绝不放进 argv 或日志；
- 旧版只执行**添加**；新版静默匹配同一字节、删除并校验已不存在；
- 两者都由 `seal.py` 使用**同一个** Developer ID、且只以
  `--identifier ai.alloto.desktop.keychain-test` 签名（绝不
  `ai.alloto.desktop`），签完校验 identifier；
- 探针本身对 hosted marker、scratch keychain 位置与自身 identifier 做 fail-closed
  检查；本切片只负责构建和签名，不运行探针、不声称任何探针结果。
- 最终的**只读取**签名/Gatekeeper 验收验证与 post-seal Keychain 验收分别由
  `verify.py`、`accept-key.py` 提供；它们只读取已产出的 proof，不属于 build/seal 逻辑。

### Keychain 生命周期（成功/失败都清理并验证）

- 临时 keychain 和 secret 文件只在 `--scratch`（GitHub Actions 下必须是
  `RUNNER_TEMP` 的严格子目录、且不在 `GITHUB_WORKSPACE` 或真实用户 home 内）
  中，权限 0700/0600；
- 不调用 `default-keychain -s`，不写 `set-search-list`；执行期间临时 keychain
  在 search list 首位，`finally` 中恢复**完全相同**的旧列表并核对，只核对默认
  keychain 未变；
- `finally` 中独立尝试：`delete-keychain`、删除 keychain 文件、
  恢复并核对 search list、核对默认 keychain、删除 secret 文件、递归删除
  `--scratch`；任一步失败都继续后面的步骤，最后核对 keychain 目录/文件/
  sidecar 与私有 scratch 树确已消失；
- `sealed-manifest.json` **只在清理确认成功之后**以临时文件 + rename 写出；即使
  手动文件清理和 search list 恢复成功，`delete-keychain` 非零退出仍禁止写出 success manifest；
- 清理在任何构建产物可能运行之前完成；本切片本身不运行任何构建产物。

### 不做的事

- 不 `spctl`、不改 Gatekeeper/TCC、不 `sudo`；
- 不安装、不挂载、不启动、不升级、不执行构建产物；
- 不编译/插入依赖；
- 不上传 artifact、不创建 Release、不发布；
- 保持代码与数据分离。

## 三、seal 侧 CLI

```sh
# 打印脱敏计划（不接触 secret / keychain / Apple 工具）
python3 -B scripts/release/macos-signing/seal.py --plan --source "$OUT"

# 离线校验源产物
python3 -B scripts/release/macos-signing/seal.py --verify-source --source "$OUT"

# 实际签名（需要 hosted runner、同 run 源产物、五个 secret 和 Apple 工具；
# source/out/scratch 都必须位于 RUNNER_TEMP 内，输出只写本地 scratch）
python3 -B scripts/release/macos-signing/seal.py --execute \
  --source "$OUT" --out "$SEALED" --scratch "$RUNNER_TEMP/alloto-signing-secrets"
```

`--execute` 成功后在 `$SEALED` 写出 `sealed-manifest.json` 和已签名
DMG/`.app.tar.gz`/probe。**这些只是本地 scratch，不上传、不发布。**

## 三·五、workflow 接线（休眠：手动、两个 job）

`.github/workflows/desktop-macos-signing.yml` 只新增**手动**接线，不进入 `ci.yml`，
不派发、不上传签名产物、不发布、不部署、不改 environment/secret/approval：

- **触发与 guard**：只有 `workflow_dispatch`；两个 job 都在
  `actions/checkout` 之前检查精确 workflow 名/main ref、同仓库、
  手动 main dispatch、`RUNNER_ARCH` 与 `arch` 输入一致、显式 `reviewed_sha` 是
  40/64 位小写十六进制且等于本次 `GITHUB_SHA`。`actions/checkout` 固定
  `fetch-depth: 0` 取完整历史，随后两个 job 都用 `main_ancestry.py` 证明该
  reviewed SHA 是 freshly fetched `origin/main`（精确 ref
  `refs/remotes/origin/main`，不会解析到同名 tag 或本地 branch）的**祖先**，
  而不是与随后的
  main tip 相等：main 在 dispatch 后前进不会改变已 review 的提交，也不会让
  workflow 读取更新的代码、unsigned 产物或 secret。非祖先、错误 SHA、缺失
  对象或 main ref、浅历史，以及任何 git 读取/抓取错误一律 fail-closed。
  `arch` 选择默认且第一项是
  `x86_64`（`macos-15-intel`），必须先跑完并被接受；只有在那之后才显式选
  `arm64` 在 `macos-15` 上运行同一套脚本。这个先后顺序由控制方执行，workflow
  本身只固定所选架构，不增加额外 job/permission/secret。
- **build-source（secret-free）**：构建 pinned old
  `0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f`/`0.1.0` 与 reviewed
  新提交/`0.1.1`，编译 `probe-old/probe-new`、`window-id`、`window-foreground`、
  `ocr-text`，并从 `cargo test --no-run` 取 `alloto-updater-lib-tests`；再在
  同一 `bin/` 目录用 sibling `prebuilt_tools.py manifest --source-commit` 生成 v2
  `prebuilt-tools.json`，用一个保留权限的
  unsigned tar 上传，`retention-days: 1`。此 job 不引用任何 secret。
- **sign（protected `macos-signing`）**：同一 run/attempt/arch 下载该 tar，
  在 `RUNNER_TEMP` 内用 `source_artifact.py extract` 安全解包（拒绝绝对路径、
  `..`、链接、设备、setuid/setgid/sticky 与重复项，恢复记录的 mode），再用
  `source_artifact.py verify` 把解包树绑定到本次 run/attempt/reviewed SHA/arch
  与原始 manifest。**不重新生成信任**：`bin/prebuilt-tools.json` 是 build 侧 sibling
  v2 生成并随工具目录带出的原始文件，四项 `file_name` 固定，携带 build 时的
  sha256/bytes/mode/source_commit；sign job 只校验并把同一路径传回
  `--prebuilt-tools "$TOOLS/prebuilt-tools.json"`。
  v2 的固定文件名与原生 Thin Mach-O 架构检查由 sibling prebuilt 验收改动
  (`bcadef4`) 提供；本切片不复制、不修改该文件，只按同一 CLI/格式构建并携带
  原始目录。
- 五个 `APPLE_*` secret **只**出现在 sealing step 的 `env:`；sign job 其余步骤
  只用 `/usr/bin/python3` 和系统 Apple 工具，不安装/编译/cache，不在 seal
  teardown 之前启动构建产物。
- seal 成功后从 `$SEALED/sealed-manifest.json` 文件本身计算 `SEALED_SHA256`，
  该文件直接位于同一 `--sealed-root "$SEALED"`；随后独立运行两次
  `verify.py`（old/new app+DMG）、`accept-key.py` 与
  `macos_hosted_archive_trial.py --prebuilt-tools`（真实 archive/manual/
  external exit-23 lane）。`acceptance_report.py` 逐项报告状态，并从两个顶层
  retention aggregate 独立复核 seeded Chinese 语言与 digest；disabled/
  indeterminate Gatekeeper、缺失 receipt 或未完成 lane 一律 **not proven**，
  最终 redacted verdict 不是 `passed` 时 final step 会 fail-closed。

## 四、离线测试（不签名、不碰 Keychain/真实用户数据）

```sh
python3 -B -m unittest discover -s scripts/release/macos-signing/tests -p 'test_*.py'
```

测试覆盖：契约/摘要/大小校验、test-endpoint 与非 regular 拒绝、secret-free
guard、待交付输入的 `PENDING` 退出码、pair 组装的通过/失败、mask 先于敏感输出、
脱敏（含 RFC2253 转义组件）、动态 identity 解析（单/多）、只允许
Apple 工具、plan 中 probe 只能是 `ai.alloto.desktop.keychain-test`、hosted 正标记
与 Tart/self-hosted 拒绝、同 run/attempt/SHA 绑定、RUNNER_TEMP/workspace 边界、
EXE 的 test-endpoint/Mach-O 架构/已有 Developer ID 签名拒绝、最小子环境、无原始
工具输出、独立清理与“清理后写 manifest”，以及缺 secret 时在创建 scratch 前失败；
workflow 契约还固定两个 job 的完整历史与 `main_ancestry.py` 调用，并用临时 Git
仓库做真实祖先回归：main 在 dispatch 后前进仍通过，非祖先/错误 SHA/缺对象/
缺 main ref/浅历史/非仓库/链接仓库/读错误全部 fail-closed。

## 五、已验证 / 未验证

- 本机验证只用上述 inert 测试、`actionlint` 与系统 Python；plan/verify 不写文件、
  不调用签名工具。
- **未验证**：真实 `codesign`/`notarytool`/`stapler`、真实 Developer ID 证书、
  真实 hosted keychain 生命周期、真实 probe 二进制、真实 #90 验收接口、真实
  archive/manual/external exit-23 lane、以及真实 workflow 派发。这些都需要后续
  切片或人类批准后再做。
- **未派发**：本切片没有运行该 workflow，没有动 environment、secret、approval、
  Gatekeeper、TCC 或真实用户数据，也没有 push/dispatch/deploy。
- sibling prebuilt 验收改动 (`bcadef4`) 提供 v2 manifest 的固定文件名与原生
  Thin Mach-O 架构检查；本切片按相同格式生成/携带原始目录，但不修改该文件。
  真实运行仍需 controller 在依赖合入后发布 workflow。

## 六、接入缺口

- **probe 文件**：`keychain-probe.swift` 已合入；`prepare-source.py` 会按上面的只读
  路径和 `-D PROBE_OLD/PROBE_NEW` 配方按目标架构编译，不复制、不修改。
- **#90 预构建验收接口**：`alloto-updater-lib-tests` 与 `ocr-text` 由 build job 交付；
  这里定义调用契约与相对 v2 handoff。
- **只读签名/Gatekeeper 验收**：`verify.py` 只读取已签名 app/DMG 的 Apple seal；
  `accept-key.py` 只消费同一 seal job 的 `sealed-manifest.json` 与 scratch handoff。
- **workflow**：接线文件已加入但仍休眠；真实运行需要在受保护的 `macos-signing`
  environment 中配置五个 secret，并由人类批准后手动 dispatch。sibling
  prebuilt v2 检查 (`bcadef4`) 由 controller 在依赖合入后发布。

---

# Probe fixture: signed macOS Keychain fixture for Developer ID work

The probe slice below is one bounded fixture, not product code. The probe never
uses the Alloto credential store, its `ai.alloto.desktop` / `api-key` identity,
the default keychain, or the keychain search list. It opens only the explicit
scratch keychain passed on its command line and touches only the test-only
`ai.alloto.desktop.keychain-test` service: the tested `probe-v1` item and the
independent `probe-sentinel-v1` control.

The purpose is to observe the file-based Keychain's normal ACL behavior across
two Developer ID-signed builds, without preauthorizing the new build or
relaxing the item's ACL. A denial is a valid result; do not edit the ACL, add a
trusted app, or allow UI to turn it into a success.

The probe is non-qualifying on its own. A qualifying result exists only after
the verified hosted workflow has run both build variants on the same fresh
scratch storage, compared their emitted directory/file identity, and torn that
storage down. Local runs and manually supplied markers never qualify.

## Why the writer does not use `SecKeychainAddGenericPassword`

Apple's `SecKeychainAddGenericPassword` resolves an explicit keychain, but if
that keychain is absent or cannot be opened it falls through to
`StorageManager::defaultKeychainUI` (`OSX/libsecurity_keychain/lib/SecKeychain.cpp`).
That fallback is unacceptable here: on a developer machine it can silently
write the test item into the real default keychain.
`SecKeychainItemCreateFromContent`, and therefore `SecItemAdd` with
`kSecUseKeychain`, has the same fallback (`OSX/libsecurity_keychain/lib/SecKeychainItem.cpp`).

The old variant instead creates a floating generic-password item with
`SecKeychainItemCreateNew`, sets the fixed service/account attributes with
`SecKeychainItemSetAttribute`, and adds it with `SecKeychainItemAddNoUI`. In
Apple's open source, `SecKeychainItemAddNoUI` is only
`Keychain::optional(keychainRef)->add(item)`. It has no default fallback, and
the probe passes the non-null ref returned by `SecKeychainOpen`, so
`Keychain::optional` cannot choose the default keychain. These legacy symbols
are exported by the Security framework and are declared locally in the Swift
source with `@_silgen_name`; this remains a test-only fixture, not a product
API. The item still receives the normal default access object that trusts its
creating application; both items use this same path and ACL. No ACL is
weakened and no reader is preauthorized.

## Enforced at runtime

The probe refuses before touching a keychain unless all of these hold:

- the hosted runner's `GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`,
  `RUNNER_OS`, `GITHUB_REPOSITORY`, and numeric `GITHUB_RUN_ID` /
  `GITHUB_RUN_ATTEMPT` markers, with `TART_CI` absent;
- a runtime `uname` check for `Darwin`;
- its own code signature identifier is exactly
  `ai.alloto.desktop.keychain-test` (never `ai.alloto.desktop`) and it carries a
  non-empty Developer ID team identifier;
- `--scratch-keychain` is exactly `probe.keychain-db` inside a directory named
  `alloto-keychain-probe-<run-id>-<attempt>` that is a direct child of
  `RUNNER_TEMP`, outside `GITHUB_WORKSPACE`, owned by the current user, mode
  `0700`, and not a symlink;
- the scratch file is a regular, non-symlink, singly linked file owned by the
  current user with no group/other permission bits.

`O_NOFOLLOW`, `lstat`, `fstat`, `st_nlink == 1`, and an lstat/fstat inode match
reject symlinks, hard links, multiply linked files, and foreign-owned targets.
The opened keychain must also report exactly the scratch path. Any browser
profile, home-directory, workspace, reused-run, or differently named path is
refused. The writer revalidates and samples the path after each add, anchoring
it to the same directory and device. A database commit may replace the file
inode. The writer reports the final installed identity after verifying both
items; the reader reports the identity sampled immediately before delete.

Keychain user interaction is disabled for the whole process, so a locked
keychain or an ACL that needs authorization returns an error instead of a
prompt. No UI is allowed. The probe never changes the default keychain or the
search list, never edits an ACL, and never preauthorizes a reader or creates a
trusted application. Creating the item still builds the normal default access
object that trusts its creating application; the only fallback is failure.

## Build exactly one variant per binary

Use the macOS SDK and the app's macOS 12 minimum. Keep the warnings suppressed:
the `SecKeychain` family is deprecated for new code but is still the supported
way to target an explicit file keychain with the legacy ACL model (see TN3137).

In the verified hosted workflow, keep the following setup and all steps through
evidence collection in the same Bash shell so the exit trap owns teardown.

```sh
work="$RUNNER_TEMP/alloto-keychain-probe-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
readonly work

scratch_identity() {
  [ -d "$work" ] && [ ! -L "$work" ] && [ -O "$work" ] &&
    /usr/bin/stat -f '%d:%i:%Lp' -- "$work"
}
cleanup() {
  if [ "$(scratch_identity)" != "$work_identity" ]; then
    echo 'refusing to remove a replaced or unverified scratch directory' >&2
    exit 1
  fi
  rm -rf -- "$work" && [ ! -e "$work" ] && [ ! -L "$work" ] || exit 1
}
mkdir -m 700 -- "$work" || exit 1
work_identity=$(scratch_identity) || exit 1
case "$work_identity" in *:700) ;; *) exit 1 ;; esac
readonly work_identity
trap cleanup EXIT
```

```sh
arch=x86_64               # Intel runs first; use arm64 only after it is accepted

xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target "$arch-apple-macos12.0" -D PROBE_OLD \
  scripts/release/macos-signing/keychain-probe.swift \
  -o "$work/keychain-probe-old"

xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target "$arch-apple-macos12.0" -D PROBE_NEW \
  scripts/release/macos-signing/keychain-probe.swift \
  -o "$work/keychain-probe-new"
```

Compiling with neither define is an error by design. The old variant explicitly
adds the same synthetic stdin bytes under both accounts. The new variant reads
and matches the tested item, deletes it, then reads the sentinel's matching
bytes and checks the tested item's absence in the same verified scratch DB.

## Sign both variants externally

Both binaries must be Developer ID signed with the same team and the exact
test identifier. The source enforces the identifier and that a team is present;
the external signer is responsible for the exact approved team. Do not use the
production identifier `ai.alloto.desktop`, a `--prefix`, an entitlement,
`--deep`, or an ACL preauthorization.

```sh
codesign --force --sign "$DEVELOPER_ID_APPLICATION" \
  --identifier ai.alloto.desktop.keychain-test "$work/keychain-probe-old"
codesign --force --sign "$DEVELOPER_ID_APPLICATION" \
  --identifier ai.alloto.desktop.keychain-test "$work/keychain-probe-new"

codesign --verify --strict "$work/keychain-probe-old"
codesign --verify --strict "$work/keychain-probe-new"
```

The probe checks its own identifier and team presence at startup. An unsigned
or ad-hoc build, an identifier other than the test identifier, or a signature
with no team fails closed even if the hosted markers are set.

## Create only the scratch keychain

This creates a private keychain file but does not make it the default and does
not add it to the search list. The password protects a disposable file; it is
not a user secret. Both commands operate on the explicit path.

```sh
scratch="$work/probe.keychain-db"
probe_password="alloto-probe-test-only-keychain"

/usr/bin/security create-keychain -p "$probe_password" "$scratch"
/usr/bin/security unlock-keychain -p "$probe_password" "$scratch"
```

Do not run any `security` command that deletes a keychain, changes the default
keychain, or changes the search list. The keychain-delete command rewrites the
search list even for an explicit path, so it is not a cleanup command here.

## Run old, then new

The hosted runner sets the GitHub markers. Never export, override, or fabricate
`GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`, `RUNNER_OS`, `GITHUB_REPOSITORY`,
`GITHUB_RUN_ID`, or `GITHUB_RUN_ATTEMPT`; a local run with copied markers is not
evidence and must not be recorded as a result.

Generate synthetic bytes into a private file and feed the same file to both
processes on standard input. The bytes never appear in the probe's argv and the
probe never prints them.

```sh
/usr/bin/openssl rand -base64 24 >"$work/synthetic-bytes"

"$work/keychain-probe-old" --scratch-keychain "$scratch" \
  <"$work/synthetic-bytes"

"$work/keychain-probe-new" --scratch-keychain "$scratch" \
  <"$work/synthetic-bytes"
```

Each process prints one redacted JSON line and nothing else on stdout:

```text
{"probe":"old","result":"written","dir_dev":16777232,"dir_ino":1234,"file_dev":16777232,"file_ino":1235}
{"probe":"new","result":"consumed","dir_dev":16777232,"dir_ino":1234,"file_dev":16777232,"file_ino":1235}
```

Compare `dir_dev`, `dir_ino`, `file_dev`, and `file_ino` from `written` (after
both adds) to `consumed` (before deletion). A mismatch is non-qualifying; do not
compare the inode from before a mutation to the inode installed by that
mutation. `dev`/`ino` are filesystem identity, not secret material.

If the new build is denied, the line is
`{"probe":"new","result":"denied","status":<osstatus>,...}`. Record that result
and stop; do not preauthorize the new binary or relax the ACL. The old item must
remain for evidence until the scratch keychain is removed.

Exit codes: `0` ok, `2` guard refusal, `3` invalid stdin, `4` keychain error,
`10` missing, `11` mismatch, `12` denied, `13` delete/verify cleanup failure,
`14` inconclusive cleanup/verification.

After a successful delete, the reader revalidates and re-opens the scratch DB.
`consumed` requires both `errSecItemNotFound` for the tested item and a positive
read of the matching sentinel bytes from the same explicit keychain, with
stable filesystem identity across those reads. A found tested item is a cleanup
failure (`13`); another verification error, an unreadable or mismatched sentinel,
or an unverified DB is `inconclusive` (`14`). Before delete, a negative tested
item lookup requires a matching sentinel read and a second negative lookup to
report `missing`.

## Clean up only the owned scratch

The exit trap above is armed only after exclusive `mkdir` succeeds and the
owned directory's identity is verified. It runs on success or failure, compares
that identity before removal, and checks that the path is gone. Never clean a
pre-existing or replaced directory, and do not arm a separate cleanup step from
the path alone. No other keychain is a cleanup target.

## Requirements for the signer and acceptance worker

**Acquisition.** The signer must receive the two probe binaries from the trusted
build of the exact source commit, together with the build manifest and their
SHA-256 digests. Through the dormant build helper these are handed off as
`bin/probe-old` and `bin/probe-new`; sign and run those exact files. Never
accept a probe binary from a caller, chat, download, or path outside the build
output. Re-hash both binaries before signing and refuse on any mismatch.

**Signing.** Sign both probes with the single approved Developer ID Application
identity and `--identifier ai.alloto.desktop.keychain-test`. Do not use
`--deep`, `--prefix`, entitlements, a different identifier, or an ACL or
`kSecAttrAccess` change. After signing, require
`codesign -d --verbose=4` to show the test identifier and the exact approved
team, and require `codesign --verify --strict` to pass for both binaries.

**Markers.** The acceptance worker must run only inside the verified
GitHub-hosted macOS workflow. The hosted runner sets `GITHUB_ACTIONS`,
`RUNNER_ENVIRONMENT`, `RUNNER_OS`, `GITHUB_REPOSITORY`, `GITHUB_RUN_ID`, and
`GITHUB_RUN_ATTEMPT`. Never set these manually and never run the fixture on a
self-hosted, Tart, or local machine. The probe also requires its own Developer
ID team, so copied environment markers alone are not enough.

**Per-run binding.** Bind both binaries to the exact hosted run id and
attempt: create exactly
`"$RUNNER_TEMP/alloto-keychain-probe-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"` with
mode `0700`; refuse if it already exists. Both binaries must be given the same
`--scratch-keychain "$work/probe.keychain-db"` and the same synthetic stdin
file. Match the directory device/inode to the mkdir-owned directory, and all
four writer-final and reader-pre-delete identity fields to each other. Refuse
the run on any mismatch.

**Checks before accepting the result.** Require exit `0` and result `written`
from old, then exit `0` and result `consumed` from new. A `denied`, `missing`,
`mismatch`, `cleanup`, or `inconclusive` line is recorded and stops the run;
never edit the ACL, preauthorize the reader, or set the scratch keychain as the
default to force a pass.

**Teardown and evidence.** After recording both outputs, require the armed
teardown above to succeed and the owned run directory to be gone. The
probe's own output is non-qualifying: mark the Keychain behavior as observed
only after the verified workflow has recorded both lines, matched the four
identity values, and completed teardown. Do not retain the scratch password,
the synthetic bytes, or the keychain file.

## What local validation proves

Local checks are inert: they inspect the guards, exercise teardown with ordinary
temporary directories, and typecheck both variants. They do not create a
keychain, sign a binary, use a certificate, or run the probe. They never qualify
the behavior.

```sh
python3 -B -m unittest scripts.release.tests.test_macos_signing_probe -v
xcrun swiftc -typecheck -suppress-warnings -D PROBE_OLD \
  scripts/release/macos-signing/keychain-probe.swift
xcrun swiftc -typecheck -suppress-warnings -D PROBE_NEW \
  scripts/release/macos-signing/keychain-probe.swift
```

Real Developer ID Keychain behavior remains unvalidated until the signed
fixture runs on a verified hosted runner with an approved signing identity and
the acceptance worker has recorded the matched outputs and teardown.

## Apple references

- TN3137, On Mac keychain APIs and implementations:
  https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains
- `SecKeychainAddGenericPassword`, including its default-keychain fallback:
  https://developer.apple.com/documentation/security/seckeychainaddgenericpassword(_:_:_:_:_:_:_:_:)
  https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_keychain/lib/SecKeychain.cpp
- `SecKeychainItemCreateFromContent` and `SecKeychainItemAddNoUI`:
  https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_keychain/lib/SecKeychainItem.cpp
- `StorageManager::defaultKeychainUI`:
  https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_keychain/lib/StorageManager.cpp
- `SecKeychainSetUserInteractionAllowed`, which makes UI-dependent calls return
  an error instead of prompting:
  https://developer.apple.com/documentation/security/seckeychainsetuserinteractionallowed(_:)
- `SecAccessCreate`, describing the default restricted ACL entry:
  https://developer.apple.com/documentation/security/secaccesscreate(_:_:_:)
