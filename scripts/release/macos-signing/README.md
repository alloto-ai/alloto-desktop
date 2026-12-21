# macOS Developer ID 签名（休眠切片：build + seal）

本目录是第一片**休眠**的 macOS Developer ID 签名工具。它只新增 build/seal
两侧的工具、离线测试和文档，**还没有**接进任何 workflow，也不启用任何 secret、
environment、上传或发布。它复用现有受信打包路径，不修改
`build_pair.py`、`package-macos.sh`、`no-click` 或其它共享脚本。

## 文件

```text
scripts/release/macos-signing/signing_contract.py  源产物契约、摘要与校验（纯离线）
scripts/release/macos-signing/prepare-source.py    build 侧：受信构建 + 组装源产物
scripts/release/macos-signing/seal.py              seal 侧：动态 Developer ID、Keychain、签名/公证/装订
scripts/release/macos-signing/tests/               离线、inert 测试
scripts/release/macos-signing/.gitignore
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
  bin/archive-facts-test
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
- `bins` 恰好五项，每项 `file_name`、`sha256`、`bytes`。

两侧都必须是**普通（regular）**、`ai.alloto.desktop` 的 arm64 `.app`；任何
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
  --old-commit 0a8c74b --old-version 0.1.0 \
  --new-commit "$REVIEWED_SHA" --new-version 0.1.1 \
  --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT" \
  --probe-old "$PROBE_OLD" --probe-new "$PROBE_NEW" \
  --archive-facts-test "$ARCHIVE_FACTS_TEST"

# 从已产出的受信 pair 组装（不重新构建）
python3 -B scripts/release/macos-signing/prepare-source.py \
  --pair "$PAIR" --output "$OUT" \
  --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT" \
  --probe-old "$PROBE_OLD" --probe-new "$PROBE_NEW" \
  --archive-facts-test "$ARCHIVE_FACTS_TEST"
```

- 构建上下文必须 **secret-free**：只要 `APPLE_*` 五个签名 secret、两个
  `CARGO_PACKAGER_SIGN_PRIVATE_KEY*` 或 `CARGO_BUILD_TARGET` 任一被设置就拒绝；
- 两个来源必须不同且受信：build 模式由 `build_pair.py` 的“祖先必须属于
  `origin/main`”检查保证；`--pair` 只接受该受信构建产出的 manifest；
- **待交付输入**：`probe-old/probe-new` 依赖另一个 worker 的
  `keychain-probe.swift`，`archive-facts-test` 依赖随后交付的 #90 预构建验收
  接口。缺少任一项时以退出码 3 明确 `PENDING`，绝不伪造成功；`--bins-dir`
  只用于测试或调用方显式提供的五个已构建 helper。

## 二、seal 侧

`seal.py` 只消费上面的源产物。实际执行（`--execute`）**只用随系统提供的
Apple 工具**（`security`、`codesign`、`xcrun notarytool/stapler`、`ditto`、
`hdiutil`、`tar`、`openssl`），不编译、不安装依赖。

### 执行前边界（读取任何 secret 之前）

`--execute` 在读取 `APPLE_*` 之前先完成以下 fail-closed 检查：

- **正身份 hosted runner**：`GITHUB_ACTIONS=true`、
  `RUNNER_ENVIRONMENT=github-hosted`、`RUNNER_OS=macOS`、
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
  （arm64 → `aarch64`，x86_64 → `x86_64`；`COPYFILE_DISABLE=1 tar -czf - Alloto.app`）；
- 两个 DMG 再分别 `codesign`、`notarytool`、`stapler staple`；
- 两个专用探针 `bin/probe-old`、`bin/probe-new` 只在
  `--identifier ai.alloto.desktop.keychain-test` 下签名，**绝不**使用
  `ai.alloto.desktop`；签完校验其 identifier。

### 专用 Keychain 探针（由 sibling commit 提供，本目录不复制/不修改）

探针源码在 sibling commit `f772f81` 的
`scripts/release/macos-signing/keychain-probe.swift`，与本切片合并评审后才进入同一
树。`prepare-source.py` 只**按只读路径**编译它，从不复制或编辑：

```sh
xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target arm64-apple-macos12.0 -D PROBE_OLD \
  scripts/release/macos-signing/keychain-probe.swift -o probe-old
xcrun --sdk macosx swiftc -O -suppress-warnings \
  -target arm64-apple-macos12.0 -D PROBE_NEW \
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
- 最终的**只读取**签名/Gatekeeper 验收验证由另一个专门 worker 提供；本目录不新增
  `verify.py`，也不与其测试重叠。

### Keychain 生命周期（成功/失败都清理并验证）

- 临时 keychain 和 secret 文件只在 `--scratch`（GitHub Actions 下必须是
  `RUNNER_TEMP` 的严格子目录、且不在 `GITHUB_WORKSPACE` 或真实用户 home 内）
  中，权限 0700/0600；
- 不调用 `default-keychain -s`，不写 `set-search-list`；执行期间临时 keychain
  在 search list 首位，`finally` 中恢复**完全相同**的旧列表并核对，只核对默认
  keychain 未变；
- `finally` 中独立尝试：`security delete-keychain`、删除 keychain 文件、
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
工具输出、独立清理与“清理后写 manifest”，以及缺 secret 时在创建 scratch 前失败。

## 五、已验证 / 未验证

- 本机验证只用上述 inert 测试；plan/verify 不写文件、不调用签名工具。
- **未验证**：真实 `codesign`/`notarytool`/`stapler`、真实 Developer ID 证书、
  真实 hosted keychain 生命周期、真实 probe 二进制、真实 #90 验收接口、以及
  任何 workflow 接线。这些都需要后续切片或人类批准后再做。
- 本切片**没有**动 workflow、environment、secret、Gatekeeper、TCC 或真实用户
  数据，也没有 push/dispatch/deploy。

## 六、接入缺口

- **probe 文件**：`keychain-probe.swift` 已在 sibling commit `f772f81` 完成；合并
  评审前本目录保持 `PENDING`，合入后 `prepare-source.py` 会按上面的只读路径和
  `-D PROBE_OLD/PROBE_NEW` 配方编译，不复制、不修改。
- **#90 预构建验收接口**：`archive-facts-test` 随后交付；这里只定义调用契约。
- **只读签名/Gatekeeper 验收**：由另一个专门 worker 的 `verify.py` 负责；本目录
  不实现、不重叠。
- **workflow**：后续单独切片负责把 build → seal 串进托管 job，并配置五个
  secret、`RUNNER_TEMP` scratch 与下游验收；本切片不接线、不派发。
