# 跨版本验收（V 第一切片）

本目录只做**准备和证据框架**：两个版本号不同的实际打包构建、空白与已有数据两套合成基线、本地清单与测试签名、可记录的四平台 × 四种升级方式结果表。它**不安装、不启动、不升级、不回退**任何产品包，也不读写真实客户端配置、凭据、钥匙串或生产更新源。

已安装路径的结果现在可以验收，但必须按每格的 **Settings / Key / 安装·重启** 三项独立证据判断；整格只有在所有适用项都充分、且三项引用**同一个精确的旧/新提交对**时才通过。托管 50949185554 的 macOS ARM64/x64 三个 lane（同路径 DMG 手动覆盖、signed archive apply、精确 exit-23 故障后旧包恢复）全部使用旧 `0a8c74b`（0.1.0）→ 新 `75d85af`（0.1.1）。其中只有 **manual-overlay** 行保留正向子项：macOS ARM64 Settings 通过（no-click seed 原 SHA-256 + 中文窗口 OCR proven）；macOS x64 Settings 另行由托管 50967979897（Intel job 157346191811，旧 `0a8c74b` → 新 `eaae0c64`）通过：六张 PID 绑定窗口 PNG 经用户人工目视确认全为中文，加 seed digest 未变；这不是 OCR（自动 Vision OCR 仍 unproven），也不是 Settings UI 编辑或点击。两架构的 manual-overlay 安装/重启通过（ARM64 引用 50949185554 的 `0a8c74b`→`75d85af`，x64 引用 50967979897 的 `0a8c74b`→`eaae0c64`；同格按各自 exact pair 记录，不混用）。macOS x64 的 Key 子项另行由托管 51054669860（Intel/x86_64 job 157651717032，旧 `0a8c74b` 0.1.0 → 新 `7c39d64` 0.1.1）的签名隔离探针通过：标识 `ai.alloto.desktop.keychain-test`，旧探针写入合成条目、新探针静默读取同一合成条目并删除、随后 teardown 删除 owned scratch 并验证缺失；它独立于安装方式，但 pair 与该格 Settings/安装的 `eaae0c64` 不同，所以整格为 **blocked**，不是整格通过；51054669860 的整体结论 failure 来自后续 archive/manual/external exit-23 步骤，不是 Key 步骤。`auto-update-restart` 与 `interrupted-recovery` 的所谓 success/archive apply 与 failure lane 只是测试脚本/harness 替换 app 包、注入 exit 23 并恢复旧包，不是产品自己的下载、安装、重启或恢复，产品拥有的 check/download/install/restart/recovery 均未验证，因此这两个方式的 macOS ARM64/x64 不再保留任何正向子项，四格均维持 pending（x64 的 auto-update-restart/interrupted-recovery Settings 仍为 blocked）；相关 Settings 与物理启动/恢复见证只作为同一 exact pair 的 historical supplemental evidence 保留，范围限于脚本替换/恢复。Windows x64 与 ARM64 手动覆盖由托管 51223260749（同源码 0.1.0→0.1.1，installer `5a3f4639…`，harness `bf521dfd…`）通过：应用实际 preferences 文件跨覆盖 SHA-256 不变；原生合成 Key 读回/替换/删除，无提示、无生产输入，不是 UI Key 测试；x64 截图经用户人工目视确认中文，ARM64 截图被遮挡，用户接受「同源码，语言以 x64 截图为准」，未重跑、未直接目视确认 ARM64 窗口语言（不是对 ARM64 原始截图的直接主张，也不是 OCR 或 Settings UI 编辑）；旧托管 50929679660（旧 `9beb297` → 新 `981822a`）只作历史补充，不混入该 pair。整格通过 **2**（仅这两个 Windows 手动覆盖格）。历史 Tart 证据（旧 `71d56f7` → 新 `0a8c74b`）与旧托管 run 50809380157（旧 `0a8c74b` → 新 `8a5fc78`）是不同提交对，只作非资格补充，不混入 50949185554 的行。主基线 #97（`e1c2f25fdac1e70ae3f76bc3b18474baa8e9f1c8bd84f9ba6d1777fc6708fda0`）已验证 core 与 desktop CLI 的 `SETUP_WRITES_AVAILABLE=true`，所以推导结果是 **2 passed、0 failed、13 格 pending、1 格 blocked（macos-x64 manual-overlay 因 Key 与 Settings/安装的 exact pair 不同）、0 格等待 setup write gate**。四个撤销格仍为 pending，等 #17 与各自的撤销证据，不判通过。合成基线、构建摘要、#87 固定夹具、#91 托管烟测或 payload 摘要都不能单独判通过。

Key 的 macOS 通过**只**接受签名旧/新隔离探针：标识 `ai.alloto.desktop.keychain-test`、同一合成条目在两个签名版本间静默读取、删除后缺失证明。重新授权、重新输入或拒绝保留旧 Key 在 macOS 上是**人工非通过**（记为 blocked/pending 并写原因），`通过（需重新授权）` 分类只保留给非 macOS 的 Key 检查。`passed`/`passed-reauth` 都必须证明旧 Key 条目仍在；静默通过不得带人工提示；系统提示是人工步骤，只允许合成 Key/隔离环境，不得使用生产用户输入。历史探针不主张 macOS 或 Windows 的 Key 通过；当前唯一 macOS Key 通过是托管 51054669860 的 Intel 签名隔离探针（旧 `0a8c74b` → 新 `7c39d64`），且只作为 macos-x64 manual-overlay 的 Key 子项，不替代该格 Settings/安装，也不外推到其他 lane。

macOS 签名/公证按架构单独记录（不是新增矩阵格）：macOS x64 已由托管 51054669860（Intel job 157651717032，旧 `0a8c74b` 0.1.0 → 新 `7c39d64` 0.1.1）在受保护 macos-signing 环境内独立通过 Developer ID 签名、公证/staple 与 Gatekeeper `notarized_developer_id` 评估（两个 verify 步骤均 passed：app/DMG signature=verified、app/DMG staple=ticket_valid、app assessment=notarized_developer_id、Gatekeeper assessments_enabled）。该结论只覆盖签名/公证/Gatekeeper 验证步骤，且 pair 是 `0a8c74b`→`7c39d64`，与 x64 manual-overlay 的 `eaae0c64` 安装/Settings pair 不同；同一 run 后续 archive/manual/external exit-23 步骤失败导致 job 结论 failure，所以不主张整 run、产品、自动更新、安装/恢复或发布通过，也未上传签名产物。macOS ARM64 仍 blocked：尚无 ARM64 结果，临时 #90 运行不计为 Apple 签名或公证。

## 文件

```text
scripts/upgrade-tests/matrix.json             四平台 × 四方式的运行矩阵、旧/新版本、推导状态与阻断原因、macOS 分架构签名状态
scripts/upgrade-tests/upgrade_matrix.py       校验/渲染/准备合成基线/记录单格结果
scripts/upgrade-tests/build_two_versions.py   仅在托管 runner 上构建两个版本不同的载荷（不安装）
scripts/upgrade-tests/tests/                  离线回归：矩阵、隔离、版本注入、workflow 约束
.github/workflows/desktop-upgrade.yml         手动、免费 hosted runner、只准备/构建，不发布
```

`matrix.json` 固定：

- 旧构建：`0.1.0`，提交 `9beb297645ec7c97485bffe08283dfecc159bec6cf58e1a4010a649f36ebaeb3`（本单基线）。
- 新构建：`0.1.1`，提交 `HEAD`。运行证据里记录实际解析出的 40 位提交。
- 四个目标：macOS ARM64、macOS x64、Windows x64、Windows ARM64。
- 四种方式：自动下载并重启、手动覆盖、中断或失败恢复、升级后撤销旧配置。

两个版本号必须不同；校验器拒绝相同版本、相同提交、缺格、重复格和未知目标。旧提交固定写在矩阵里，workflow 不接受 dispatch 输入的任意 ref、URL 或路径。

每格固定三项检查：

- `settings`：旧版设置经退出重开、同路径覆盖后仍保留；
- `key`：旧 Key 条目的静默沿用；macOS 只接受 `ai.alloto.desktop.keychain-test` 的签名旧/新隔离探针（同一合成条目静默跨版本读取 + 删除后缺失）；重新授权/重输/拒绝在 macOS 是人工非通过；非 macOS 的提示保留 `通过（需重新授权）` 分类（旧条目在、界面提示授权/重输、拒绝保留旧 Key），提示不得记成静默通过；
- `install-relaunch`：安装或覆盖后从同一路径以新版本启动；故障恢复另记自动或手动。

整格状态由三项推导，不能手写一个与证据矛盾的 `passed`：有 `failed` 才是 failed；撤销格在 write gate 关闭时是 blocked（当前主基线 #97 已开启，故撤销格为 pending，不判通过）；其余只要还有未通过的检查就是 pending；三项都通过但引用了不同的旧/新提交对时仍是 blocked，**不算整格通过**（本地与托管检查可以并存，但必须共享同一对提交）。每项通过证据只能是**精确的 GitHub Actions 运行 URL**或**相对本地证据路径**，并同时记录精确的旧/新提交；同源码构建用单一提交加两个版本戳，绑定托管 run 51223260749 时还必须记录已知 installer 源码与 harness 提交（均不可省略）。没有证据的 `passed`、空的证据引用、用 URL/版本号冒充的通过、只给一侧提交、绝对路径或 `..` 都会被拒绝。

失败注入计划（断网、404、签名/清单被拒、包损坏、系统不兼容、进程占用、首次启动失败）也逐项标记为 `blocked`，没有用一个笼统结果代替。

## 安全边界

- 只在 `RUNNER_TEMP` 下写入；本地测试模式只允许系统临时目录，并明确输出 `LOCAL ONLY — NOT ACCEPTANCE EVIDENCE`。
- 拒绝符号链接根、文件系统根、非空根，以及 `alloto-upgrade-v-` 前缀之外的根。
- 不写 `HOME`、XDG 配置、客户端配置、凭据目录或钥匙串；没有真实 Key、真实登录文件或生产地址。
- 合成 Key 是每次随机生成的 `alloto-synthetic-not-a-key-…`，只保存在 0600 临时文件里，证据只记录 SHA-256。
- 测试签名是 HMAC-SHA256 测试见证，明确标为 `not-updater-ed25519`；不是更新器 Ed25519 签名，也不证明更新包真实性。
- 构建只调用仓库已有的 `scripts/release/package-macos.sh` / `package-windows.ps1`，不改打包脚本。源快照和版本注入只发生在临时副本里。
- 旧版与新版**分别**在独立的、全新的托管 runner 上构建（矩阵按 target + side 标注）。这是必须的：Windows 打包校验器会保留 `%LOCALAPPDATA%\.cargo-packager`，同一账户里第二次原生构建会被拒绝。本切片绝不在同一账户里连续构建两版，也不复用或清理真实缓存。
- 构建 job 默认关闭。开启后也只构建，不安装、不挂载、不启动；Windows NSIS 在本 workflow 中从不执行（两版本 overlay 证据来自独立的托管 Windows 试验）。证据按 target + side 配对，单独一侧不算完成两版构建。
- workflow 只有 `workflow_dispatch`、`permissions: contents: read`、无 `secrets`、无 `environment`、无 artifact 上传、无 Release/R2/DNS。它拒绝 PR head ref 和 `pull_request` 事件。

## 本地检查（不构建、不安装、不联网）

```sh
python3 scripts/upgrade-tests/upgrade_matrix.py validate
python3 -m unittest discover -s scripts/upgrade-tests/tests -p 'test_*.py' -v
python3 scripts/upgrade-tests/upgrade_matrix.py render --local
```

准备合成基线（只写显式临时根；这不是托管证据）：

```sh
root="$(mktemp -d "${TMPDIR:-/tmp}/alloto-upgrade-v-local.XXXXXX")"
python3 scripts/upgrade-tests/upgrade_matrix.py prepare --root "$root" --local
python3 scripts/upgrade-tests/upgrade_matrix.py render --local
```

`prepare` 只写：

```text
<root>/marker.json
<root>/baseline/empty.json
<root>/baseline/existing.json
<root>/baseline/synthetic-api-key.txt       0600，值不进入证据
<root>/witness/local-manifest.json          旧/新版本、载荷名、HMAC 测试签名
<root>/witness/build-plan.json              两个版本的载荷计划，状态 planned-not-built
<root>/witness/witness.json                 各文件摘要和“未写真实配置”声明
```

## 托管运行

手动触发 `.github/workflows/desktop-upgrade.yml`：

1. `harness`（ubuntu-24.04）跑矩阵校验、离线回归和结果表渲染。
2. `prepare`（四个免费标准镜像）各准备一套合成基线，证明脚本在每个目标 OS 上能运行，并把摘要写进 job summary。
3. 只有当 `build_two_versions = true` 时，`build` 才按 `target × side` 分成 8 个独立 job（每个都在全新托管 runner 上），每个 job 只：
   - 从固定旧提交或 `HEAD` 生成源快照；
   - 只在临时副本里把版本注入为该侧的 `0.1.0` / `0.1.1`（含 `Cargo.lock` 的本地包和两个 `Packager.toml`）；
   - 调用现有打包入口生成未签名载荷；
   - 记录载荷名、字节数、SHA-256，以及 macOS app bundle 的版本见证；
   - 状态写 `built-not-installed`，只算该侧；不安装、不启动、不升级。旧/新两侧按 target + side 标注配对，单侧不是完整的两版构建。

构建需要网络拉取锁定的依赖和打包工具；不使用 secrets、生产更新源或生产凭据。`CARGO_HOME` 放在 `RUNNER_TEMP`，应用状态变量指向临时根。Windows 打包校验器会在该 job 的 runner 账户里保留 `%LOCALAPPDATA%\.cargo-packager`，所以两版必须分到两个全新 job；本 workflow 不改打包脚本、不复用也不清理该缓存。若构建失败，always-run 的 job summary 只写“未完成、不声称已构建”，不会声称构建成功。

## 结果记录

committed 的 `matrix.json` 不会被运行改写。运行结果写到单独的 evidence JSON，一次记录一项检查：

```sh
python3 scripts/upgrade-tests/upgrade_matrix.py record \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --target macos-arm64 \
  --mode manual-overlay \
  --check settings \
  --status passed \
  --run-url "https://github.com/alloto-ai/alloto-desktop/actions/runs/50809380157" \
  --source-old-ref <40-or-64-hex> \
  --source-new-ref <40-or-64-hex>

python3 scripts/upgrade-tests/upgrade_matrix.py record \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --target macos-arm64 \
  --mode manual-overlay \
  --check key \
  --status passed \
  --run-url "https://github.com/alloto-ai/alloto-desktop/actions/runs/<id>" \
  --source-old-ref <40-or-64-hex> \
  --source-new-ref <40-or-64-hex> \
  --prompt none \
  --old-item-present \
  --key-probe-signed-old \
  --key-probe-signed-new \
  --key-probe-same-item \
  --key-probe-removal-absent

python3 scripts/upgrade-tests/upgrade_matrix.py record \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --target windows-x64 \
  --mode manual-overlay \
  --check key \
  --status passed-reauth \
  --evidence-path artifacts/<evidence-dir> \
  --source-old-ref <40-or-64-hex> \
  --source-new-ref <40-or-64-hex> \
  --old-item-present \
  --prompt authorization \
  --denial-preserves-old \
  --manual-prompt

python3 scripts/upgrade-tests/upgrade_matrix.py render \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --github-summary "$GITHUB_STEP_SUMMARY"
```

`blocked`/`pending`/`failed` 必须有原因。`passed`/`passed-reauth`/`failed` 必须给 `--run-url` 或 `--evidence-path` 之一，并给出精确的 `--source-old-ref`/`--source-new-ref`；空的证据引用会被拒绝。所有 Key 通过都必须带 `--old-item-present`。macOS 的 Key `passed` 还必须带四个 `--key-probe-*` 标志（`ai.alloto.desktop.keychain-test` 的签名旧/新隔离探针、同一合成条目、删除后缺失）；macOS 不能用 `passed-reauth`，重新授权/重输/拒绝要按人工非通过记 blocked/pending。非 macOS 的 `passed-reauth` 仍必须有授权/重输 `--prompt`、`--denial-preserves-old` 和 `--manual-prompt`；带提示却没有这些证明的 Key 不能被接受，静默通过也不能带 `--manual-prompt`。`passed-reauth` 只属于 Key 检查。录完一项后整格状态由三项合并推导；撤销格只有在 #17 与逐项撤销证据齐备时才可能通过。当前主基线 #97 已开启 setup write gate，但撤销格仍保持 pending，不能记录或导入任何缺少证据的通过检查。托管 run 51223260749 的证据必须绑定已知 installer 源码 `5a3f4639…`（0.1.0→0.1.1）和 harness `bf521dfd…`；省略 harness、把 harness 当作 installer 源码或写错任一提交都会被拒绝。

## 当前计数与证据（不追加新试验）

- 16 格 × 3 项 = 48 项检查；整格通过 **2**（仅 Windows x64 / Windows ARM64 手动覆盖），`通过（需重新授权）` **0**；主基线 #97（`e1c2f25`）已验证 core 与 desktop CLI 的 `SETUP_WRITES_AVAILABLE=true`，推导为 **2 passed / 0 failed / 13 pending / 1 blocked（macos-x64 manual-overlay 的不同 exact pair）/ 0 等待 setup write gate**。
- Settings：通过 **4**。macOS ARM64 manual-overlay 来自托管 50949185554（旧 v1 preferences 的 seed SHA-256=`6803ddc754598de020e9c61d4f7f7bcc08eab1d8b8c299f2ce4cbb2f889c9018` 在 bootstrap→apply 两阶段 `file_unchanged=true`、`seed_equal_across_phases=true`，窗口 OCR `verdict=proven`、`chinese=连接你的 Alloto 账号`、`english=[]`）；这是 seeded ordinary preferences 的 no-click 读回，不是 Settings UI 编辑或点击。macOS x64 manual-overlay 来自托管 50967979897（macOS x64/Intel job 157346191811；旧 `0a8c74b` 0.1.0 → 新 `eaae0c64` 0.1.1；seed 仍为 `6803ddc754598de020e9c61d4f7f7bcc08eab1d8b8c299f2ce4cbb2f889c9018`，`file_unchanged=true`、`seed_equal_across_phases=true`；六张 PID 绑定窗口 PNG（artifact `alloto-hosted-intel-window-evidence-50967979897-1`，zip SHA-256=`22fed2661a22eb2f63fcaffa60ca126e17da1a59eb5ac2aaad6c9e2ce6ed26a2`）经用户人工目视确认全为中文）；自动 Vision OCR 对 x64 仍 `verdict=unproven`（observed=17，chinese/english 为空），本次通过依据是用户确认的人工视觉检查，不是 OCR，也不以 digest 替代 OCR。Windows x64/ARM64 manual-overlay 的 Settings 通过来自托管 51223260749（同源码 0.1.0→0.1.1，installer `5a3f4639…`，harness `bf521dfd…`）：应用实际 preferences 文件跨覆盖 SHA-256 不变；x64 截图经用户人工目视确认中文；ARM64 截图被遮挡，未直接确认 ARM64 窗口语言，用户接受注明「同源码，语言以 x64 截图为准」，未重跑；这不是 OCR 或 Settings UI 编辑，也不是对 ARM64 原始截图的直接主张。macOS ARM64 的 auto-update-restart 与 interrupted-recovery Settings 见证虽为 proven，但该两条 lane 由测试脚本/harness 替换包/恢复，不是产品自动更新或产品恢复，已回退 **pending**，仅作为同一 exact pair 的 historical supplemental evidence 保留，范围限于脚本替换/恢复。macOS x64 的 auto-update-restart 与 interrupted-recovery 两格 Settings 仍因 OCR unproven 保持 **blocked**。历史 50929679660 只见证合成设置文件字节存活，不是应用 Settings，只作旧 pair 的历史补充。历史 Tart 的 Settings（旧 `71d56f7` → 新 `0a8c74b`，`artifacts/macos-overlay-item1.rbgCHN6X`）只作非资格补充，不计入上述 4 项。
- 历史非资格补充：Tart 本地证据 `artifacts/macos-overlay-item1.rbgCHN6X`（artifact `tart-trial/guest/macos-overlay-trial/evidence.json`，harness `7bb427c…`，旧 `71d56f7` → 新 `0a8c74b`）与旧托管 run 50809380157（旧 `0a8c74b` → 新 `8a5fc78`）保留为不同提交对的补充证据，不与 50949185554 的 `0a8c74b` → `75d85af` 混用；50949185554 的 x64 manual-overlay 安装/启动见证（`0a8c74b` → `75d85af`）在 x64 行改用 50967979897 的 `0a8c74b` → `eaae0c64` 后，也只作 historical supplemental evidence 保留，不混入新 pair；Windows 50929679660（旧 `9beb297` → 新 `981822a`）同样只作历史非资格补充，不混入 51223260749 的 `5a3f4639…` 同源码 pair。
- Key：通过 **3**。macOS x64 manual-overlay 的 Key 子项来自托管 [51054669860](https://github.com/alloto-ai/alloto-desktop/actions/runs/51054669860)（Intel/x86_64 job 157651717032；旧 `0a8c74b` 0.1.0 → 新 `7c39d64` 0.1.1）：签名旧/新隔离探针使用同一标识 `ai.alloto.desktop.keychain-test` 和同一已验证 Team；旧探针写入随机合成条目（written），新探针静默读取同一合成条目（consumed）并删除，teardown 删除 run-owned scratch、signing_scratch 保持缺失，absence verified；identity/team 只记布尔，不记录身份、Team ID、secret 或 payload。该探针独立于安装方式，不替代 Settings/安装，也不外推到其他 lane；其 pair 与同格 Settings/安装的 `eaae0c64` 不同，故整格 blocked。该 run 的整体结论 failure 来自后续 archive/manual/external exit-23 步骤，不是 Key 步骤，不主张整 run 或产品通过。Windows x64/ARM64 manual-overlay 的 Key 子项来自托管 51223260749（同源码 0.1.0→0.1.1，installer `5a3f4639…`，harness `bf521dfd…`）：原生合成 Key 覆盖后读回 A，替换为 B 并读回，随后删除并确认缺失；无提示、无生产输入，**不是 UI Key 测试**，也不涉及生产凭据或真实用户数据。`#87` 合成固定夹具和 `#91` 托管烟测不是签名隔离探针证据；历史探针也不主张 macOS 或 Windows 的 Key 通过；Windows overlay 的 50929679660 与 50949185554 均未验证 Key。
- 安装/重启：通过 **4**；macOS ARM64 **1** 项来自托管 [50949185554](https://github.com/alloto-ai/alloto-desktop/actions/runs/50949185554) 的 manual-overlay lane（ARM64 job 157284063710；旧 `0a8c74b` → 新 `75d85af`；新 archive `415c043a…`、exe `643c25f7…`；DMG 同路径覆盖；仅测试签名，不主张生产更新器或 Apple 签名/公证）。macOS x64 **1** 项来自托管 [50967979897](https://github.com/alloto-ai/alloto-desktop/actions/runs/50967979897) 的 Intel manual-overlay lane（job 157346191811；旧 `0a8c74b`（0.1.0，exe `03715b73…`）→ 新 `eaae0c64`（0.1.1，exe `170de7b7…`）；新 DMG SHA-256=`a06a78e7…`；same_path=true；manual-overlay/independent、developer_id=false、signed_evidence=false，该 lane 本身仅测试签名、不主张 Apple 签名或公证；独立签名/公证结果属于 51054669860 的 `7c39d64` pair，见下面的签名/公证项）；50949185554 的 x64 manual-overlay 安装/启动（旧 `0a8c74b` → 新 `75d85af`）只作 historical supplemental evidence 保留，不混入新 pair。同 50949185554 run 的 auto-update-restart 与 interrupted-recovery 安装/重启已回退 **pending**，因为 signed archive apply / exit-23 恢复由测试脚本/harness 替换包并启动，不是产品自己的安装、重启或恢复，产品 check/download/install/restart/recovery 未验证，其启动见证只留在同一 exact pair 的 supplemental evidence 中。Windows x64 与 Windows ARM64 手动覆盖由托管 [51223260749](https://github.com/alloto-ai/alloto-desktop/actions/runs/51223260749) 记录（同源码 0.1.0→0.1.1，installer `5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408`，harness `bf521dfd1e530234437d714a2bae1ee59e3a49f8baf51c5f9366c823f74de010`；两个架构各自记录同路径安装与普通可见启动，不主张自动更新、恢复、签名或发布），合计 Windows **2** 项。历史 50929679660（旧 `9beb297` → 新 `981822a`）的 Windows 安装/启动只作旧 pair 的 historical supplemental evidence，不混入 51223260749。历史托管 50809380157（旧 `0a8c74b` → 新 `8a5fc78`）与历史 Tart 安装/启动只作非资格补充。
- 自动下载并重启：macOS ARM64/x64 的 success/archive apply lane 由测试脚本/harness 替换 app 包并启动，不是产品更新器自己的下载、安装、重启；产品 check/download/install/restart/recovery 均未验证。两架构的 Settings 与安装/重启正向子项均已回退：ARM64 Settings 与两架构 install/relaunch 为 pending，x64 Settings 保持 blocked（ARM64 Settings 保留原 digest/OCR 见证、x64 仅 digest 且 OCR unproven），相关见证只作为旧 `0a8c74b` → 新 `75d85af` 的 historical supplemental evidence，范围限于脚本替换，不参与通过判定。等 U 的真实下载/验签/激活与 J 接入。
- 手动覆盖：macOS ARM64 的 DMG 同路径覆盖与启动由托管 50949185554 记录，Settings 由 no-click seed 原 SHA-256 + 中文窗口 OCR proven 通过；macOS x64 的 DMG 同路径覆盖与启动及 Settings 由托管 50967979897 的 Intel job 157346191811 记录（旧 `0a8c74b` → 新 `eaae0c64`；六张 PID 绑定窗口 PNG 经用户人工目视确认全为中文，加 seed digest 未变；自动 OCR 仍 unproven，本次依据是人工视觉检查，不是 OCR，也不是 Settings UI 编辑）；Key 子项另由托管 51054669860 的 Intel 签名隔离探针通过（旧 `0a8c74b` → 新 `7c39d64`；独立于安装方式，旧探针写入、新探针静默读取同一合成条目并删除、缺失已验证），但 pair 与该格 Settings/安装的 `eaae0c64` 不同，整格由不同 exact pair 推导为 **blocked**，不是整格通过；Windows x64/ARM64 手动覆盖由托管 51223260749 的两个架构 job（x64 job 158218259927 / ARM64 job 158218259094）记录（同源码 0.1.0→0.1.1，installer `5a3f4639…`，harness `bf521dfd…`）：安装/启动同路径；应用实际 preferences 文件跨覆盖 SHA-256 不变；原生合成 Key 覆盖后读回 A、替换为 B 并读回、随后删除并确认缺失（无提示、无生产输入，**不是 UI Key 测试**）；x64 截图经用户人工目视确认中文；ARM64 截图被遮挡，未直接目视确认 ARM64 窗口语言，用户接受「同源码，语言以 x64 截图为准」，未重跑（不是对 ARM64 原始截图的直接主张，也不是 OCR 或 Settings UI 编辑）；两格由同一精确同源码 pair 推导为 **passed**，这是仅有的两个整格通过。旧 50929679660 的合成设置文件字节存活不是应用 Settings/Key，只作旧 pair 的历史补充。该 Windows 试用中的失败恢复是**手动还原**，属于手动 Settings 还原证据，不是自动恢复的数据保留。Windows 安装只在一次性托管 runner 的隔离账户里执行，仍不在真实在用账户上运行。
- 中断或失败恢复：macOS ARM64/x64 的 failure lane 由测试脚本/harness 替换包、注入精确 exit-23 并恢复旧 0.1.0，不是产品自己的失败恢复；产品 check/download/install/restart/recovery 均未验证。两架构的 Settings 与安装/重启正向子项均已回退：ARM64 Settings 与两架构 install/relaunch 为 pending，x64 Settings 保持 blocked；恢复前后 Settings/启动见证只作为旧 `0a8c74b` → 新 `75d85af` 的 historical supplemental evidence，范围限于脚本恢复；本地手动恢复也不能替代产品自动恢复。
- 升级后撤销旧配置：四格保持 **pending（不是 passed）**；setup write gate 已在主基线 #97（`e1c2f25`，core 与 desktop CLI 的 `SETUP_WRITES_AVAILABLE=true`）验证开启，但 #17 与各自的撤销证据仍未完成，导入 evidence 也不能凭空判通过。合成基线不代表真实 Claude Code/Codex 配置。
- 非升级旁证：Windows 同一构建的 synthetic 生命周期 50926760246/job 157208700915（安装与普通覆盖，不启动应用）只是布局/生命周期 smoke，不是跨版本升级，也不计入任何矩阵项。
- macOS 签名/公证：macOS x64 记 **passed**，`apple_signed`/`notarized` 为 true，evidence 为托管 [51054669860](https://github.com/alloto-ai/alloto-desktop/actions/runs/51054669860)（Intel job 157651717032；旧 `0a8c74b` 0.1.0 → 新 `7c39d64` 0.1.1）；两个 verify 步骤均 passed（app/DMG signature=verified、app/DMG staple=ticket_valid、app assessment=notarized_developer_id、Gatekeeper assessments_enabled）。该结论只覆盖签名/公证/Gatekeeper 验证步骤，pair 与 x64 manual-overlay 的 `eaae0c64` 安装/Settings pair 不同；同一 run 后续 archive/manual/external exit-23 步骤失败导致 job 结论 failure，不主张整 run、产品自动更新/安装/恢复或发布通过，也未上传签名产物。macOS ARM64 仍 **blocked**，`apple_signed`/`notarized` 为 false，等待 ARM64 的 macos-signing 结果；临时 #90 运行不计入（不新增矩阵格）。
- 真实客户端请求、会话可见性、钥匙串无交互读取：属于 K/J 和后续平台验收，不在本矩阵。
- 两个版本的源码行为差异：矩阵用固定旧提交和 `HEAD`；引用证据时按证据自己的精确提交记录，不把不同提交的证据拼成整格通过。
