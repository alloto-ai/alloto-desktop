# 跨版本验收（V 第一切片）

本目录只做**准备和证据框架**：两个版本号不同的实际打包构建、空白与已有数据两套合成基线、本地清单与测试签名、可记录的四平台 × 四种升级方式结果表。它**不安装、不启动、不升级、不回退**任何产品包，也不读写真实客户端配置、凭据、钥匙串或生产更新源。

已安装路径的真实升级、Windows NSIS 执行、真实 Claude Code/Codex 配置与跨版本撤销都还没有可验收的产品能力。它们分别等 I、U、J 和 #17 合入；目前所有 16 个已安装升级格子都明确标为 `blocked`，不是 `passed`。合成基线、构建摘要、探针截图或 payload 摘要都不能单独判通过。

## 文件

```text
scripts/upgrade-tests/matrix.json             四平台 × 四方式的运行矩阵、旧/新版本、阻断原因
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

失败注入计划（断网、404、签名/清单被拒、包损坏、系统不兼容、进程占用、首次启动失败）也逐项标记为 `blocked`，没有用一个笼统结果代替。

## 安全边界

- 只在 `RUNNER_TEMP` 下写入；本地测试模式只允许系统临时目录，并明确输出 `LOCAL ONLY — NOT ACCEPTANCE EVIDENCE`。
- 拒绝符号链接根、文件系统根、非空根，以及 `alloto-upgrade-v-` 前缀之外的根。
- 不写 `HOME`、XDG 配置、客户端配置、凭据目录或钥匙串；没有真实 Key、真实登录文件或生产地址。
- 合成 Key 是每次随机生成的 `alloto-synthetic-not-a-key-…`，只保存在 0600 临时文件里，证据只记录 SHA-256。
- 测试签名是 HMAC-SHA256 测试见证，明确标为 `not-updater-ed25519`；不是更新器 Ed25519 签名，也不证明更新包真实性。
- 构建只调用仓库已有的 `scripts/release/package-macos.sh` / `package-windows.ps1`，不改打包脚本。源快照和版本注入只发生在临时副本里。
- 旧版与新版**分别**在独立的、全新的托管 runner 上构建（矩阵按 target + side 标注）。这是必须的：Windows 打包校验器会保留 `%LOCALAPPDATA%\.cargo-packager`，同一账户里第二次原生构建会被拒绝。本切片绝不在同一账户里连续构建两版，也不复用或清理真实缓存。
- 构建 job 默认关闭。开启后也只构建，不安装、不挂载、不启动；Windows NSIS 从不执行。证据按 target + side 配对，单独一侧不算完成两版构建。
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

committed 的 `matrix.json` 不会被运行改写。运行结果写到单独的 evidence JSON：

```sh
python3 scripts/upgrade-tests/upgrade_matrix.py record \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --target macos-arm64 \
  --mode auto-update-restart \
  --status blocked \
  --reason "U/I/J not merged"

python3 scripts/upgrade-tests/upgrade_matrix.py render \
  --evidence "$RUNNER_TEMP/evidence.json" \
  --github-summary "$GITHUB_STEP_SUMMARY"
```

`blocked`/`pending`/`failed` 必须有原因；`failed` 还要有 GitHub `--run-url`。`passed` 在本切片被**完全拒绝**：这里没有任何路径能真正安装、启动并升级产品包，所以即使给出任意 GitHub `--run-url` 和与新版匹配的 semver，也不是验收证据。录制器、矩阵/证据校验和渲染都会把它当成 `blocked`，格子保持未通过。这样合成 fixture、构建摘要或 mock 不会被记成产品通过。

## 当前未验项

- 自动下载并重启：等 U 的下载/验签/激活和 I 的替换/重启，J 接入后才有可跑路径。
- 手动覆盖：macOS 的旧/新 DMG 覆盖编排、启动版本见证和回退尚未合入；Windows NSIS 会写 HKCU/%LOCALAPPDATA% 和开始菜单，当前无法限制在隔离根内，明确不执行。
- 中断或失败恢复：等 I 的替换/回退和 U 的已验证更新交接；没有做故障注入。
- 升级后撤销旧配置：等 #17 的备份/撤销和 J 的客户端配置接入。合成基线不代表真实 Claude Code/Codex 配置。
- 真实客户端请求、会话可见性、钥匙串无交互读取：属于 K/J 和第四轮平台验收，不在本切片。
- 两个版本的源码行为差异：本切片用固定旧提交和 `HEAD`，主要证明版本注入、两个实际构建和证据链；产品升级行为要等对应能力合入后重跑。
