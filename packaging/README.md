# Alloto 桌面端打包原型（D3 第一切片）

本目录只做**打包**：`cargo-packager` 0.11.8 的固定配置、静态校验工具、macOS 的
DMG 与更新包 `.app.tar.gz`、Windows 的 per-user NSIS x64/ARM64 载荷，以及一个
只能手动触发、只构建不发布的托管原型 workflow。

**本切片不做**：签名与密钥生成、更新器集成、更新清单/目录生成、真实签名、真实
tag/Release、R2 上传、DNS、secret/environment 创建、付费 runner、GUI 运行时验证。
发布流程的设计见后文「未来的 tag-only 发布设计」，实现要等 updater 的 wire
contract 定稿并经过协调者复核。

> 签名格式已由独立的 updater 切片写定为**普通 Ed25519 原始 detached 字节**
> （待独立复核），不是 Minisign 信封。生产用的标准库 keygen/sign helper 会与
> 审查通过的 wire contract 一起在**另一个切片**交付。本切片不包含、也不推荐
> `cargo-packager signer` 或 Minisign 作为生产签名方案。

## 文件

```text
packaging/macos/Packager.toml             cargo-packager 0.11.8 的 macOS 配置
packaging/windows/Packager.toml           cargo-packager 0.11.8 的 Windows 配置
scripts/release/check-packaging-config.py 静态配置契约检查（不运行 cargo）
scripts/release/dry-run-packaging.sh      只打印命令和产物名，不构建、不打包
scripts/release/package-macos.sh          macOS 实际构建、DMG、暂存 .app.tar.gz
scripts/release/package-windows.ps1       Windows 实际构建、per-user NSIS
scripts/release/tests/                    以上工具的静态/离线测试
.github/workflows/desktop-packaging-prototype.yml  手动、免费 runner、只构建不发布
```

## 固定版本与产物名

- 打包工具：`cargo-packager` **0.11.8**（`cargo install cargo-packager --version 0.11.8 --locked`）。
  脚本要求 `cargo packager --version` 成功且版本**恰好**是 `0.11.8`，不接受
  `0.11.8-rc/beta/alpha`。配置按 0.11.8 的 camelCase schema 写；静态检查会拒绝未知键。
- 两个配置都显式写 `name = "alloto-desktop"`，静态检查会核对。
- 应用版本：当前配置固定为 `0.1.0`，必须与根 `Cargo.toml` 的
  `[workspace.package].version` 一致。未来发布工具会在不提交的临时副本里注入 tag
  版本；本切片不实现该注入。
- macOS（Apple 芯片或 Intel 原生构建，**未签名**）：
  - `target/packager/macos/Alloto.app`
  - `target/packager/macos/Alloto_<version>_aarch64.dmg`（Apple 芯片）
  - `target/packager/macos/Alloto_<version>_x64.dmg`（Intel）
  - `target/packager/macos/Alloto.app.tar.gz`（更新包载荷，本切片只暂存，不签名）
- Windows（原生 x64 或 ARM64 构建，**未签名**）：
  - `target/packager/windows/alloto-desktop_<version>_x64-setup.exe`
  - `target/packager/windows/alloto-desktop_<version>_arm64-setup.exe`
  - `installMode = "currentUser"`：per-user 安装，不要求管理员权限。

macOS 的 `minimumSystemVersion` 固定为 `12.0`，与 D0 的编译最低系统一致。Windows
安装器本身不改变 D0 已验证的 Windows 10 清单。

## 本地静态检查（不构建、不联网、不读密钥）

```sh
python3 scripts/release/check-packaging-config.py
bash scripts/release/dry-run-packaging.sh
```

预期：第一条输出 `PASS  packaging configs are safe for cargo-packager 0.11.8 ...`；
第二条打印所有计划命令后输出 `ok    dry run complete; nothing was built...`。
`--require-tool` 要求成功执行且版本恰好是 `0.11.8`（拒绝 rc/beta/alpha），
`--require-binary` 要求 release 二进制存在。两者都不会触发构建、签名或上传。
静态检查同时拒绝：嵌套表里 schema 合法但本原型不需要的键、`targetTriple`、绝对或
逃出 `target/` 的路径、缺少显式 `name`、以及看起来像密钥的值。

离线测试：

```sh
python3 -m unittest discover -s scripts/release/tests -p 'test_*.py'
bash scripts/release/tests/test_dry_run.sh
```

测试只做静态/假工具验证，不生成密钥，不访问网络。

## 本地实际打包

macOS（需要 Xcode 命令行工具，未签名）：

```sh
cargo install cargo-packager --version 0.11.8 --locked   # 只需一次
bash scripts/release/package-macos.sh
# 或者 --skip-build / --dry-run
```

Windows（PowerShell 7 + Python 3.11+，未签名）：

```powershell
cargo install cargo-packager --version 0.11.8 --locked
pwsh -NoProfile -File scripts/release/package-windows.ps1
# 或者 -SkipBuild / -DryRun
```

两个脚本在打包前都会：

- 运行同一个 `scripts/release/check-packaging-config.py`（Windows 由 PowerShell 调用
  `python`，需要 3.11+ 的 `tomllib`）；
- 拒绝任何继承来的 `CARGO_PACKAGER_SIGN_PRIVATE_KEY` /
  `CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD`（0.11.8 会把它们当成签名配置），也拒绝
  `CARGO_BUILD_TARGET`；
- 把 `CARGO_TARGET_DIR` 固定到仓库的 `target/`，保证配置里的 `binariesDir`/`outDir`
  与实际产物一致；
- 先用 D0 的 `scripts/check-macos-minimum.sh` 或
  `scripts/check-windows-manifest.ps1` 检查**实际 release 二进制**；
- 先清空 `target/packager/<os>/`，打包后要求 `.app`、DMG、`.app.tar.gz`（或 NSIS
  setup.exe）全部存在；缺少 DMG/安装包直接失败，不接受静默省略；
- 打包后若出现任何 `.sig` 文件直接失败，证明没有意外签名。

两个脚本都只写入 `target/packager/<os>/`，打印 SHA-256，**不读密钥、不签名、不上传、
不创建 Release**。macOS 脚本用标准 `tar` 把 `Alloto.app` 暂存为 `Alloto.app.tar.gz`，
作为未来更新器签名的唯一载荷；签名 helper 由独立切片提供。

## 签名与密钥（不在本切片）

- 不在本仓库生成、读取、打印或提交任何生产密钥。
- 不提供 Minisign 兼容层；上游 0.11.8 的 `signer` 输出**不是**生产 handoff。
- 生产 helper 将使用标准库实现普通 Ed25519 原始 detached 签名，并以独立 updater
  切片审查通过的 `crates/alloto-updater/WIRE_FORMAT.md` 为准（待独立复核）。
  secret 名称、签名覆盖范围、清单字段都由那个切片定义。
- 在那之前，`Alloto.app.tar.gz` 和 NSIS 安装包只有未签名的字节，不能用于真实发布。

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
Windows job 用 `actions/setup-python` 装 Python 3.12，运行与 macOS
完全相同的静态检查；产物只留在 runner 上，summary 只写说明。
这是原型验证；真正发版 workflow 必须是 tag-only，且在本切片里**不创建**。
本切片没有手动触发过它；首次手动运行若在某个 ARM/Intel 镜像上暴露工具链差异，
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

## 不做代码签名时的首次打开

第一版不买证书。文档要写清（README 正文落地时同步）：

- macOS：应用未签名/未公证，首次可能被 Gatekeeper 拦。可在 Finder 里右键
  「打开」→「打开」，或到「系统设置 → 隐私与安全性」点「仍要打开」。不建议全局
  关闭 Gatekeeper；不要建议 `spctl --master-disable`。
- Windows：SmartScreen 可能提示「Windows 已保护你的电脑」。点「更多信息」→
  「仍要运行」。不建议关闭 Defender/SmartScreen。
- 不签名安装包不等于不校验更新；更新包仍需按最终 wire contract 校验 Ed25519 签名。

## 已知限制

- 只有打包配置和工具，没有 updater 集成；`.app.tar.gz` 目前只是按正确格式暂存，
  尚未被任何程序消费。若最终 wire contract 要求由更新器工具链自己生成 tar.gz，
  这个暂存步骤会替换；当前只保证 `.app` 目录内容与命名。
- 未配置图标、资源、文件关联、深链、hook；静态检查会拒绝这些键，避免原型悄悄
  执行命令或引用不存在的文件。
- 代码签名、公证、Windows 安装包签名都未实现。
- 不含任何 Zed GPL 代码；`cargo-packager` 以工具方式使用（MIT/Apache-2.0）。
