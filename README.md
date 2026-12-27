# Alloto 桌面端

[English](README.en.md) | 简体中文

把你的 Alloto API Key 写进 Claude Code、Claude 桌面端、ChatGPT 客户端 / Codex、DeepSeek Harness、OpenCode、Kilo Code、pi、OpenClaw、CodeBuddy、WorkBuddy、Qwen Code、Copilot CLI、Antigravity、Zed、Kimi Code、Grok Build、Hermes Agent、oh-my-pi、Goose、OpenHands、Zoo Code、Qoder、Strix、ZCode 和 Cherry Studio，不用自己改配置文件。支持 macOS 和 Windows。

## 下载

从 [alloto.ai](https://alloto.ai/zh/desktop) 或
[GitHub Releases](https://github.com/alloto-ai/alloto-desktop/releases) 下载，不要用别处转载的安装包。

| 系统 | 芯片 | 文件 |
| --- | --- | --- |
| macOS 12 及以上 | Apple 芯片 | `Alloto-<版本>-aarch64.dmg` |
| macOS 12 及以上 | Intel | `Alloto-<版本>-x86_64.dmg` |
| Windows 10 1903 及以上 | x64 | `Alloto-<版本>-x86_64-setup.exe` |
| Windows 10 1903 及以上 | ARM64 | `Alloto-<版本>-aarch64-setup.exe` |

macOS 版已签名，并通过了 Apple 公证。

**Windows 安装包还没有代码签名**，第一次运行时可能提示「Windows 已保护你的电脑」。先核对文件，
再决定要不要运行：

1. 在 PowerShell 里运行 `Get-FileHash <下载的文件> -Algorithm SHA256`。
2. 和 [downloads.json](https://dl.alloto.ai/desktop/downloads.json) 里这个文件的 SHA-256 比较。
3. 一致就点「更多信息」→「仍要运行」；不一致就删掉，重新下载。

不需要关闭 SmartScreen 或 Defender。

## 使用

1. 首次打开 Alloto，点「用浏览器登录」。浏览器会打开 Alloto 网站，登录后点「允许」，就会自动回到这里。
2. 程序会列出电脑上的软件。想让哪个用 Alloto，就点它右边的「启用」。
3. Claude 或 ChatGPT 开着时，程序会先问你，再帮你重新打开它。其他软件要自己重新打开。

下次打开时会自动连接。用浏览器登录、重新打开或粘贴密钥时，Alloto 都会检查账户。还没有套餐或余额时，购买套餐或充值后再启用。网络不通时可以重试，也可以换回原来的配置。

想换回原来的配置，点「换回原来的」。「设置」里可以一次全部换回，也可以退出登录。

不想用浏览器登录时，点「我有密钥，手动粘贴」。密钥在[我的账户](https://alloto.ai/zh/console/keys)里新建。

登录时，密钥只从 Alloto 的服务直接发给这台电脑上的程序，不经过浏览器地址。程序为此在本机临时打开一个只有这台电脑能访问的端口，登录完就关掉。

连接后，左下角会自动显示当前账户可见的订阅额度、已用比例和当地重置时间。窗口较小时，点摘要或「我的账户」旁的「额度」查看详情。用完后仍可查看，没有订阅额度时自动隐藏。

界面支持英语、简体中文、繁體中文、日本語、한국어、Español、Português (Brasil)、Deutsch 和 Français。在首屏或「设置」中点地球图标即可切换语言。默认「跟随系统」，旁边会显示实际使用的语言。所有语言包都随应用安装，可离线切换。维护译文请看[翻译指南](scripts/i18n/README.md)。

## 支持的客户端

| 客户端 | 怎么配置 |
| --- | --- |
| Claude Code、Claude 桌面端、ChatGPT 客户端 / Codex、DeepSeek Harness、OpenCode、Strix | 点一下启用，可以换回原来的 |
| Kilo Code、pi、OpenClaw、CodeBuddy、WorkBuddy（实验性） | 点一下启用，可以换回原来的 |
| Qwen Code、Copilot CLI、Antigravity（实验性）、Zed（实验性）、Kimi Code、Grok Build | 点一下启用，可以换回原来的；Zed 启用后要在 Zed 里填一次密钥 |
| Hermes Agent、oh-my-pi、Goose、ZCode | 点一下启用，可以换回原来的；ZCode 启用后在它的模型选择器里选 Alloto 的模型 |
| Cursor、Cline、OpenHands、Zoo Code、Qoder | 按程序里的步骤手动填写 |
| Cherry Studio 2.2.12 | 完全退出后点「启用」，再打开选择 Alloto 模型。可以换回原来的 |

标为实验性的客户端还在和真实客户端逐项核对，启用和换回的方式不变。真客户端核对是在 macOS 上做的，Windows 只跑过夹具测试。

### WSL2

在 Windows 上，WSL2 发行版里装的命令行客户端也会列出来，同样点一下启用、可以换回原来的：Claude Code、Codex、OpenCode、Kilo Code、OpenClaw、CodeBuddy、pi、Qwen Code、Copilot CLI、Antigravity 的 `agy`、Kimi Code、Grok Build、Hermes Agent、oh-my-pi、Goose。桌面应用、VS Code 扩展和只提供手动步骤的客户端不在范围内。

- 每个「客户端 + 发行版」单独一行，和本机那一行互不影响。
- 检测和刷新不会把停着的发行版启动起来，只显示上次看到的内容；只有你在那一行点「启用」或「换回原来的」时才会启动它。
- 配置写到发行版里的默认位置，比如 `~/.claude/settings.json`。在发行版里另外设的目录变量（如 `CODEX_HOME`）读不到，仍写默认位置。
- 启用的那一瞬间，如果发行版里有程序正在改同一个配置文件，那次改动可能会丢。启用前最好先退出客户端。
- 真客户端核对只做过 Claude Code 和 Codex，其余只跑过夹具测试。

<details>
<summary>会检测的全部客户端</summary>

<!-- clients:start -->
- Claude 桌面端
- Claude Code
- ChatGPT 客户端 / Codex
- DeepSeek Harness
- OpenCode
- Kilo Code
- Cline
- Cursor
- Cherry Studio
- OpenClaw
- Hermes Agent
- CodeBuddy
- WorkBuddy
- pi
- Qwen Code
- Copilot CLI
- Antigravity
- Zed
- Kimi Code
- Grok Build
- oh-my-pi
- Goose
- OpenHands
- Zoo Code
- Qoder
- Strix
- ZCode
<!-- clients:end -->

</details>

## 选择菜单里的模型

在「模型」页可以决定各个客户端的模型菜单里出现哪些模型。默认显示套餐里的全部模型；换成「只显示选中的」、勾好再保存，
所有用着 Alloto 的客户端会一起更新。

- 只影响菜单。没选中的模型还能用，在客户端里直接填名字就行。
- Claude Code 和 Claude 桌面端只列选中的 Claude 模型，一个 Claude 模型都没选时仍显示全部。其他客户端列出选中的全部模型，
  Codex 里也能选 GPT 以外的模型。
- 换成「只显示选中的」以后，新上架的模型不会自动出现，会在「模型」页提示。
- Claude 桌面端、Codex 等客户端要重启后才生效。
- Claude 桌面端的旧会话如果用的是没选中的模型，会换成菜单里的第一个，按钮上的名字却可能没变。在那个会话里重选一次模型就好。
- 用手动步骤配置的客户端不受影响。没在运行的 WSL2 发行版不会因为保存而启动，要在它那一行点「重试」。

## 会改哪些文件

| 客户端 | 文件 | 改动 |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | 在 `env` 里写入服务地址和 Key，并打开从 Alloto 读取模型列表的开关；只显示选中的模型时，再写一份菜单（`modelPicker`） |
| Claude 桌面端 | 配置文件夹里的 `configLibrary`，Alloto 文件夹里的 `claude-desktop` | 加一条名叫 Alloto 的连接并选中它；Key 放在 `claude-desktop` 的小脚本里，由 Claude 自己来取；只显示选中的模型时，再写上模型列表（`inferenceModels`） |
| ChatGPT 客户端 / Codex | `~/.codex/config.toml`、同一文件夹里的 `alloto-models.json` | 加一个名叫 Alloto 的模型服务并选中它，里面有服务地址和 Key；再选一个模型。`alloto-models.json` 是 Codex 的模型菜单，换回时删掉 |
| DeepSeek Harness | `~/.dsh/.credentials.yaml`、`~/.dsh/profiles/web/cordis.patch.yml`、`~/.dsh/profiles/desktop/cordis.patch.yml` | 写入 Key，加一个名叫 Alloto 的模型服务，并把新会话的默认模型设为 Alloto；网页版和桌面版都生效 |
| OpenCode | `~/.config/opencode/opencode.jsonc`（只有 `opencode.json` 时改它） | 加一个名叫 Alloto 的模型服务，里面有服务地址、Key 和套餐里的模型；再把默认模型改成 Alloto 的 |
| Kilo Code | `~/.config/kilo/kilo.jsonc`（只有 `kilo.json` 时改它）；设了 `KILO_CONFIG_DIR` 时写那里 | 加一个名叫 alloto 的模型服务，里面有服务地址、Key 和套餐里的模型；再把默认模型改成 Alloto 的 |
| pi | `~/.pi/agent/models.json`、`~/.pi/agent/settings.json`；设了 `PI_CODING_AGENT_DIR` 时用那个文件夹 | 加一个名叫 Alloto 的模型服务，里面有服务地址、Key 和套餐里的模型；默认模型改成 Alloto 的；不改 `auth.json` |
| OpenClaw | `~/.openclaw/openclaw.json`；设了 `OPENCLAW_CONFIG_PATH`、`OPENCLAW_STATE_DIR` 时跟着走 | 加一个名叫 alloto 的模型服务并设为默认；正在运行的 Gateway 会自动重读 |
| CodeBuddy | `~/.codebuddy/models.json`（设了 `CODEBUDDY_CONFIG_DIR` 时用那个文件夹）；默认模型写在 `settings.json` | 把 Alloto 的模型加进模型列表，命令行版默认用 Alloto 的模型；桌面版要在模型菜单里选 |
| WorkBuddy | 国内版 `~/.workbuddy/models.json`，国际版 `~/.workbuddy-ai/models.json`（设了 `WORKBUDDY_CONFIG_DIR` 时用那个文件夹） | 把 Alloto 的模型加进模型列表；不改默认模型，在 WorkBuddy 的模型菜单里选 Alloto 的模型 |
| Qwen Code | `~/.qwen/settings.json`；设了 `QWEN_HOME` 时用那个文件夹 | 把 Key 写进 `env.ALLOTO_API_KEY`，按协议把套餐里的模型加到 `modelProviders` 并设为默认；进程环境变量里设了 `ALLOTO_API_KEY` 时以它为准 |
| Copilot CLI | `~/.copilot/providers.json`、`~/.copilot/settings.json`；设了 `COPILOT_HOME` 时用那个文件夹，设了 `COPILOT_PROVIDERS_CONFIG` 时写那个文件 | 加 `alloto`、`alloto-gpt`、`alloto-claude` 三个服务商和套餐里的模型并设为默认；改完要重启；用 `COPILOT_PROVIDER_*` 环境变量接了别家时，写好这个文件后那些变量不再生效 |
| Antigravity | `~/.gemini/config/config.json`；装了 2.29 及更早的桌面版时也写 `~/.antigravity/settings.json` | 打开 Alloto 网关并设为默认模型，桌面版和 agy 一起切过去；开了网关不能同时使用 Google 登录；管理员下发的 `admin_settings.json` 优先，有它时不会改；设了 `AGY_LLM_GATEWAY_*` 环境变量时以它为准 |
| Zed | `~/.config/zed/settings.json`（Linux 设了 `XDG_CONFIG_HOME` 时跟着走）；Windows 是 `%APPDATA%\Zed\settings.json` | 加一个名叫 Alloto 的模型服务并设为默认；密钥不写进文件，存在系统钥匙串里，启用后要在 Zed 的 Settings（设置）→ AI → LLM Providers（模型服务商）→ Alloto 里粘贴一次；换回只改回 `settings.json`，存下的密钥要在 Zed 里自己删 |
| Kimi Code | `~/.kimi-code/config.toml`；设了 `KIMI_CODE_HOME` 时用那个文件夹 | 按协议加名叫 `alloto`、`alloto-gpt`、`alloto-claude` 的服务商和套餐里的模型并设为默认；换回时如果你自己的条目还在引用 Alloto 的服务商，会报冲突，不会改动 |
| Grok Build | `~/.grok/config.toml`；设了 `GROK_HOME` 时用那个文件夹 | 给套餐里的每个模型写一条配置并设为默认，每条都带 Key；登录 xAI 后它的活动设置可能改掉默认模型，设了 `GROK_DEFAULT_MODEL` 环境变量时以它为准；企业的 `requirements.toml` 限制了可选模型且不含 Alloto 时不会改，会报冲突 |
| Hermes Agent | `~/.hermes/config.yaml` 和同目录的 `.env`；Windows 是 `%LOCALAPPDATA%\hermes`；设了 `HERMES_HOME` 时，开头的 `~` 或 `~/`（Windows 上 `~\` 也算）、`$HOME`、`${HOME}`、`%USERPROFILE%`、`%HOME%` 只展开为当前用户的主目录，结果必须是绝对路径 | 在 `.env` 写入 `ALLOTO_API_KEY`，在 `config.yaml` 加一个名叫 alloto 的模型服务并设为默认；`model` 下原来给上一家用的 `base_url`、`api_key`、`context_length` 会先记下来再移除，换回时放回；不改 `custom_providers`，也不写 `profiles/` 里的配置档 |
| oh-my-pi | `~/.omp/agent/models.yml`、`~/.omp/agent/config.yml`（已有 `models.yaml` 时写它）；基准目录 `<base>` 是 `PI_CONFIG_DIR` 拼在主目录下（相对写法也一样；没设时是 `~/.omp`）；命名配置档由 `OMP_PROFILE`（优先于 `PI_PROFILE`）指定，写 `<base>/profiles/<名字>/agent/`，忽略 `PI_CODING_AGENT_DIR`；默认配置可用独立的绝对路径 `PI_CODING_AGENT_DIR` | 在 `models.yml` 加一个名叫 alloto 的模型服务，里面有服务地址、Key 和套餐里的模型；把 `config.yml` 的 `modelRoles.default` 改成 Alloto 的默认模型，其他角色不改 |
| Goose | `~/.config/goose/custom_providers/alloto.json`、`~/.config/goose/config.yaml`；macOS 和 Linux 设了绝对路径的 `XDG_CONFIG_HOME` 时用 `<XDG_CONFIG_HOME>/goose`；Windows 是 `%APPDATA%\Block\goose\config\`；设了 `GOOSE_PATH_ROOT` 时用 `<GOOSE_PATH_ROOT>/config`，优先于 `XDG_CONFIG_HOME` | 在 `alloto.json` 写入名叫 Alloto 的模型服务，并在 `config.yaml` 里启用它、设为默认模型（已有 `providers` 或 `active_provider` 时用新写法，否则写旧的 `GOOSE_PROVIDER`、`GOOSE_MODEL`）；设了 `GOOSE_PROVIDER` 或 `GOOSE_MODEL` 环境变量时以它为准；命令行和桌面版共用 |
| Strix | `~/.strix/cli-config.json` | 在 `env` 里写入服务地址、Key 和模型（`OPENAI_BASE_URL`、`OPENAI_API_KEY`、`STRIX_LLM`），原来那家的地址和 Key 先拿掉 |
| ZCode | `~/.zcode/v2/provider_config.json`；数据目录在 ZCode 设置里挪过（`dataBaseDir`）时跟着走 | 加一条名叫 Alloto 的服务商（`providerId` 为 `alloto`），带服务地址、Key 和套餐里的模型；不改默认模型，启用后在 ZCode 的模型选择器里选 Alloto 的模型；配置文件是严格的 JSON，其他设置和规则保持不变 |
| Cherry Studio | macOS 的 `~/Library/Application Support/CherryStudio/Data/cherrystudio.sqlite`，Windows 的 `%APPDATA%\CherryStudio\Data\cherrystudio.sqlite` | 写入 Alloto 服务商、密钥和模型，保留其他服务商和聊天记录 |

- 普通配置文件在启用前会备份。Cherry Studio 使用数据库事务，Alloto 只保存校验信息和重建旧占位符所需的标识、启用状态与时间戳，不复制数据库。
- 启用后你又改过别的设置，或者重新登录过，换回时都会保留，只取走 Alloto 写的内容。
- Claude 桌面端的配置文件夹：macOS 是 `~/Library/Application Support/Claude-3p`，Windows 是 `%LOCALAPPDATA%\Claude-3p`。
  它只能用 Claude 模型，套餐里没有 Claude 模型时不会启用。
- Claude 桌面端大约每两分钟运行一次这个小脚本。套餐里的模型变了，菜单会自己更新，不用重启。Alloto 不用开着，删掉 Alloto 也能用；
  但换回前不要删 `claude-desktop` 文件夹，否则 Claude 拿不到 Key。Claude Code 在每次新开窗口时读取最新的模型。
- Claude 桌面端切换后，看不到原来账号下的会话。要接着用，在它的 Settings → Import & export 里导入一份；
  原来的会话不会删，切回原来的登录还在。
- ChatGPT 客户端里的 Codex 和 Codex 命令行共用一份设置，会一起改用 Alloto。ChatGPT 的登录和聊天不受影响，登录信息也不会发给 Alloto。
- Codex 的会话一直用它创建时的服务：启用后新开的会话用 Alloto，旧会话仍用原来的服务。换回后，用 Alloto 聊的会话还能看，
  要接着聊得重新启用。
- 想让旧会话也用 Alloto，勾选 Codex 下面的「以前的 Codex 会话也改用 Alloto」。聊天内容不动，换回时放回原来的服务；正开着的会话等
  ChatGPT 客户端退出后再改。很长的会话里，早先被 Codex 压缩掉的部分带不过来，模型会忘记。
- 不要单独删 `alloto-models.json`：`config.toml` 指着它，文件没了 Codex 会打不开。误删时打开 Alloto，在 Codex 那一行点「启用」就能修好。
  你原来设的 `model_catalog_json` 会先换成 Alloto 的，换回时放回；启用后你又改成别的，程序就不再动它。
- Codex 选中的配置档（profile）自己指定了模型或服务时，程序不会改它，会告诉你原因。
- DeepSeek Harness 的配置默认在 `~/.dsh`；设了 `DSH_HOME` 时用那个文件夹。启用后不用重启，新会话就会用 Alloto。
  启用时会把当时的模型列表写进去，新会话默认用 DeepSeek V4.1 Flash；套餐里没有这个模型时用列表里的第一个。
  其他模型在模型选择器里选；以后套餐里新增模型，要重新启用一次。
  如果你已经为 Alloto 模型设置了图片等输入类型，启用时会按模型 ID 保留这些设置，网页版和桌面版各自保留。
- DeepSeek Harness 原来的 DeepSeek 密钥和登录不变，随时可以在模型选择器里切回去。
- OpenCode 新开的会话默认用 Alloto，旧会话仍用原来的模型，可以在模型菜单里换。模型列表是启用时写进去的，套餐里的模型变了要重新启用一次。
  你给某个 agent 单独指定的模型、项目文件夹里的 OpenCode 配置都不会改。
- Kilo Code 命令行版要重启后才生效。命令行、VS Code、JetBrains 和桌面版共用这一份配置；主目录的 `.kilo/`、`.kilocode/` 或 `KILO_CONFIG_DIR` 里已经有别的模型设置时，程序不会改，会告诉你原因。
- pi 的模型列表和默认模型都是启用时写进去的，套餐里的模型变了要重新启用一次。`auth.json` 和原来的登录不会改。
- OpenClaw 正在运行的 Gateway 会自动重读。配置文件里的注释、尾逗号和其他设置都会保留；解析不了的写法不会改。
- CodeBuddy 的模型列表改了会自动重读。文件里有注释时不会改，项目文件夹里的 `.codebuddy/models.json` 也不会动。默认模型只对命令行版有效，桌面版请在模型菜单里选 Alloto 的模型。
- WorkBuddy 的模型列表改了会自动重读。在 WorkBuddy 的模型菜单里选 Alloto 的模型；国内版和国际版装了哪个就写哪个。
- Qwen Code 要重新打开后生效。进程环境变量里设了 `ALLOTO_API_KEY` 时以它为准。模型列表和默认模型是启用时写进去的，套餐里的模型变了要重新启用一次；文件里已有顶层 `providers` 时不会改。
- Copilot CLI 改完要重启。用 `COPILOT_PROVIDER_*` 环境变量接了别家时，写好这个文件后那些变量不再生效。VS Code 里的 Copilot 不读这份文件，不会改它。
- Antigravity 启用后会打开 Alloto 网关，不能同时使用 Google 登录，桌面版和 agy 会一起切过去。管理员下发的 `admin_settings.json` 优先，有它时不会改；设了 `AGY_LLM_GATEWAY_*` 环境变量时以它为准。
- Zed 的密钥不写进配置文件，而是存在系统钥匙串里：启用后点「复制密钥」，在 Zed 的 Settings（设置）→ AI → LLM Providers（模型服务商）→ Alloto 里粘贴一次。换回只改回 `settings.json`，Zed 里存下的密钥要在 Zed 里自己删。
- Kimi Code 的配置一次写完。换回时如果配置里还有你自己的条目在引用 Alloto 的服务商，会报冲突，不会改动。
- Grok Build 给每个模型都写上 Key；登录 xAI 后，它自己的活动设置可能改掉默认模型；设了 `GROK_DEFAULT_MODEL` 环境变量时以它为准。企业的 `requirements.toml` 限制了可选模型、不含 Alloto 时报冲突，不会改动。
- Hermes Agent 只写默认配置，不改 `profiles/` 下的配置档，也不改用户已有的 `custom_providers`。`model` 下原来给上一家用的 `base_url`、`api_key`、`context_length` 换回时会放回；旧版把 `model` 写成字符串的也能恢复。`HERMES_HOME` 为空时等同没设；相对路径、带 `..` 路径段的值、开头 `~` 的其他写法，以及上面没列出或没写完整的变量都会拒绝，不会退回去写默认目录。
- oh-my-pi 的模型列表和默认模型是启用时写进去的，套餐里的模型变了要重新启用一次；`modelRoles` 里的其他角色不改，但其他角色若指向 Alloto 已不再提供的模型，启用或换回会报冲突，不会改动。
- Goose 的密钥写在 `custom_providers/alloto.json` 里，不放进系统钥匙串。`config.yaml` 里已有 `providers` 或 `active_provider` 时用新写法，两个都没有时用旧的 `GOOSE_PROVIDER`、`GOOSE_MODEL`，两种写法不混用。设了 `GOOSE_PROVIDER` 或 `GOOSE_MODEL` 环境变量时以它为准。命令行和桌面版共用这份配置。
- Strix 只能设一个模型，写的是套餐里的第一个；套餐里的模型变了要重新启用一次。终端里设了 `STRIX_LLM`、`LLM_API_KEY`、`LLM_API_BASE`、`OPENAI_API_KEY`、`OPENAI_BASE_URL`
  这类环境变量时，Strix 会改用它们，不用文件里存的连接。
- Strix 原来那家的子 Agent 模型、附加请求头和请求体，以及没有单独设地址的去重模型和审批模型，换到 Alloto 后都用不了，启用时会一起拿掉，由主模型来做，换回时放回。
  Strix 不认带注释的配置文件，这样的文件不会改。
- Cherry Studio 仅支持 2.2.12 的默认安装和数据目录。先启动一次，再从菜单或托盘完全退出。点「启用」即可配置或换 Key，重新打开后选择 Alloto 模型。更换模型列表后再点一次「启用」。
  Cherry Studio 会将 Key 明文保存在本地数据库中，同一账户的其他进程和备份程序可能读到。Alloto 不通过链接或剪贴板传递 Key。
  手动保存的已有 Key、手动修改过的 Alloto 配置和未知的数据库格式会阻止写入。只有未改动的受管配置或可识别的旧版占位符允许启用。
  换回前也要完全退出。换回会移除写入的 Key。没有引用时删除新增服务商或恢复旧占位符，有聊天或设置引用时停用服务商并保留所需模型。若恢复记录损坏、权限不安全或配置被外部修改，Alloto 会停止操作，请在 Cherry Studio 中检查密钥。换回不会吊销 Key，也不会清除已有备份。
- OpenHands Agent Canvas 的模型配置由它的后台加密保存，没有可以直接写的文件，只提供手动步骤；旧的 OpenHands 命令行版已停止维护，不做。
- Zoo Code 只提供手动步骤：密钥存在 VS Code 的加密存储里，自动导入设置的功能在 v3.104.0 已移除。Roo Code 已归档，不再列出和检测；已经装好的 Roo Code 和它的配置不会被动。
- Qoder 只提供手动步骤：要先登录 Qoder，官方只对个人版开放自带密钥（Individual plan）；官方文档要求用 `/model` 里的向导配置，不要手动改 `settings.json`。向导里的选项以你账号实际显示的为准。
- ZCode 不改默认模型，启用后在 ZCode 的模型选择器里选 Alloto 的模型。配置文件是严格的 JSON：`schemaVersion` 不是 1、字段格式不对或缺少必需的规则数组时不会改，会报冲突。
- ZCode 启用或换回时如果正在使用这个文件（`<文件>.lock` 被别的程序占着），等到超时也不会清理别人的锁，不会改动文件；请退出 ZCode 后再试。
- 装了 ZCode 但数据目录还不存在（从没打开过）时，不会替它建目录；请先打开一次 ZCode，再点启用。
- ZCode 的换回只删除和启用时完全一样的那一条。之后在 ZCode 里改过地址、密钥或请求头，或者把数据目录挪到别处的，会报冲突并保留不动，请到 ZCode 里删除 Alloto；不会跨目录换回。
- ZCode 的启用和换回已用 v4.0.0 的真实命令行在 macOS 上核对过；登录后的界面还待人工核对。

备份和上面说的 `claude-desktop` 都在 Alloto 文件夹里，里面有 Key，不要发给别人：

- macOS：`~/Library/Application Support/Alloto/desktop`
- Windows：`%LOCALAPPDATA%\Alloto\desktop`

## Key 存在哪里

- 用浏览器登录后，或手动粘贴时勾选了「在这台电脑上记住」，密钥存在 macOS 钥匙串或 Windows 凭据管理器里。不勾选就只在这次运行中使用。退出登录会删除本机保存的密钥，并请求停用浏览器登录签发的密钥。手动粘贴的密钥仍可使用。
- 重新登录后，Alloto 会等已启用的软件都切换完成，再停用上次浏览器登录签发的密钥。若软件仍在使用旧配置，请先保存工作，再重新打开它。中途关闭 Alloto 或断网，下次打开或恢复联网后会自动重试。
- 等待停用的密钥单独保存在系统凭据库中，不会用来登录。停用成功后，Alloto 会删除这条记录。你也可以在[我的密钥](https://alloto.ai/zh/console/keys)里检查密钥。
- Windows 上，用同一个 Windows 账户运行的其他程序也可能读到它。
- 启用后，Key 也会以明文出现在上面列出的文件里，客户端要靠它连接 Alloto。请妥善保护这些文件及其备份。

## 更新和卸载

程序会在后台下载新版本，左下角显示「新版本已就绪」后，点「重启以更新」。也可以从上面的下载地址手动安装。

卸载前，先在「设置」里点「退出登录」。Alloto 会先恢复软件原来的配置。恢复失败时会保留登录，点「取消」处理问题后再试。选择「仍要退出」可能让尚未恢复的软件无法连接。只删除程序不会恢复配置。

## 反馈

遇到问题请[提 issue](https://github.com/alloto-ai/alloto-desktop/issues)。不要在里面贴 API Key 或配置文件的完整内容。

想改代码，请看 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[Apache-2.0](LICENSE)。用到的第三方内容见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
