# Alloto 桌面端

[English](README.en.md) | 简体中文

把你的 Alloto API Key 写进 Claude Code、Claude 桌面端、ChatGPT 客户端 / Codex、DeepSeek Harness 和 OpenCode，不用自己改配置文件。支持 macOS 和 Windows。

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

1. 打开 Alloto，粘贴 API Key，点「继续」。还没有 Key 的话，去[控制台](https://alloto.ai/zh/console/keys)新建一个。
2. 程序会列出电脑上的客户端。想让哪个用 Alloto，就点它右边的「替换」。
3. 重新打开客户端，就会用上 Alloto。桌面端要完全退出再打开。

想换回原来的配置，点「撤销」。

界面有中文和英文，默认跟随系统，也可以在「设置」里固定一种。

## 支持的客户端

| 客户端 | 怎么配置 |
| --- | --- |
| Claude Code、Claude 桌面端、ChatGPT 客户端 / Codex、DeepSeek Harness、OpenCode | 点一下替换，可以撤销 |
| Cursor、Cline | 按程序里的步骤手动填写 |
| 其他 | 暂不支持，只显示有没有安装 |

暂不支持 WSL 里的客户端。

<details>
<summary>会检测的全部客户端</summary>

<!-- clients:start -->
- Claude Code
- Claude 桌面端
- ChatGPT 客户端 / Codex
- DeepSeek Harness
- OpenCode
- Kilo Code
- Cline
- Roo Code
- Cursor
- Cherry Studio
- OpenClaw
- Hermes Agent
- CodeBuddy
- WorkBuddy
<!-- clients:end -->

</details>

## 会改哪些文件

| 客户端 | 文件 | 改动 |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | 在 `env` 里写入服务地址和 Key，并打开从 Alloto 读取模型列表的开关 |
| Claude 桌面端 | 配置文件夹里的 `configLibrary`，Alloto 文件夹里的 `claude-desktop` | 加一条名叫 Alloto 的连接并选中它；Key 放在 `claude-desktop` 的小脚本里，由 Claude 自己来取 |
| ChatGPT 客户端 / Codex | `~/.codex/config.toml` | 加一个名叫 Alloto 的模型服务并选中它，里面有服务地址和 Key；再选一个模型 |
| DeepSeek Harness | `~/.dsh/.credentials.yaml`、`~/.dsh/profiles/web/cordis.patch.yml`、`~/.dsh/profiles/desktop/cordis.patch.yml` | 写入 Key，加一个名叫 Alloto 的模型服务，并把新会话的默认模型设为 Alloto；网页版和桌面版都生效 |
| OpenCode | `~/.config/opencode/opencode.jsonc`（只有 `opencode.json` 时改它） | 加一个名叫 Alloto 的模型服务，里面有服务地址、Key 和套餐里的模型；再把默认模型改成 Alloto 的 |

- 每次替换前都会先备份，其他设置保持不变。
- 替换后你又改过别的设置，或者重新登录过，撤销时都会保留，只取走 Alloto 写的内容。
- Claude 桌面端的配置文件夹：macOS 是 `~/Library/Application Support/Claude-3p`，Windows 是 `%LOCALAPPDATA%\Claude-3p`。
  它只能用 Claude 模型，套餐里没有 Claude 模型时不会替换。
- Claude 桌面端大约每两分钟运行一次这个小脚本。套餐里的模型变了，菜单会自己更新，不用重启。Alloto 不用开着，删掉 Alloto 也能用；
  但撤销前不要删 `claude-desktop` 文件夹，否则 Claude 拿不到 Key。Claude Code 在每次新开窗口时读取最新的模型。
- Claude 桌面端切换后，看不到原来账号下的会话。要接着用，在它的 Settings → Import & export 里导入一份；
  原来的会话不会删，切回原来的登录还在。
- ChatGPT 客户端里的 Codex 和 Codex 命令行共用一份设置，会一起改用 Alloto。ChatGPT 的登录和聊天不受影响，登录信息也不会发给 Alloto。
- Codex 的会话一直用它创建时的服务：替换后新开的会话用 Alloto，旧会话仍用原来的服务。撤销后，用 Alloto 聊的会话还能看，
  要接着聊得重新替换。
- 想让旧会话也用 Alloto，勾选 Codex 下面的「旧会话也改用 Alloto」。聊天内容不动，撤销时放回原来的服务；正开着的会话等
  ChatGPT 客户端退出后再改。很长的会话里，早先被 Codex 压缩掉的部分带不过来，模型会忘记。
- Codex 选中的配置档（profile）自己指定了模型或服务时，程序不会改它，会告诉你原因。
- DeepSeek Harness 的配置默认在 `~/.dsh`；设了 `DSH_HOME` 时用那个文件夹。替换后不用重启，新会话就会用 Alloto。
  替换时会把当时的模型列表写进去，新会话默认用 DeepSeek V4.1 Flash；套餐里没有这个模型时用列表里的第一个。
  其他模型在模型选择器里选；以后套餐里新增模型，要重新替换一次。
- DeepSeek Harness 原来的 DeepSeek 密钥和登录不变，随时可以在模型选择器里切回去。
- OpenCode 新开的会话默认用 Alloto，旧会话仍用原来的模型，可以在模型菜单里换。模型列表是替换时写进去的，套餐里的模型变了要重新替换一次。
  你给某个 agent 单独指定的模型、项目文件夹里的 OpenCode 配置都不会改。

备份和上面说的 `claude-desktop` 都在 Alloto 文件夹里，里面有 Key，不要发给别人：

- macOS：`~/Library/Application Support/Alloto/desktop`
- Windows：`%LOCALAPPDATA%\Alloto\desktop`

## Key 存在哪里

- 勾选「在这台电脑上记住」时，Key 存在 macOS 钥匙串或 Windows 凭据管理器里。不勾选就只在这次运行中使用。
- Windows 上，用同一个 Windows 账户运行的其他程序也可能读到它。
- 替换后，Key 也会以明文出现在上面列出的文件里，客户端要靠它连接 Alloto。这些文件只有你的系统账户能读。

## 更新和卸载

程序会在后台下载新版本，左下角显示「新版本已就绪」后，点「重启以更新」。也可以从上面的下载地址手动安装。

卸载前，先在「客户端」里把替换过的都撤销，再在「连接」里删除保存的 Key。只删除程序，不会换回客户端原来的配置。

## 反馈

遇到问题请[提 issue](https://github.com/alloto-ai/alloto-desktop/issues)。不要在里面贴 API Key 或配置文件的完整内容。

想改代码，请看 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[Apache-2.0](LICENSE)。用到的第三方内容见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
