# Alloto Desktop

English | [简体中文](README.md)

Puts your Alloto API key into Claude Code, Claude Desktop, the ChatGPT app / Codex, DeepSeek Harness and
OpenCode, so you don't edit their settings by hand. For macOS and Windows.

## Download

Get it from [alloto.ai](https://alloto.ai/desktop) or
[GitHub Releases](https://github.com/alloto-ai/alloto-desktop/releases). Don't use installers from anywhere else.

| System | Chip | File |
| --- | --- | --- |
| macOS 12 or later | Apple silicon | `Alloto-<version>-aarch64.dmg` |
| macOS 12 or later | Intel | `Alloto-<version>-x86_64.dmg` |
| Windows 10 1903 or later | x64 | `Alloto-<version>-x86_64-setup.exe` |
| Windows 10 1903 or later | ARM64 | `Alloto-<version>-aarch64-setup.exe` |

The macOS app is signed and notarized by Apple.

**The Windows installer is not code-signed yet**, so Windows may say "Windows protected your PC" the first time.
Check the file before you decide to run it:

1. In PowerShell, run `Get-FileHash <downloaded file> -Algorithm SHA256`.
2. Compare the result with this file's SHA-256 in [downloads.json](https://dl.alloto.ai/desktop/downloads.json).
3. If they match, choose **More info**, then **Run anyway**. If they don't, delete the file and download it again.

You don't need to turn off SmartScreen or Defender.

## Use

1. Open Alloto, paste your API key and press **Continue**. If you don't have a key, create one in the
   [console](https://alloto.ai/console/keys).
2. The app lists the clients on your computer. Press **Set up** next to each one you want to use with Alloto.
3. Reopen the client to start using Alloto.

To go back to your original settings, press **Undo**.

The app is in English and Chinese. It follows your system, or you can pick a language in **Settings**.

## Supported clients

| Client | How it is set up |
| --- | --- |
| Claude Code, Claude Desktop, ChatGPT app / Codex, DeepSeek Harness, OpenCode | Written for you, with Undo |
| Cursor, Cline | By hand, following the steps in the app |
| Others | Not supported yet; the app only shows whether they are installed |

Others: Kilo Code, Roo Code, Cherry Studio, OpenClaw, Hermes Agent, CodeBuddy and WorkBuddy.

Clients inside WSL are not supported yet.

## What it changes

| Client | File | Change |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | Adds the service address and your key under `env`, and turns on reading the model list from Alloto |
| Claude Desktop | `configLibrary` in its settings folder, `claude-desktop` in the Alloto folder | Adds a connection named Alloto and selects it. The key is in a small script in `claude-desktop`, and Claude gets it from there |
| ChatGPT app / Codex | `~/.codex/config.toml` | Adds a model provider named Alloto, with the service address and your key, and selects it and a model |
| DeepSeek Harness | `~/.dsh/.credentials.yaml`, `~/.dsh/profiles/web/cordis.patch.yml`, `~/.dsh/profiles/desktop/cordis.patch.yml` | Adds your key, a model provider named Alloto, and makes Alloto the default for new sessions in both the web and desktop apps |
| OpenCode | `~/.config/opencode/opencode.jsonc`, or `opencode.json` if that is the only one | Adds a model provider named Alloto, with the service address, your key and the models in your plan, and makes one of them the default |

- Every write makes a backup first. Your other settings stay as they are.
- If you change other settings or sign in again later, Undo keeps that and only takes out what Alloto wrote.
- Claude Desktop's settings folder is `~/Library/Application Support/Claude-3p` on macOS and `%LOCALAPPDATA%\Claude-3p` on
  Windows. The app works with Claude models only, so nothing is written if your plan has none.
- Claude Desktop runs that script about every two minutes. When the models in your plan change, its menu follows without a
  restart. Alloto does not have to be open, or even installed, but do not delete the `claude-desktop` folder before Undo:
  Claude could no longer get the key. Claude Code reads the current models each time you open a new window.
- After switching, Claude Desktop does not show sessions from your original account. To go on with them, import a copy in
  its Settings → Import & export. Nothing is deleted; switch back to the original login and they are still there.
- Codex in the ChatGPT app and the Codex command line share one set of settings, so both start using Alloto. Your ChatGPT
  login and chats stay as they are, and the login is never sent to Alloto.
- A Codex session keeps the service it was started with: new sessions use Alloto, old ones keep their original service.
  After Undo you can still read the sessions you had with Alloto; set Codex up again to continue them.
- To use Alloto for old sessions too, turn on "Use Alloto for old sessions too" under Codex. What you see in them stays the
  same, and Undo puts them back. Sessions that are open change after you quit the ChatGPT app. In very long sessions, the
  parts Codex compacted earlier do not carry over, so the model forgets them.
- If the Codex profile you selected sets its own model or provider, the app leaves it alone and tells you why.
- DeepSeek Harness keeps its settings in `~/.dsh`, or the folder in `DSH_HOME` when set. You do not have to restart it:
  new sessions use Alloto. Setup writes the model list as it was at that moment. New sessions use DeepSeek V4.1 Flash when
  your plan has it, otherwise the first model in the list. Pick other models in the model picker; set it up again to pick
  up models added to your plan later.
- Your original DeepSeek key and login stay as they are. You can switch back to them in the model picker at any time.
- New OpenCode sessions use Alloto by default. Old ones keep their model, and you can change it in the model menu. The list
  of models is written during setup, so set OpenCode up again when the models in your plan change. Models you chose for one
  agent and OpenCode settings in a project folder stay as they are.

The Alloto folder holds the backups and the `claude-desktop` folder above. There are keys in both, so don't share them:

- macOS: `~/Library/Application Support/Alloto/desktop`
- Windows: `%LOCALAPPDATA%\Alloto\desktop`

## Where your key is kept

- With **Remember on this computer** on, the key is kept in the macOS Keychain or Windows Credential Manager. With it
  off, the key is used only until you quit.
- On Windows, other programs running under the same Windows account may be able to read it.
- After setup, the key is also in the files listed above, in plain text. The clients need it to connect to Alloto. Only
  your account on this computer can read those files.

## Updating and uninstalling

New versions download in the background. When the bottom left says a new version is ready, click **Restart to update**.
You can also install new versions from the download links above.

Before you uninstall, undo every client you set up under **Clients**, then remove the saved key under **Connection**.
Removing the app alone does not bring back the clients' original settings.

## Feedback

Please [open an issue](https://github.com/alloto-ai/alloto-desktop/issues) if something goes wrong. Don't paste your
API key or whole settings files into it.

To work on the code, see [CONTRIBUTING.md](CONTRIBUTING.md) (in Chinese).

## License

[Apache-2.0](LICENSE). Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
