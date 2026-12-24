# Alloto Desktop

English | [简体中文](README.md)

Puts your Alloto API key into Claude Code, Claude Desktop and the ChatGPT app / Codex, so you don't edit their settings by
hand. For macOS and Windows.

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
2. The app finds the clients on your computer and selects them. Check the list, then press **Set up**.
3. Reopen the client to start using Alloto.

To go back to your original settings, press **Undo**.

The app is in English and Chinese. It follows your system, or you can pick a language in **Settings**.

## Supported clients

| Client | How it is set up |
| --- | --- |
| Claude Code, Claude Desktop, ChatGPT app / Codex | Written for you, with Undo |
| Cursor, Cline | By hand, following the steps in the app |
| Others | Not supported yet; the app only shows whether they are installed |

Others: OpenCode, Kilo Code, Roo Code, Cherry Studio, OpenClaw, Hermes Agent, CodeBuddy and WorkBuddy.

Clients inside WSL are not supported yet.

## What it changes

| Client | File | Change |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | Adds the service address and your key under `env` |
| Claude Desktop | `configLibrary` in its settings folder | Adds a connection named Alloto, with the service address and your key, and selects it |
| ChatGPT app / Codex | `~/.codex/config.toml` | Adds a model provider named Alloto, with the service address and your key, and selects it and a model |

- Every write makes a backup first. Your other settings stay as they are.
- If you change other settings or sign in again later, Undo keeps that and only takes out what Alloto wrote.
- Claude Desktop's settings folder is `~/Library/Application Support/Claude-3p` on macOS and `%LOCALAPPDATA%\Claude-3p` on
  Windows. The app works with Claude models only, so nothing is written if your plan has none.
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

Backups are kept here. They may contain your original key, so don't share them:

- macOS: `~/Library/Application Support/Alloto/desktop`
- Windows: `%LOCALAPPDATA%\Alloto\desktop`

## Where your key is kept

- With **Remember on this computer** on, the key is kept in the macOS Keychain or Windows Credential Manager. With it
  off, the key is used only until you quit.
- On Windows, other programs running under the same Windows account may be able to read it.
- After setup, the key is also in the client files listed above, in plain text. The clients need it to connect to
  Alloto. Claude Desktop encrypts its copy the next time it starts.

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
