# Alloto Desktop

English | [简体中文](README.md)

Puts your Alloto API key into Claude Code, Claude Desktop, the ChatGPT app / Codex, DeepSeek Harness,
OpenCode, Kilo Code, pi, OpenClaw, CodeBuddy, WorkBuddy, Qwen Code, Copilot CLI, Antigravity, Zed, Kimi Code, Grok Build,
Hermes Agent, oh-my-pi, Goose, OpenHands, Zoo Code, Qoder, Strix, ZCode and Cherry Studio, so you don't edit their settings by hand. For macOS and Windows.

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

1. The first time you open Alloto, press **Sign in with your browser**. Your browser opens the Alloto website. Sign in
   there, choose **Allow**, and you are back in the app.
2. The app lists the programs on your computer. Press **Turn on** next to each one you want to use with Alloto.
3. If Claude or ChatGPT is open, the app asks you first and then reopens it for you. Reopen other programs yourself.

The next time you open Alloto, it connects by itself. Alloto checks your account when you sign in, reopen the app or
paste a key. If you have no plan or balance, buy a plan or add funds before turning a program on. If the check fails,
you can retry or switch your programs back to their original settings.

After connecting, the sidebar shows your account’s subscription usage and local reset times.
In short windows, select the summary or **Quota** next to **My account** for details. Exhausted
windows stay visible. The section disappears when there is no visible subscription quota.

To go back to your original settings, press **Switch back**. In **Settings** you can switch everything back at once, and
sign out.

You can also paste a key instead of using the browser. Create one in [your account](https://alloto.ai/console/keys).

When you sign in, the key goes straight from the Alloto service to the app on this computer, never through an address
in the browser. For this, the app opens a port that only this computer can reach, and closes it when you are done.

Select the globe on the connection screen or in **Settings** to change languages.
The default **System** option shows which language it will use. You can select English,
Simplified or Traditional Chinese, Japanese, Korean, Spanish, Brazilian Portuguese, German
or French. All nine language packs work offline. See the [translation guide](scripts/i18n/README.md)
to contribute translations.

## Supported clients

| Client | How it is set up |
| --- | --- |
| Claude Code, Claude Desktop, ChatGPT app / Codex, DeepSeek Harness, OpenCode, Strix | One press to turn on, one to switch back |
| Kilo Code, pi, OpenClaw, CodeBuddy, WorkBuddy (experimental) | One press to turn on, one to switch back |
| Qwen Code, Copilot CLI, Antigravity (experimental), Zed (experimental), Kimi Code, Grok Build | One press to turn on, one to switch back; after Zed is set up, paste your key once inside Zed |
| Hermes Agent, oh-my-pi, Goose, ZCode | One press to turn on, one to switch back; after ZCode is set up, pick an Alloto model in its model picker |
| Cursor, Cline, OpenHands, Zoo Code, Qoder | By hand, following the steps in the app |
| Cherry Studio 2.2.12 | Quit completely, press **Turn on**, then reopen and select an Alloto model. Can be switched back. |

Clients marked experimental are still being checked against the real apps. Turning on and switching back work the same way. Real-client checks were done on macOS; Windows only ran fixture tests.

### WSL2

On Windows, command-line clients installed inside WSL2 distributions are listed too, and are turned on and switched back in the same way: Claude Code, Codex, OpenCode, Kilo Code, OpenClaw, CodeBuddy, pi, Qwen Code, Copilot CLI, Antigravity's `agy`, Kimi Code, Grok Build, Hermes Agent, oh-my-pi and Goose. Desktop apps, VS Code extensions and clients with manual steps are not covered.

- Each client in each distribution has its own row, separate from the one on Windows itself.
- Checking and refreshing never start a stopped distribution; its rows show what was last seen. It is started only when you press **Turn on** or **Switch back** on its row.
- Settings go to the default place inside the distribution, such as `~/.claude/settings.json`. Folder variables set inside it, such as `CODEX_HOME`, can't be read, so the default place is still used.
- If a program inside the distribution is changing the same settings file at the very moment of setup, that change can be lost. Quit the client first to be safe.
- Real-client checks covered Claude Code and Codex only; the others ran fixture tests.

## Choose the models in your menus

The **Models** page decides which models appear in the model menu of each client. Every model in your plan is shown by
default. Switch to **Only selected**, tick the ones you want and save: every client that uses Alloto is updated.

- This changes menus only. A model you leave out still works when you type its name in the client.
- Claude Code and Claude Desktop list the Claude models you selected, or all of them when you selected none. Other clients
  list everything you selected, so Codex can offer models other than GPT.
- With **Only selected**, new models do not appear by themselves. The Models page tells you about them.
- Claude Desktop, Codex and most other clients have to be restarted to apply it.
- An earlier Claude Desktop session that used a model you left out switches to the first one in its menu, and may still
  show another name. Pick a model again in that session.
- Clients you set up by hand are not affected. Saving never starts a stopped WSL2 distribution; press **Retry** on its row.

## What it changes

| Client | File | Change |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | Adds the service address and your key under `env`, and turns on reading the model list from Alloto. With only selected models shown, also writes a menu (`modelPicker`) |
| Claude Desktop | `configLibrary` in its settings folder, `claude-desktop` in the Alloto folder | Adds a connection named Alloto and selects it. The key is in a small script in `claude-desktop`, and Claude gets it from there. With only selected models shown, also writes the model list (`inferenceModels`) |
| ChatGPT app / Codex | `~/.codex/config.toml`, and `alloto-models.json` in the same folder | Adds a model provider named Alloto, with the service address and your key, and selects it and a model. `alloto-models.json` is the model menu of Codex; switching back deletes it |
| DeepSeek Harness | `~/.dsh/.credentials.yaml`, `~/.dsh/profiles/web/cordis.patch.yml`, `~/.dsh/profiles/desktop/cordis.patch.yml` | Adds your key, a model provider named Alloto, and makes Alloto the default for new sessions in both the web and desktop apps |
| OpenCode | `~/.config/opencode/opencode.jsonc`, or `opencode.json` if that is the only one | Adds a model provider named Alloto, with the service address, your key and the models in your plan, and makes one of them the default |
| Kilo Code | `~/.config/kilo/kilo.jsonc`, or `kilo.json` if that is the only one; `KILO_CONFIG_DIR` when set | Adds a model provider named alloto, with the service address, your key and the models in your plan, and makes one of them the default |
| pi | `~/.pi/agent/models.json` and `~/.pi/agent/settings.json`; the folder in `PI_CODING_AGENT_DIR` when set | Adds a model provider named Alloto with the service address, your key and the models in your plan, and makes one of them the default. `auth.json` is left alone |
| OpenClaw | `~/.openclaw/openclaw.json`; follows `OPENCLAW_CONFIG_PATH` and `OPENCLAW_STATE_DIR` when set | Adds a model provider named alloto and makes it the default. A running Gateway reloads it automatically |
| CodeBuddy | `~/.codebuddy/models.json`, or the folder in `CODEBUDDY_CONFIG_DIR`; the default model goes in `settings.json` | Adds Alloto's models to the list and makes one the default for the command line; in the desktop app, pick an Alloto model in its model menu |
| WorkBuddy | `~/.workbuddy/models.json` for the China edition or `~/.workbuddy-ai/models.json` for the global edition; the folder in `WORKBUDDY_CONFIG_DIR` when set | Adds Alloto's models to the list. The default model is not changed: pick an Alloto model in WorkBuddy's model menu |
| Qwen Code | `~/.qwen/settings.json`; the folder in `QWEN_HOME` when set | Stores your key in `env.ALLOTO_API_KEY`, adds Alloto's models under `modelProviders` by protocol and makes one the default. If `ALLOTO_API_KEY` is set in your environment, it takes precedence |
| Copilot CLI | `~/.copilot/providers.json` and `~/.copilot/settings.json`; the folder in `COPILOT_HOME` when set, and `COPILOT_PROVIDERS_CONFIG` when set names the providers file | Adds providers named `alloto`, `alloto-gpt` and `alloto-claude`, adds the models in your plan and makes one the default. Restart to apply it. If you use `COPILOT_PROVIDER_*` environment variables for another provider, they stop taking effect once this file is set up |
| Antigravity | `~/.gemini/config/config.json`, and `~/.antigravity/settings.json` as well when desktop 2.29 or earlier is installed | Turns on Alloto's gateway and sets the default model; the desktop app and agy switch together. You cannot use Google sign-in at the same time. An administrator's `admin_settings.json` takes precedence, and the app leaves everything alone when it is present; `AGY_LLM_GATEWAY_*` environment variables take precedence when set |
| Zed | `~/.config/zed/settings.json` (follows `XDG_CONFIG_HOME` on Linux); `%APPDATA%\Zed\settings.json` on Windows | Adds a model provider named Alloto and makes it the default. The key is not written to the file: Zed keeps it in the system keychain, and after setup you paste it once in Zed's Settings → AI → LLM Providers → Alloto. Switching back restores `settings.json` only; delete the stored key in Zed yourself |
| Kimi Code | `~/.kimi-code/config.toml`; the folder in `KIMI_CODE_HOME` when set | Adds providers named `alloto`, `alloto-gpt` and `alloto-claude` by protocol, adds the models in your plan and makes one the default. Switching back reports a conflict and changes nothing if your own entries still refer to Alloto's providers |
| Grok Build | `~/.grok/config.toml`; the folder in `GROK_HOME` when set | Adds an entry for every model in your plan, each with your key, and makes one the default. After you sign in to xAI, its own campaigns may change the default model; `GROK_DEFAULT_MODEL` takes precedence when set. An organization's `requirements.toml` that restricts the available models and leaves Alloto out causes a conflict and nothing is changed |
| Hermes Agent | `~/.hermes/config.yaml` and `.env` beside it; `%LOCALAPPDATA%\hermes` on Windows; `HERMES_HOME` when set: a leading `~` or `~/` (`~\` on Windows), `$HOME`, `${HOME}`, `%USERPROFILE%` or `%HOME%` expand to your current home folder only, and the result must be an absolute path | Writes `ALLOTO_API_KEY` in `.env`, adds a model provider named alloto in `config.yaml` and makes one model the default. Any `base_url`, `api_key` or `context_length` under `model` left for the previous provider is saved and removed, then put back when you switch back. `custom_providers` and profiles under `profiles/` are left alone |
| oh-my-pi | `~/.omp/agent/models.yml` and `~/.omp/agent/config.yml` (`models.yaml` when it already exists); the base folder `<base>` is `PI_CONFIG_DIR` joined under your home (relative spellings too; `~/.omp` when unset); a named profile is set by `OMP_PROFILE` (which wins over `PI_PROFILE`) and writes to `<base>/profiles/<name>/agent/`, ignoring `PI_CODING_AGENT_DIR`; the default profile can use an independent absolute `PI_CODING_AGENT_DIR` | Adds a model provider named alloto in `models.yml` with the service address, your key and the models in your plan; sets `modelRoles.default` in `config.yml` to Alloto's default model and leaves other roles alone |
| Goose | `~/.config/goose/custom_providers/alloto.json` and `~/.config/goose/config.yaml`; `<XDG_CONFIG_HOME>/goose` on macOS and Linux when `XDG_CONFIG_HOME` is set to an absolute path; `%APPDATA%\Block\goose\config\` on Windows; `<GOOSE_PATH_ROOT>/config` when `GOOSE_PATH_ROOT` is set, taking priority over `XDG_CONFIG_HOME` | Writes a model provider named Alloto in `alloto.json`, and enables it and makes one model the default in `config.yaml` (uses the new layout when `providers` or `active_provider` is already present, otherwise the older `GOOSE_PROVIDER` and `GOOSE_MODEL` keys). If `GOOSE_PROVIDER` or `GOOSE_MODEL` is set in your environment, it takes precedence. The command line and desktop app share this configuration |
| Strix | `~/.strix/cli-config.json` | Writes the service address, your key and a model (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `STRIX_LLM`) under `env`, and takes out the address and key of the previous provider |
| ZCode | `~/.zcode/v2/provider_config.json`; when the data folder was moved in ZCode's settings (`dataBaseDir`), the moved location is used | Adds a provider named Alloto (`providerId` is `alloto`) with the service address, your key and the models in your plan. The default model is not changed: after setup, pick an Alloto model in ZCode's model picker. The file is strict JSON, and other settings and rules stay as they are |
| Cherry Studio | `~/Library/Application Support/CherryStudio/Data/cherrystudio.sqlite` on macOS or `%APPDATA%\CherryStudio\Data\cherrystudio.sqlite` on Windows | Sets up the Alloto provider, key and models. Keeps other providers and chats. |

- Alloto backs up regular settings files before changing them. For Cherry Studio it uses a database transaction and
  saves only verification data and the ID, enabled flag and timestamp needed to restore a recognized legacy
  placeholder. It never copies the chat database.
- If you change other settings or sign in again later, switching back keeps that and only takes out what Alloto wrote.
- Claude Desktop's settings folder is `~/Library/Application Support/Claude-3p` on macOS and `%LOCALAPPDATA%\Claude-3p` on
  Windows. The app works with Claude models only, so nothing is written if your plan has none.
- Claude Desktop runs that script about every two minutes. When the models in your plan change, its menu follows without a
  restart. Alloto does not have to be open, or even installed, but do not delete the `claude-desktop` folder before you switch back:
  Claude could no longer get the key. Claude Code reads the current models each time you open a new window.
- After switching, Claude Desktop does not show sessions from your original account. To go on with them, import a copy in
  its Settings → Import & export. Nothing is deleted; switch back to the original login and they are still there.
- Codex in the ChatGPT app and the Codex command line share one set of settings, so both start using Alloto. Your ChatGPT
  login and chats stay as they are, and the login is never sent to Alloto.
- A Codex session keeps the service it was started with: new sessions use Alloto, old ones keep their original service.
  After switching back you can still read the sessions you had with Alloto; set Codex up again to continue them.
- To use Alloto for old sessions too, turn on "Use Alloto for earlier Codex sessions too" under Codex. What you see in them stays the
  same, and switching back puts them back. Sessions that are open change after you quit the ChatGPT app. In very long sessions, the
  parts Codex compacted earlier do not carry over, so the model forgets them.
- Do not delete `alloto-models.json` by itself: `config.toml` points at it, and Codex does not start without it. If that
  happens, open Alloto and press **Turn on** next to Codex. A `model_catalog_json` of your own is put back when you switch back, and one
  you set after setup is left alone.
- If the Codex profile you selected sets its own model or provider, the app leaves it alone and tells you why.
- DeepSeek Harness keeps its settings in `~/.dsh`, or the folder in `DSH_HOME` when set. You do not have to restart it:
  new sessions use Alloto. Setup writes the model list as it was at that moment. New sessions use DeepSeek V4.1 Flash when
  your plan has it, otherwise the first model in the list. Pick other models in the model picker; set it up again to pick
  up models added to your plan later. If you've already set input types such as images for an Alloto model,
  setup keeps them for matching model IDs in each web and desktop profile separately.
- Your original DeepSeek key and login stay as they are. You can switch back to them in the model picker at any time.
- New OpenCode sessions use Alloto by default. Old ones keep their model, and you can change it in the model menu. The list
  of models is written during setup, so set OpenCode up again when the models in your plan change. Models you chose for one
  agent and OpenCode settings in a project folder stay as they are.
- Restart the Kilo Code command line to apply it. The command line, VS Code, JetBrains and the desktop app share this
  file. If `.kilo/`, `.kilocode/` or `KILO_CONFIG_DIR` in your home folder already sets a model, the app leaves
  everything alone and tells you why.
- pi reads the model list and default model written at setup, so set pi up again when the models in your plan change.
  `auth.json` and your existing logins stay as they are.
- A running OpenClaw Gateway reloads the change automatically. Comments, trailing commas and your other settings stay as
  they are; a file this version cannot parse is left alone.
- CodeBuddy reloads its model list after the change. A file with comments is left alone, and so is `.codebuddy/models.json`
  in a project folder. The default model applies to the command line only; in the desktop app, pick an Alloto model in
  its model menu.
- WorkBuddy reloads its model list after the change. Pick an Alloto model in WorkBuddy's model menu; the China or global
  edition it finds is the one it writes.
- Reopen Qwen Code to apply it. If `ALLOTO_API_KEY` is set in your environment, it takes precedence. The model list and
  default model are written during setup, so set it up again when the models in your plan change; a file with a
  top-level `providers` entry is left alone.
- Restart Copilot CLI to apply it. If you use `COPILOT_PROVIDER_*` environment variables for another provider, they stop
  taking effect once this file is set up. Copilot in VS Code does not read this file and is left alone.
- Antigravity turns on Alloto's gateway, so you cannot use Google sign-in at the same time, and the desktop app and agy
  switch to Alloto together. An administrator's `admin_settings.json` takes precedence, and the app leaves everything
  alone when it is present; if `AGY_LLM_GATEWAY_*` environment variables are set, they take precedence.
- Zed keeps its key in the system keychain, not in its settings file: after setup, click "Copy key" and paste it once in
  Zed's Settings → AI → LLM Providers → Alloto. Switching back restores `settings.json` only; delete the key stored in Zed
  yourself.
- Kimi Code writes its configuration in one go. Switching back reports a conflict and changes nothing if your own entries still
  refer to Alloto's providers.
- Grok Build writes your key into every model entry. After you sign in to xAI, its own campaigns may change the default
  model; if `GROK_DEFAULT_MODEL` is set in your environment, it takes precedence. An organization's `requirements.toml`
  that restricts the available models and leaves Alloto out causes a conflict and nothing is changed.
- Hermes Agent writes only the default profile: profiles under `profiles/` and any existing `custom_providers` are left
  alone. Any `base_url`, `api_key` or `context_length` under `model` left for the previous provider is put back when you switch back,
  and a `model` written as a plain string is restored too. An empty `HERMES_HOME` counts as unset. A relative path, a
  value with a `..` path segment, a leading `~` in any other form, and any variable not listed above or left unresolved
  are refused, and nothing is written instead of falling back to the default folder.
- oh-my-pi reads the model list and default model written at setup, so set it up again when the models
  in your plan change; other `modelRoles` stay as they are, but a role pointing at an Alloto model that is no longer
  offered reports a conflict and changes nothing, on turning on or switching back.
- Goose keeps its key in `custom_providers/alloto.json` rather than the system keychain. In `config.yaml`, when
  `providers` or `active_provider` is already present, setup uses the new layout; when neither is present, it uses the
  older `GOOSE_PROVIDER` and `GOOSE_MODEL` keys, never both. If `GOOSE_PROVIDER` or `GOOSE_MODEL` is set in your
  environment, it takes precedence. The command line and desktop app share this configuration.
- Strix takes one model, so setup writes the first one in your plan; set it up again when the models in your plan change.
  If your terminal sets variables such as `STRIX_LLM`, `LLM_API_KEY`, `LLM_API_BASE`, `OPENAI_API_KEY` or
  `OPENAI_BASE_URL`, Strix uses them instead of the connection saved in the file.
- The sub-agent models, extra headers and extra body fields saved for the previous provider, and a deduplication or
  approval model without an address of its own, cannot work with Alloto. Setup takes them out, the main model takes over,
  and switching back puts them back. Strix does not read a file with comments, so such a file is left alone.
- Cherry Studio requires 2.2.12 and the default installation and data folders. Open it once, then quit completely,
  including the system tray. Press **Turn on** to add the provider or update the key and models. Reopen Cherry Studio
  and select an Alloto model. Cherry stores the key in plain text. Other processes under the same account and backup
  tools may read it. Alloto keeps it out of links and the clipboard.
  Alloto refuses to overwrite existing personal keys, manually edited settings or unfamiliar database layouts.
  Quit Cherry Studio before you switch back. This removes the key and deletes the new provider or restores a recognized old
  placeholder. If chats or settings still refer to models, switching back disables the provider and keeps those models.
  If the recovery record is damaged or accessible to other users, or the managed settings have changed, Alloto
  stops. Check the key in Cherry Studio. Switching back does not revoke the key or remove copies in existing backups.
- OpenHands Agent Canvas stores LLM profiles encrypted in its backend and has no file that can be written safely, so
  setup only shows manual steps. The older OpenHands command-line app is no longer maintained and is not supported.
- Zoo Code is manual steps only: its key stays in VS Code Secret Storage, and the automatic settings import was removed
  in v3.104.0. Roo Code is archived and is no longer listed or detected; an installed Roo Code and its configuration
  are left untouched.
- Qoder is manual steps only: sign in to Qoder first, and BYOK is only available on the Individual plan. Its official
  documentation asks for the `/model` wizard instead of editing `settings.json` by hand; the options shown depend on
  your account.
- ZCode's default model is left alone: after setup, pick an Alloto model in ZCode's model picker. Its configuration
  file is strict JSON; when `schemaVersion` is not 1, a field has the wrong shape or a required rules array is
  missing, nothing is changed and a conflict is reported.
- If ZCode is using the file while turning on or switching back (another program holds `<file>.lock`), Alloto waits until it times
  out, never removes someone else's lock, and changes nothing; quit ZCode and try again.
- When ZCode is installed but its data folder does not exist yet (it was never opened), Alloto does not create the
  folder; open ZCode once, then press **Turn on** again.
- Switching ZCode back removes only the exact entry setup wrote. If the address, key or headers were changed inside ZCode,
  or the data folder was moved afterwards, switching back reports a conflict and leaves the entry alone: delete Alloto inside
  ZCode. Nothing is switched back across folders.
- Turning on and switching back ZCode have been checked with the real v4.0.0 command line on macOS. The signed-in ZCode window is still
  to be checked by hand.

The Alloto folder holds the backups and the `claude-desktop` folder above. There are keys in both, so don't share them:

- macOS: `~/Library/Application Support/Alloto/desktop`
- Windows: `%LOCALAPPDATA%\Alloto\desktop`

## Where your key is kept

- After you sign in with your browser, or paste a key with **Remember on this computer** on, the key is kept in the macOS
  Keychain or Windows Credential Manager. With it off, the key is used only until you quit. **Sign out** removes the
  saved key and asks the service to deactivate keys issued through browser sign-in. Keys you pasted stay valid.
- When you sign in again, Alloto waits for all configured programs to switch before deactivating the previous
  browser sign-in key. Save your work and reopen any program still using the old settings. If you quit Alloto
  or lose your connection, Alloto retries automatically the next time it opens or gets back online.
- Keys awaiting deactivation are kept separately in the system credential store. Alloto never uses them to sign in
  and removes each record after deactivation succeeds. You can also [review your keys](https://alloto.ai/console/keys).
- On Windows, other programs running under the same Windows account may be able to read it.
- After setup, the key is also in the files listed above, in plain text. The clients need it to connect to Alloto. Keep
  those files and their backups private.

## Updating and uninstalling

New versions download in the background. When the bottom left says a new version is ready, click **Restart to update**.
You can also install new versions from the download links above.

Before you uninstall, press **Sign out** in **Settings**. Alloto restores your programs' original settings first.
If this fails, you stay signed in. Choose **Cancel**, fix the problem and try again. Choosing **Sign out anyway**
may leave the affected programs unable to connect.
Removing the app alone does not bring back the clients' original settings.

## Feedback

Please [open an issue](https://github.com/alloto-ai/alloto-desktop/issues) if something goes wrong. Don't paste your
API key or whole settings files into it.

To work on the code, see [CONTRIBUTING.md](CONTRIBUTING.md) (in Chinese).

## License

[Apache-2.0](LICENSE). Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
