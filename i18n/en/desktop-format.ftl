### Counts and formatted client states. Use the target language plural rules. Preserve model names, paths and untrusted input exactly.

desktop-connected = { $models ->
    [one] Connected · { $models } model
   *[other] Connected · { $models } models
}
desktop-models-selection = { $count } selected
desktop-models-new = { $count ->
    [one] { $count } new model is not in your menus yet.
   *[other] { $count } new models are not in your menus yet.
}
desktop-models-gone = { $gone ->
    [one] { $gone } model you selected is no longer available, but menus may still list it.
   *[other] { $gone } models you selected are no longer available, but menus may still list them.
}
desktop-menus-updated = { $done ->
    [one] { $done } client updated.
   *[other] { $done } clients updated.
}
desktop-menus-failed = { $failed ->
    [one] { $failed } client not updated.
   *[other] { $failed } clients not updated.
}
desktop-menus-partial = { $done ->
    [one] { $done } client updated, { $failed } not updated.
   *[other] { $done } clients updated, { $failed } not updated.
}
desktop-earlier-sessions = { $updated } If an earlier Claude Desktop session used a model you left out, pick one again there. Until then it uses the first one in its menu.
desktop-menu-count = { $count ->
    [one] { $count } model
   *[other] { $count } models
}
desktop-menu-count-claude = { $count ->
    [one] { $count } Claude model
   *[other] { $count } Claude models
}
desktop-menu-default = default { $model }
desktop-dsh-replaced = New sessions use { $model } (Alloto) by default. Pick other models in the model picker.
desktop-earlier-chats-count = { $count }
desktop-earlier-chats-moved = Changed: { $moved }.
desktop-earlier-chats-pending = Changed: { $moved }. Still open: { $open }. Quit { $host } and they change too.
desktop-earlier-chats-restore = Still open: { $open }. Quit { $host } and they go back to their original service.
desktop-others-missing = { $uninstalled } more not found
desktop-others-unsupported = { $unsupported } more not supported yet
desktop-others-both = { $unsupported } more not supported yet, { $uninstalled } not found
desktop-undo-chats = The original configuration is back, and so are your old sessions ({ $restored }). Reopen the client if it is running.
desktop-manual-title = Set up { $name }
desktop-update-available = Version { $version } is available.
desktop-update-staged = Version { $version } is ready and applies after a restart.
desktop-update-download = Downloading { $version }…
desktop-update-progress = Downloading { $version } ({ $percent }%)…
desktop-update-reopening = Reopening as version { $version }…
desktop-backup-restored = { $label } uses the backed-up configuration again. Reopen the client if it is running.
desktop-backup-restore-failed = The backup for { $label } was not restored. { $error }
desktop-backup-restore-nothing = There was nothing to restore for { $label }.
desktop-backup-refresh-failed = The backup list could not be refreshed. { $error }
desktop-quota-limit = { $label } limit{ $time }
desktop-quota-month-used = { $used }% this month
desktop-quota-reset = Resets { $at }
desktop-quota-used-percent = Used { $used }%
desktop-quota-updated-at = Updated { $time }
