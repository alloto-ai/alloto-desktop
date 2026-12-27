desktop-connected = { $models ->
    [one] Verbunden · { $models } Modell
   *[other] Verbunden · { $models } Modelle
}
desktop-models-selection = Ausgewählt: { $count }
desktop-models-new = { $count ->
    [one] { $count } neues Modell fehlt noch in Ihren Menüs.
   *[other] { $count } neue Modelle fehlen noch in Ihren Menüs.
}
desktop-models-gone = { $gone ->
    [one] { $gone } ausgewähltes Modell ist nicht mehr verfügbar, kann aber noch im Menü stehen.
   *[other] { $gone } ausgewählte Modelle sind nicht mehr verfügbar, können aber noch im Menü stehen.
}
desktop-menus-updated = { $done ->
    [one] { $done } Client aktualisiert.
   *[other] { $done } Clients aktualisiert.
}
desktop-menus-failed = { $failed ->
    [one] { $failed } Client nicht aktualisiert.
   *[other] { $failed } Clients nicht aktualisiert.
}
desktop-menus-partial = { $done ->
    [one] { $done } Client aktualisiert, { $failed } nicht aktualisiert.
   *[other] { $done } Clients aktualisiert, { $failed } nicht aktualisiert.
}
desktop-earlier-sessions = { $updated } Falls eine ältere Sitzung in Claude Desktop ein jetzt abgewähltes Modell verwendet hat, wählen Sie dort erneut ein Modell. Bis dahin nutzt die Sitzung das erste Modell im Menü.
desktop-menu-count = { $count ->
    [one] { $count } Modell
   *[other] { $count } Modelle
}
desktop-menu-count-claude = { $count ->
    [one] { $count } Claude-Modell
   *[other] { $count } Claude-Modelle
}
desktop-menu-default = Standard: { $model }
desktop-dsh-replaced = Neue Sitzungen nutzen standardmäßig { $model } (Alloto). Weitere Modelle finden Sie in der Modellauswahl.
desktop-earlier-chats-count = { $count }
desktop-earlier-chats-moved = Umgestellt: { $moved }.
desktop-earlier-chats-pending = Umgestellt: { $moved }. Noch geöffnet: { $open }. Beenden Sie { $host }, um auch diese umzustellen.
desktop-earlier-chats-restore = Noch geöffnet: { $open }. Beenden Sie { $host }, damit diese Sitzungen wieder den ursprünglichen Dienst verwenden.
desktop-others-missing = Weitere nicht gefundene Clients: { $uninstalled }
desktop-others-unsupported = Weitere nicht unterstützte Clients: { $unsupported }
desktop-others-both = Weitere Clients ohne Unterstützung: { $unsupported }. Nicht gefunden: { $uninstalled }
desktop-undo-chats = Die ursprüngliche Konfiguration und Ihre früheren Sitzungen ({ $restored }) wurden wiederhergestellt. Starten Sie den Client neu, falls er läuft.
desktop-manual-title = { $name } einrichten
desktop-update-available = Version { $version } ist verfügbar.
desktop-update-staged = Version { $version } ist bereit und wird beim Neustart installiert.
desktop-update-download = { $version } wird heruntergeladen…
desktop-update-progress = { $version } wird heruntergeladen ({ $percent } %)…
desktop-update-reopening = Neustart mit Version { $version }…
desktop-backup-restored = { $label } nutzt wieder die gesicherte Konfiguration. Starten Sie den Client neu, falls er läuft.
desktop-backup-restore-failed = Die Sicherung für { $label } wurde nicht wiederhergestellt. { $error }
desktop-backup-restore-nothing = Für { $label } gab es nichts wiederherzustellen.
desktop-backup-refresh-failed = Die Sicherungsliste konnte nicht aktualisiert werden. { $error }
desktop-quota-limit = Limit { $label }{ $time }
desktop-quota-month-used = Diesen Monat { $used } %
desktop-quota-reset = Reset: { $at }
desktop-quota-used-percent = Genutzt: { $used } %
desktop-quota-updated-at = Aktualisiert: { $time }
