desktop-connected = { $models ->
    [one] Conectado · { $models } modelo
   *[other] Conectado · { $models } modelos
}
desktop-models-selection = Selección: { $count }
desktop-models-new = { $count ->
    [one] { $count } modelo nuevo aún no aparece en los menús.
   *[other] { $count } modelos nuevos aún no aparecen en los menús.
}
desktop-models-gone = { $gone ->
    [one] { $gone } modelo seleccionado ya no está disponible, pero aún puede aparecer en los menús.
   *[other] { $gone } modelos seleccionados ya no están disponibles, pero aún pueden aparecer en los menús.
}
desktop-menus-updated = { $done ->
    [one] Se actualizó { $done } aplicación.
   *[other] Se actualizaron { $done } aplicaciones.
}
desktop-menus-failed = { $failed ->
    [one] No se actualizó { $failed } aplicación.
   *[other] No se actualizaron { $failed } aplicaciones.
}
desktop-menus-partial = { $done ->
    [one] Se actualizó { $done } aplicación. Sin actualizar: { $failed }.
   *[other] Se actualizaron { $done } aplicaciones. Sin actualizar: { $failed }.
}
desktop-earlier-sessions = { $updated } Si una sesión anterior de Claude Desktop usaba un modelo que has excluido, elige otro en esa sesión. Hasta entonces usará el primero del menú.
desktop-menu-count = { $count ->
    [one] { $count } modelo
   *[other] { $count } modelos
}
desktop-menu-count-claude = { $count ->
    [one] { $count } modelo de Claude
   *[other] { $count } modelos de Claude
}
desktop-menu-default = predeterminado: { $model }
desktop-dsh-replaced = Las sesiones nuevas usan { $model } (Alloto) de forma predeterminada. Puedes elegir otro modelo en el selector.
desktop-earlier-chats-count = { $count }
desktop-earlier-chats-moved = Sesiones cambiadas: { $moved }.
desktop-earlier-chats-pending = Sesiones cambiadas: { $moved }. Aún abiertas: { $open }. Se cambiarán cuando cierres { $host }.
desktop-earlier-chats-restore = Sesiones aún abiertas: { $open }. Volverán al servicio original cuando cierres { $host }.
desktop-others-missing = Otros sin detectar: { $uninstalled }
desktop-others-unsupported = Otros aún no compatibles: { $unsupported }
desktop-others-both = Otros sin soporte: { $unsupported }. Sin detectar: { $uninstalled }
desktop-undo-chats = Se restauraron la configuración original y las sesiones anteriores ({ $restored }). Si la aplicación está abierta, ciérrala y vuelve a abrirla.
desktop-manual-title = Configurar { $name }
desktop-update-available = La versión { $version } está disponible.
desktop-update-staged = La versión { $version } está lista. Se aplicará al reiniciar.
desktop-update-download = Descargando { $version }…
desktop-update-progress = Descargando { $version } ({ $percent } %)…
desktop-update-reopening = Abriendo la versión { $version }…
desktop-backup-restored = { $label } vuelve a usar la configuración de la copia de seguridad. Si la aplicación está abierta, ciérrala y vuelve a abrirla.
desktop-backup-restore-failed = No se restauró la copia de seguridad de { $label }. { $error }
desktop-backup-restore-nothing = No había nada que restaurar para { $label }.
desktop-backup-refresh-failed = No se pudo actualizar la lista de copias de seguridad. { $error }
desktop-quota-limit = Tope { $label }{ $time }
desktop-quota-month-used = { $used } % este mes
desktop-quota-reset = Reinicio: { $at }
desktop-quota-used-percent = Usado: { $used } %
desktop-quota-term-elapsed = Período transcurrido { $elapsed } %
desktop-quota-updated-at = Actualizado: { $time }
desktop-no-plan-text = Sesión iniciada como { $email }. Tu cuenta aún no tiene plan ni saldo.
desktop-tools-summary = Herramientas de programación y otras: { $count }
desktop-done-title = { $app } está configurado para Alloto
desktop-done-open = Abrir { $app }
desktop-ask-enable = Al activar, { $app } se cerrará y se reabrirá
desktop-ask-restore = Al restablecer, { $app } se cerrará y se reabrirá
desktop-ask-reopen = ¿Reabrir { $app }?
desktop-wait-title = Primero cierra { $app }
