desktop-connected = { $models ->
    [one] Connecté · { $models } modèle
   *[other] Connecté · { $models } modèles
}
desktop-models-selection = Sélection : { $count }
desktop-models-new = { $count ->
    [one] { $count } nouveau modèle ne figure pas encore dans vos menus.
   *[other] { $count } nouveaux modèles ne figurent pas encore dans vos menus.
}
desktop-models-gone = { $gone ->
    [one] { $gone } modèle sélectionné n’est plus disponible, mais peut encore figurer dans les menus.
   *[other] { $gone } modèles sélectionnés ne sont plus disponibles, mais peuvent encore figurer dans les menus.
}
desktop-menus-updated = { $done ->
    [one] { $done } application mise à jour.
   *[other] { $done } applications mises à jour.
}
desktop-menus-failed = { $failed ->
    [one] { $failed } application non mise à jour.
   *[other] { $failed } applications non mises à jour.
}
desktop-menus-partial = { $done ->
    [one] { $done } application mise à jour. Échecs : { $failed }.
   *[other] { $done } applications mises à jour. Échecs : { $failed }.
}
desktop-earlier-sessions = { $updated } Si une ancienne session de Claude Desktop utilisait un modèle que vous avez écarté, choisissez-en un autre dans cette session. D’ici là, elle utilisera le premier du menu.
desktop-menu-count = { $count ->
    [one] { $count } modèle
   *[other] { $count } modèles
}
desktop-menu-count-claude = { $count ->
    [one] { $count } modèle Claude
   *[other] { $count } modèles Claude
}
desktop-menu-default = par défaut : { $model }
desktop-dsh-replaced = Les nouvelles sessions utilisent { $model } (Alloto) par défaut. Choisissez un autre modèle dans le sélecteur.
desktop-earlier-chats-count = { $count }
desktop-earlier-chats-moved = Sessions modifiées : { $moved }.
desktop-earlier-chats-pending = Sessions modifiées : { $moved }. Encore ouvertes : { $open }. Quittez { $host } pour les modifier aussi.
desktop-earlier-chats-restore = Sessions encore ouvertes : { $open }. Quittez { $host } pour qu’elles retrouvent leur service d’origine.
desktop-others-missing = Autres applications introuvables : { $uninstalled }
desktop-others-unsupported = Autres applications non prises en charge : { $unsupported }
desktop-others-both = Autres applications non prises en charge : { $unsupported }. Introuvables : { $uninstalled }
desktop-undo-chats = La configuration initiale et vos anciennes sessions ({ $restored }) sont rétablies. Si l’application est ouverte, rouvrez-la.
desktop-manual-title = Configurer { $name }
desktop-update-available = La version { $version } est disponible.
desktop-update-staged = La version { $version } est prête et s’appliquera au redémarrage.
desktop-update-download = Téléchargement de { $version }…
desktop-update-progress = Téléchargement de { $version } ({ $percent } %)…
desktop-update-reopening = Réouverture en version { $version }…
desktop-backup-restored = { $label } utilise à nouveau la configuration sauvegardée. Si l’application est ouverte, rouvrez-la.
desktop-backup-restore-failed = La sauvegarde de { $label } n’a pas été restaurée. { $error }
desktop-backup-restore-nothing = Aucun élément à restaurer pour { $label }.
desktop-backup-refresh-failed = Impossible d’actualiser la liste des sauvegardes. { $error }
desktop-quota-limit = Limite { $label }{ $time }
desktop-quota-month-used = { $used } % ce mois-ci
desktop-quota-reset = Remise à zéro : { $at }
desktop-quota-used-percent = Utilisé : { $used } %
desktop-quota-term-elapsed = Période écoulée à { $elapsed } %
desktop-quota-updated-at = Mise à jour : { $time }
desktop-no-plan-text = Connecté en tant que { $email }. Votre compte n’a pas encore d’offre ni de solde.
desktop-tools-summary = Outils de développement et autres : { $count }
desktop-done-title = { $app } utilise maintenant Alloto
desktop-done-open = Ouvrir { $app }
desktop-ask-enable = L’activation ferme et rouvre { $app }
desktop-ask-restore = Le rétablissement ferme et rouvre { $app }
desktop-ask-reopen = Rouvrir { $app } ?
desktop-wait-title = Quittez d’abord { $app }
