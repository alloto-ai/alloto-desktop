desktop-connected = { $models ->
    [one] Conectado · { $models } modelo
   *[other] Conectado · { $models } modelos
}
desktop-models-selection = Seleção: { $count }
desktop-models-new = { $count ->
    [one] { $count } modelo novo ainda não está nos menus.
   *[other] { $count } modelos novos ainda não estão nos menus.
}
desktop-models-gone = { $gone ->
    [one] { $gone } modelo selecionado não está mais disponível, mas ainda pode aparecer nos menus.
   *[other] { $gone } modelos selecionados não estão mais disponíveis, mas ainda podem aparecer nos menus.
}
desktop-menus-updated = { $done ->
    [one] { $done } app atualizado.
   *[other] { $done } apps atualizados.
}
desktop-menus-failed = { $failed ->
    [one] { $failed } app não atualizado.
   *[other] { $failed } apps não atualizados.
}
desktop-menus-partial = { $done ->
    [one] { $done } app atualizado. Sem atualização: { $failed }.
   *[other] { $done } apps atualizados. Sem atualização: { $failed }.
}
desktop-earlier-sessions = { $updated } Se uma sessão anterior do Claude Desktop usava um modelo que você deixou de fora, escolha outro nessa sessão. Até lá, ela usará o primeiro do menu.
desktop-menu-count = { $count ->
    [one] { $count } modelo
   *[other] { $count } modelos
}
desktop-menu-count-claude = { $count ->
    [one] { $count } modelo Claude
   *[other] { $count } modelos Claude
}
desktop-menu-default = padrão: { $model }
desktop-dsh-replaced = Novas sessões usam { $model } (Alloto) por padrão. Escolha outro modelo no seletor de modelos.
desktop-earlier-chats-count = { $count }
desktop-earlier-chats-moved = Sessões alteradas: { $moved }.
desktop-earlier-chats-pending = Sessões alteradas: { $moved }. Ainda abertas: { $open }. Elas serão alteradas quando você fechar { $host }.
desktop-earlier-chats-restore = Sessões ainda abertas: { $open }. Elas voltarão ao serviço original quando você fechar { $host }.
desktop-others-missing = Outros não encontrados: { $uninstalled }
desktop-others-unsupported = Outros ainda sem suporte: { $unsupported }
desktop-others-both = Outros sem suporte: { $unsupported }. Não encontrados: { $uninstalled }
desktop-undo-chats = A configuração original e as sessões anteriores ({ $restored }) foram restauradas. Se o app estiver aberto, reabra-o.
desktop-manual-title = Configurar { $name }
desktop-update-available = Versão { $version } disponível.
desktop-update-staged = A versão { $version } está pronta e será aplicada ao reiniciar.
desktop-update-download = Baixando { $version }…
desktop-update-progress = Baixando { $version } ({ $percent }%)…
desktop-update-reopening = Reabrindo na versão { $version }…
desktop-backup-restored = { $label } voltou a usar a configuração do backup. Se o app estiver aberto, reabra-o.
desktop-backup-restore-failed = Não foi possível restaurar o backup de { $label }. { $error }
desktop-backup-restore-nothing = Não havia nada para restaurar em { $label }.
desktop-backup-refresh-failed = Não foi possível atualizar a lista de backups. { $error }
desktop-quota-limit = Limite { $label }{ $time }
desktop-quota-month-used = { $used }% no mês
desktop-quota-reset = Reinício: { $at }
desktop-quota-used-percent = Usado: { $used }%
desktop-quota-term-elapsed = Período decorrido { $elapsed }%
desktop-quota-updated-at = Atualizado: { $time }
desktop-no-plan-text = Você entrou como { $email }. Sua conta ainda não tem plano nem saldo.
desktop-tools-summary = Ferramentas de programação e outros apps: { $count }
desktop-done-title = { $app } está configurado para o Alloto
desktop-done-open = Abrir o { $app }
desktop-ask-enable = Ao ativar, o { $app } será fechado e reaberto
desktop-ask-restore = Ao reverter, o { $app } será fechado e reaberto
desktop-ask-reopen = Reabrir o { $app }?
desktop-wait-title = Primeiro, feche o { $app }
