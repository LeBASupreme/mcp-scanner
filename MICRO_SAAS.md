# Micro SaaS — scanner MCP

## Vision

Une application web où une personne colle la config d’un serveur MCP (stdio ou HTTP) et reçoit le même genre de rapport que `report.html` : alertes et infos, sans bloquer les appels.

Le moteur reste le scanner déjà écrit. Python est le moteur qui scanne vraiment. Le crate Rust, dans `rust/`, rejoint ce rôle quand il parle à un vrai serveur. L’application lance un scan, attend le résultat, et affiche `findings.json`.

Un compte peut enchaîner beaucoup de serveurs. Chaque scan est isolé : pas de secret en clair dans les logs, les valeurs d’environnement et les en-têtes restent masquées, comme aujourd’hui.

Premier public : une seule personne (toi), puis plusieurs comptes si le rapport sert à d’autres.

## Composants

- **Frontend** — page pour coller un JSON (`--target`), choisir un serveur dans `mcpServers`, lancer le scan, lire le rapport (alertes / info).
- **API** — crée un scan, renvoie son état, sert le findings. N’exécute pas le moteur dans la requête HTTP : elle enregistre le travail.
- **Auth** — un compte, puis plusieurs. Chaque compte ne voit que ses scans.
- **File de jobs** — un scan dure longtemps (démarrage, modèle, timeout). Un worker lance le moteur Python, avec les mêmes limites (20 s / 30 s / 120 s) et les mêmes refus (`--active`, adresses privées).
- **Stockage** — configs masquées, findings, historique. Les valeurs secrètes ne sont pas gardées ; la vue publique (`***`) oui.
