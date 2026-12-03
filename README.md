# mcp-scanner

Scanner de sécurité pour serveurs MCP. Il signale, il ne bloque pas les appels.

Licence [Apache 2.0](LICENSE). L'usage commercial est autorisé.

## Installation

```bash
uv pip install -r requirements.txt
```

## Lancement

```bash
uv run python main.py
```

Le scan live exige Docker et l'image `mcp-lab-filesystem` (`lab/filesystem/Dockerfile`). Le serveur filesystem `2.4.0` ne voit que `sandbox/`, monté en lecture seule.

## Tests

```bash
uv run pytest
```

Les tests n'utilisent pas le modèle de détection.

## ASI04 — identifiants exposés

La règle lit `env`, `args` et les autres chaînes d'une config MCP. Elle ne lit pas l'environnement du poste. Le détail donne le type de clé, l'emplacement (`env.NOM` ou `args[i]`) et les 4 premiers caractères. Une clé `sk-ant-` est classée Anthropic, pas OpenAI. `sk-learn` ne déclenche rien.

## ASI05 — skills malveillants

La couverture est partielle tant que le SDK ne gère pas `skills/list`. Seuls les skills déjà visibles comme ressources `skill://` sont lus, tronqués à 32 Ko, puis classés en un seul batch. Si le serveur déclare l'extension et qu'aucune ressource `skill://` n'est listée, le finding est une info, pas une alerte.
