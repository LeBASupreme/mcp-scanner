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
