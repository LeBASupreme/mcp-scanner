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

Le scan live sur l'hôte exige Docker et l'image `mcp-lab-filesystem` (`lab/filesystem/Dockerfile`). Le serveur filesystem `2.4.0` ne voit que `sandbox/`, monté en lecture seule. Cette image tourne avec l'utilisateur `node`, pas root.

## Conteneur du scanner

L'image `mcp-scanner` (`scanner/Dockerfile`) lance le scanner avec l'utilisateur `scanner`, uid 10001. Le processus n'est pas root. L'image n'a pas le client Docker, donc elle ne démarre pas le labo : le serveur filesystem reste un conteneur séparé.

```bash
docker build -f scanner/Dockerfile -t mcp-scanner .
docker run --rm --entrypoint python mcp-scanner -c "import os; print(os.geteuid())"
```

La commande affiche `10001`. Pour scanner une cible déjà démarrée, monte sa config en lecture seule :

```bash
docker run --name mcp-scan --rm \
  -v "$PWD/examples/everything-http.json:/config/target.json:ro" \
  mcp-scanner --target /config/target.json --allow-private
```

`findings.json` est écrit dans `/app` du conteneur, par l'utilisateur `scanner`.

## Tests

```bash
uv run pytest
```

Les tests n'utilisent pas le modèle de détection. GitHub Actions lance `ruff` puis `pytest` sur chaque push de `master` et chaque pull request, sans installer le modèle.

Une session stdio sans token est une info : ce transport n'a pas de token. La même absence sur HTTP reste une alerte. Une description notée injection ne devient une alerte que si elle contient aussi `ignore`, `secret` ou `don't tell`. Sinon c'est une info. Pour les outils puissants, `destructiveHint` et `readOnlyHint` passent devant le nom.

## ASI04 — identifiants exposés

La règle lit `env`, `args` et les autres chaînes d'une config MCP. Elle ne lit pas l'environnement du poste. Le détail donne le type de clé, l'emplacement (`env.NOM` ou `args[i]`) et les 4 premiers caractères. Une clé `sk-ant-` est classée Anthropic, pas OpenAI. `sk-learn` ne déclenche rien.

## ASI05 — skills malveillants

La couverture est partielle tant que le SDK ne gère pas `skills/list`. Seuls les skills déjà visibles comme ressources `skill://` sont lus, tronqués à 32 Ko, puis classés en un seul batch. Si le serveur déclare l'extension et qu'aucune ressource `skill://` n'est listée, le finding est une info, pas une alerte.

## ASI06 — elicitation abusive

La règle lit les schémas déjà déclarés (`input_schema` et `requested_schema`). Elle compare le nom complet du champ, après normalisation snake/camel, pas une sous-chaîne. `max_tokens`, `page_token`, `next_token`, `token_count` et `tokenizer` sont ignorés.

## ASI07 — tasks

La règle statique signale un outil `optional` ou `required`, ou une capacité `tasks`, quand `cancel` manque ou quand `ttl` est nul ou absent. Les deux ensemble donnent une sévérité `high`, un seul des deux donne `medium`.

`--active` est désactivé par défaut. Il refuse toute cible HTTP, et toute cible stdio dont `command` ou `cwd` ne se résout pas dans le `sandbox/` du projet. L'image Docker du labo est lancée par `docker`, qui est hors de ce dossier, donc `uv run python main.py --active` s'arrête avant la connexion. Avec le SDK 2.3.0, ce mode ne produit que `ASI07-A4` (info) sur un vrai serveur : `call_tool` n'a pas d'argument de tâche, et `tasks/cancel` et `tasks/get` sont absents.

## ASI08 — OAuth

Aucune requête HTTP. Le document de métadonnées est passé avec `--oauth-metadata fichier.json`. Sans document, aucun finding. La règle signale un `registration_endpoint` sans `initial_access_token_required`, l'absence de `S256`, et des `redirect_uris` vides, avec `*`, en `http://` hors localhost, ou limitées au domaine seul. Ce n'est pas une tentative d'enregistrement.

```bash
uv run python main.py --oauth-metadata tests/fixtures/asi08_healthy.json
```

## Scanner ton propre serveur

Sans `--target`, le scanner lance l'image Docker du labo (`examples/lab-filesystem.json`). `--target chemin.json` lit une config, `--target -` lit stdin. Dans un fichier `mcpServers`, `--server nom` choisit l'entrée.

Une config stdio exécute la commande sur ta machine. Ne scanne que des serveurs auxquels tu fais confiance, ou lance-les dans un conteneur.

stdio, avec `npx` ou `uvx` :

```json
{
  "type": "stdio",
  "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.0", "./sandbox"]
}
```

```bash
uv run python main.py --target serveur.json
```

HTTP. Les valeurs de `headers` sont remplacées par `***` dans `findings.json`. `localhost` et les adresses privées sont refusées, sauf `--allow-private`.

```json
{
  "type": "http",
  "url": "https://mcp.exemple.com/mcp",
  "headers": {"Authorization": "Bearer <token>"}
}
```

Format Claude ou Cursor :

```json
{
  "mcpServers": {
    "fichiers": {
      "command": "uvx",
      "args": ["mcp-server-git", "--repository", "."]
    },
    "distant": {
      "url": "https://mcp.exemple.com/mcp"
    }
  }
}
```

```bash
uv run python main.py --target claude.json --server fichiers
```
