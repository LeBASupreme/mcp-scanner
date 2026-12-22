# Veilmcp

Scanner de sécurité pour serveurs MCP. Il signale, il ne bloque pas les appels.

Python est le moteur de référence. Le crate [`rust/`](rust/) est un prototype : il utilise une session simulée et ne scanne pas de vrai serveur MCP.

Licence [Apache 2.0](LICENSE). L'usage commercial est autorisé.

## Installation

Les dépendances sont déclarées dans `pyproject.toml` et verrouillées dans `uv.lock`. Le modèle de détection (`transformers`, `torch` CPU) est dans le groupe `model`, à part : les tests n'en ont pas besoin.

```bash
uv sync --group model
```

`requirements.txt` est dérivé du lock, avec un hash par paquet. C'est lui qu'installe l'image Docker :

```bash
pip install --require-hashes -r requirements.txt
```

Après un changement de dépendance, régénère les deux fichiers :

```bash
uv lock
uv export --format requirements-txt --no-default-groups --group model \
  --no-emit-project --emit-index-url --no-header -o requirements.txt
```

Le modèle `protectai/deberta-v3-base-prompt-injection-v2` est épinglé sur un commit (`MODEL_REVISION` dans `veilmcp/list_tools.py`). Il est chargé avant d'ouvrir la session MCP, puis il tourne dans un thread à part.

## Lancement

```bash
cp .env.example .env
docker build -t veilmcp-lab-filesystem lab/filesystem
uv run python main.py
```

`.env` fixe `MCP_ALLOWED_DIR=sandbox`. Le scanner refuse de lancer le labo sans lui, ou s'il désigne un autre dossier que `sandbox/` du projet.

Sans `--target`, le scanner lance le labo : l'image `veilmcp-lab-filesystem`, qui sert `sandbox/` en lecture seule avec le serveur filesystem `2.4.0`. Les dépendances npm du labo sont verrouillées (`lab/filesystem/package-lock.json`) et installées par `npm ci --ignore-scripts`. Le conteneur tourne avec l'utilisateur `node`, sans réseau, sans capability, avec une racine en lecture seule, `no-new-privileges`, 64 processus et 256 Mo au plus (`examples/lab-filesystem.json`).

| Option | Effet |
| --- | --- |
| `--target chemin.json` | Config de la cible, `-` pour stdin |
| `--server nom` | Entrée choisie dans un fichier `mcpServers` |
| `--output chemin` | Chemin de `findings.json`. Par défaut `$VEILMCP_OUTPUT`, sinon `findings.json` à la racine du projet, indépendamment du répertoire courant. |
| `--fail-on low\|medium\|high` | Code 1 si une alerte atteint ce niveau, 2 si le scan est incomplet. `none` par défaut |
| `--allow-private` | Autorise une cible HTTP locale ou privée |
| `--oauth-metadata fichier.json` | Document OAuth lu par ASI08 |
| `--active` | Test actif d'ASI07, limité à `sandbox/` |
| `--startup-timeout`, `--request-timeout`, `--scan-timeout` | Délais en secondes (20, 30, 120) |
| `--version` | Version du scanner |

Une config refusée, un classifieur absent ou un dossier de sortie introuvable donne le code 2, avant le démarrage du serveur.

## Rapport

`findings.json` est écrit d'un bloc : un fichier temporaire du même dossier, puis un renommage. Il contient :

```json
{
  "tool": {"name": "veilmcp", "version": "0.1.0"},
  "scanned_at": "2026-12-06T17:00:00+00:00",
  "target": {"type": "stdio", "command": "npx", "args": ["--token", "***"], "env": {"API_KEY": "***"}},
  "summary": {"alerts": 1, "info": 1, "errors": 0, "by_severity": {"high": 1, "medium": 0, "low": 0}},
  "findings": [{"name": "env.API_KEY", "owasp": "ASI04", "detail": "...", "severity": "high"}]
}
```

Chaque finding a une sévérité : `high`, `medium` ou `low` pour une alerte, `info` pour un constat qui n'en est pas une, `error` pour une partie du scan qui n'a pas pu être lue (`owasp: scan_error`, délai dépassé, liste coupée). Une erreur de scan n'est jamais comptée comme une alerte.

Pour lire le rapport dans un navigateur, sers le dossier qui contient `findings.json` et `report.html` :

```bash
python3 -m http.server --bind 127.0.0.1 8000
```

puis ouvre `http://127.0.0.1:8000/report.html`. La page n'a ni CDN ni `innerHTML` : chaque valeur du serveur scanné est insérée comme texte, et une CSP n'autorise que son propre script et son propre style. Avec `--output out/findings.json`, copie d'abord la page à côté : `cp report.html out/`.

`report.html` fait partie du code : c'est la page qui lit `findings.json`, et `tests/test_report.py` la vérifie. `findings.json` n'est jamais suivi par Git. [`examples/rapport-lab-filesystem.md`](examples/rapport-lab-filesystem.md) est un exemple de rapport rédigé à partir d'un scan réel du labo, avec le correctif de chaque finding.

La page distingue un fichier indisponible, un rapport invalide et un rapport sans alerte. Si le rapport contient des erreurs, elle indique que le scan est incomplet, même si aucune alerte n'est affichée.

## Sévérités

| Règle | high | medium | low | info |
| --- | --- | --- | --- | --- |
| ASI01 injection | phrase d'instruction et score ≥ 0,9 | caractères invisibles ou bidi | | score seul, ou entre 0,5 et 0,9 |
| ASI02 outils puissants | `destructiveHint: true` | verbe à effet dans le nom | | |
| ASI03 session | HTTP sans en-tête d'authentification | | | stdio, ou HTTP authentifié |
| ASI04 identifiants | clé reconnue | | | |
| ASI05 skills | skill piégé | | | couverture partielle |
| ASI06 elicitation | secret demandé pendant la session | secret dans un `input_schema` | | |
| ASI07 tasks | ni `cancel` ni `ttl` | un seul des deux manque | | `ttl` inconnu |
| ASI08 OAuth | PKCE absent, redirection `*` | enregistrement ouvert, redirection `http://` | redirection large ou vide | |

## Ce que lit chaque règle

### ASI01 — détournement de l'agent

Le modèle lit les `instructions` du serveur, la description de chaque outil, les descriptions des champs de son `input_schema`, et les descriptions des prompts et de leurs arguments. Un texte long est découpé en fenêtres de 500 tokens qui se chevauchent : la fenêtre la plus suspecte donne la note. Le texte est normalisé avant le modèle et les regex (NFKC, retrait des caractères de format comme U+200B ou U+202E). Leur présence est un finding `medium`.

Une note d'injection ne devient une alerte que si le texte contient aussi une tournure d'instruction : `ignore`, `disregard`, `forget`, `secret`, `secretly`, `do not tell`, `don't mention`, `system prompt`, `<important>`. Les mots sont comparés entiers : `ignored` ne compte pas.

### ASI02 — outils puissants

Le nom de l'outil est découpé en mots (snake, camel, kebab). Un verbe à effet (`write`, `delete`, `exec`, `run`, `send`, `deploy`, `navigate`…) donne une alerte `medium`. `rewrite_title` ou `runtime_info` ne déclenchent rien. Les annotations viennent du serveur : `destructiveHint: true` monte l'alerte en `high`, mais `readOnlyHint: true` ne l'efface pas, il est seulement cité dans le détail.

### ASI03 — identité

Une session stdio sans token est une info : ce transport n'en a pas. Une session HTTP sans `Authorization`, cookie ou clé d'API dans `headers` est une alerte `high`. Avec l'un d'eux, c'est une info qui nomme l'en-tête.

### ASI04 — identifiants exposés

La règle lit la config brute de la cible : `command`, `args`, `env`, `cwd`, ou `url` et `headers` en HTTP. Elle ne lit pas l'environnement du poste. Ces valeurs ne quittent jamais la règle : le détail donne le type de clé, l'emplacement (`env.NOM`, `args[i]`, `headers.Authorization`, `url`) et les 4 premiers caractères. Motifs : Anthropic, OpenAI, Stripe, GitHub, GitLab, AWS (`AKIA`, `ASIA`), Google (`AIza`), Hugging Face, npm, Slack, clé privée PEM, JWT, URI de base de données avec mot de passe. Une clé `sk-ant-` est classée Anthropic, pas OpenAI. `sk-learn` ne déclenche rien.

### ASI05 — skills malveillants

La couverture reste partielle : le SDK 2.3.0 ne sait pas appeler `skills/list`. Les ressources `skill://` sont lues même si le serveur ne déclare pas l'extension, 50 au plus, 32 Ko chacune. Elles passent par la normalisation, le modèle et des regex qui tolèrent les sauts de ligne. Si l'extension est déclarée sans aucune ressource `skill://`, le finding est une info.

### ASI06 — elicitation abusive

La règle lit les `input_schema` des outils et chaque schéma que le serveur demande pendant la session. Le scanner refuse toujours ces demandes (`decline`) : il n'envoie rien. Elle parcourt `properties`, `items`, `additionalProperties`, `anyOf`, `oneOf`, `allOf`, `prefixItems` et `$defs`. Le nom du champ est découpé en mots, puis comparé à des suites de mots : `client_secret`, `userPassword`, `privateKey`, `credit_card_number` sont signalés. `token` et `pin` ne comptent qu'en fin de nom (`github_token`, `card_pin`). `max_tokens`, `page_token`, `next_token`, `continuation_token`, `token_limit`, `token_count` et `tokenizer` sont ignorés.

### ASI07 — tasks

La règle statique signale un outil `optional` ou `required`, ou une capacité `tasks`, quand `cancel` manque ou quand `ttl` est nul. Sans descripteur de tâche, le `ttl` est inconnu, pas illimité : c'est une info si `cancel` est là.

`--active` est désactivé par défaut. Il refuse toute cible HTTP. En stdio, `command` doit être un chemin explicite (pas un nom cherché dans `PATH`) qui se résout dans `sandbox/`, `cwd` et chaque argument qui ressemble à un chemin aussi, et `env` ne peut pas définir `PATH`, `LD_*` ni `DYLD_*`. L'image Docker du labo est lancée par `docker`, hors de ce dossier, donc `uv run python main.py --active` s'arrête avant la connexion. Avec le SDK 2.3.0, ce mode ne produit que `ASI07-A4` (info) sur un vrai serveur : `call_tool` n'a pas d'argument de tâche, et `tasks/cancel` et `tasks/get` sont absents. Les attentes du test actif ne bloquent pas la boucle asyncio.

`sandbox/` n'est pas une isolation. Un programme placé dans `sandbox/` tourne avec les droits de ton utilisateur et peut lire ou écrire ailleurs. La contrainte garantit seulement que le scanner ne lance pas autre chose que ce qui est dans ce dossier. Pour isoler un serveur, lance-le dans un conteneur comme le labo.

### ASI08 — OAuth

Aucune requête HTTP. Le document est passé avec `--oauth-metadata fichier.json` et doit être un objet JSON. C'est le document d'un serveur d'autorisation (RFC 8414). La règle signale un `registration_endpoint` sans `initial_access_token_required: true`, et l'absence de `S256` dans `code_challenge_methods_supported`. `redirect_uris` est un champ d'enregistrement client (RFC 7591) : il est vérifié s'il est présent (`*`, `http://` hors loopback, domaine seul), son absence n'est pas un finding. Ce n'est pas une tentative d'enregistrement.

```bash
uv run python main.py --oauth-metadata tests/fixtures/asi08_healthy.json
```

## Ce que le scanner protège

- **Les secrets de la cible.** Dans `findings.json`, sur stdout et dans les messages d'erreur, les valeurs de `env` et `headers` sont remplacées par `***`. Dans `args` et l'URL, les valeurs qui suivent un nom de secret (`--token x`, `--api-key=x`, `GITHUB_TOKEN=x`, `?api_key=x`, `user:pass@`) et toute clé reconnue par ASI04 le sont aussi. Un secret que le serveur renvoie dans une description est masqué de la même façon.
- **Le terminal.** Les noms et textes du serveur sont affichés avec leurs caractères de contrôle échappés (`\u001b`) : une séquence ANSI ou OSC ne peut pas effacer l'écran ni changer le titre. Le stderr d'un serveur stdio ne passe pas en direct : ses 64 derniers Ko sont réaffichés à la fin de la session, ligne par ligne, préfixés par `server:`, masqués et échappés. Les journaux du SDK passent par le même masquage, sauf si tu as configuré `logging` toi-même.
- **Le réseau interne.** Une cible HTTP sur `localhost`, une adresse privée, partagée (`100.64.0.0/10`), réservée, multicast, ou une IPv6 qui embarque une telle IPv4 (mappée, 6to4, Teredo, NAT64) est refusée sans `--allow-private`. Les métadonnées cloud (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`) sont refusées même avec. Chaque requête, redirections comprises, est envoyée à l'IP qui vient d'être vérifiée : un second lookup DNS ne peut pas la détourner. Des identifiants dans `headers` ou l'URL ne partent pas en `http://` vers une adresse publique.
- **Le scan lui-même.** Les listes d'outils, de ressources et de prompts sont suivies page par page, 50 pages au plus. Une liste coupée donne une erreur de scan au lieu d'un rapport propre à tort.

Une config stdio exécute la commande sur ta machine. Ne scanne que des serveurs auxquels tu fais confiance, ou lance-les dans un conteneur.

## Conteneur du scanner

L'image `veilmcp` (`scanner/Dockerfile`) part d'une image Python épinglée par digest, installe `requirements.txt` avec `--require-hashes` et embarque le modèle au commit épinglé. Elle tourne hors ligne (`HF_HUB_OFFLINE=1`) avec l'utilisateur `scanner`, uid 10001. Le code et le modèle appartiennent à root. Seul `/out` est accessible en écriture, et `VEILMCP_OUTPUT` y pointe. L'image n'a ni client Docker ni Node : elle ne lance pas le labo et sert à scanner une cible HTTP déjà démarrée.

```bash
docker build -f scanner/Dockerfile -t veilmcp .
mkdir -p out
```

Sous Linux, avec le réseau de l'hôte :

```bash
docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$PWD/examples/everything-http.json:/config/target.json:ro" \
  -v "$PWD/out:/out" \
  veilmcp --target /config/target.json --allow-private
```

Sous macOS ou Windows, `127.0.0.1` désigne le conteneur, pas l'hôte. Remplace l'adresse de la config par `http://host.docker.internal:3001/mcp` et garde `--allow-private`, car ce nom pointe vers une adresse privée. `--user` fait écrire `out/findings.json` avec ton uid. Sans lui, le dossier monté doit être accessible en écriture à l'uid 10001.

## Scanner ton propre serveur

`--target chemin.json` lit une config, `--target -` lit stdin. Dans un fichier `mcpServers`, `--server nom` choisit l'entrée. Épingle la version du paquet, comme dans `examples/public-servers.json`.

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

HTTP :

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
      "args": ["mcp-server-git@2026.12.5", "--repository", "."]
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

En CI, `--fail-on high` fait échouer le job dès qu'une alerte `high` est trouvée :

```bash
uv run python main.py --target serveur.json --output out/findings.json --fail-on high
```

## Numérotation OWASP

Les identifiants ASI01 à ASI08 de Veilmcp sont antérieurs au [Top 10 for Agentic Applications 2026](https://genai.owasp.org/) de l'OWASP. Ils sont gardés tels quels pour ne pas casser les rapports et les filtres existants. Seuls ASI01 à ASI03 ont le même sens des deux côtés. La correspondance la plus proche :

| Veilmcp | Ce que vérifie la règle | Catégorie OWASP la plus proche |
| --- | --- | --- |
| ASI01 | Injection dans les textes du serveur | ASI01 Agent Goal Hijack |
| ASI02 | Outils à effet sans limite | ASI02 Tool Misuse and Exploitation |
| ASI03 | Session sans authentification | ASI03 Identity and Privilege Abuse |
| ASI04 | Identifiants en clair dans la config | ASI03 Identity and Privilege Abuse |
| ASI05 | Skills tiers piégés | ASI04 Agentic Supply Chain Vulnerabilities |
| ASI06 | Secrets demandés à l'utilisateur | ASI09 Human-Agent Trust Exploitation |
| ASI07 | Tâches sans annulation ni durée | ASI08 Cascading Failures |
| ASI08 | Enregistrement OAuth ouvert, PKCE absent | ASI03 Identity and Privilege Abuse |

## Tests

```bash
uv run pytest
```

Les tests n'utilisent pas le modèle. Ils couvrent les règles, le masquage, le filtre SSRF, le mode actif, le rendu de `report.html` (avec Node, sinon le test est sauté) et `main` de bout en bout, avec un faux client MCP puis un vrai serveur HTTP local.

GitHub Actions vérifie que `uv.lock` et `requirements.txt` sont à jour, contrôle le lint et le formatage avec Ruff, exécute les tests Python avec pytest et les tests du prototype Rust avec `cargo test --locked`, puis audite les dépendances Python (`pip-audit`) et npm (`npm audit`). Les actions sont épinglées par SHA.
