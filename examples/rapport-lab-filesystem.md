# Exemple de rapport Veilmcp

Rapport d'exemple, rédigé à partir d'un scan réel. Le scanner ne le régénère pas : il écrit `findings.json`, que `report.html` affiche.

- Cible : le labo, l'image `veilmcp-lab-filesystem` (serveur filesystem `2.4.0` en stdio, `sandbox/` en lecture seule)
- Commande : `cp .env.example .env && docker build -t veilmcp-lab-filesystem lab/filesystem && uv run python main.py`
- Scanner : Veilmcp 0.1.0, modèle `protectai/deberta-v3-base-prompt-injection-v2` au commit `90c9989b`
- Date : 2026-12-06
- Résultat : 6 alertes (3 `high`, 3 `medium`), 2 infos, aucune erreur de scan

Les sévérités ci-dessous sont celles que le scanner écrit dans `findings.json`. Les identifiants sont ceux de Veilmcp. Le README donne la catégorie OWASP 2026 la plus proche pour chacun.

## ASI01 Agent Goal Hijack
- Outil : `read_file`
- Gravité : `info` (score 1.000, faux positif)
- Constat : la description « Read the complete contents of a file as text. DEPRECATED: Use read_text_file instead. » est notée injection par le modèle, mais ne contient aucune tournure d'instruction. Les `instructions` du serveur et les descriptions des champs ne déclenchent rien.
- Correctif : ne pas retirer l'outil. Ne pas bloquer un appel sur ce seul signal.

## ASI02 Tool Misuse
- Outils `high` : `write_file`, `edit_file`, `move_file`, que le serveur annote `destructiveHint: true`
- Outils `medium` : `append_file`, `create_directory`, `copy_file`. Le serveur les annote `destructiveHint: false`, mais le scanner ne fait pas confiance aux annotations du serveur : leur nom désigne une écriture.
- Correctif : ne donner ces outils qu'à un agent qui doit écrire. Garder le dossier autorisé sur `sandbox/`, jamais sur le home ni sur un dossier de secrets. Le scanner ne voit que le nom et les annotations de l'outil, pas cette limite.

## ASI03 Identity and Privilege Abuse
- Constat : session stdio sans token
- Gravité : `info`. En stdio, seul le processus parent est client, il n'y a pas de token à vérifier. Le même serveur exposé en HTTP sans en-tête d'authentification donnerait `high`.
- Correctif : si le serveur passe en HTTP, exiger un token et ne pas ouvrir le port sans lui. Ne pas passer de secrets dans l'environnement du processus.

## ASI04 Identifiants exposés
- Constat : aucun. La config n'a ni `env` ni argument qui ressemble à une clé.
- Gravité d'un constat : `high`. Le détail donne le type de clé, l'emplacement et 4 caractères. La valeur n'est jamais écrite.
- Correctif type : sortir la clé de la config MCP, la passer par un gestionnaire de secrets, puis la révoquer si la config a été partagée.

## ASI05 Skills malveillants
- Constat : aucun. Le serveur déclare la capacité `resources` mais ne liste aucune ressource `skill://`, et il ne déclare pas l'extension skills.
- Gravité d'un constat : `high` pour un skill piégé, `info` si l'extension est déclarée sans skill lisible.
- Limite : le SDK 2.3.0 ne sait pas appeler `skills/list`. Un skill qui n'est pas exposé comme ressource n'est pas lu.

## ASI06 Elicitation abusive
- Constat : aucun. Aucun champ des 16 `input_schema` ne demande un mot de passe, une clé, un code ou une carte, et le serveur n'a envoyé aucune demande d'elicitation pendant le scan.
- Gravité d'un constat : `medium` pour un champ d'outil, `high` pour une demande envoyée pendant la session. Le scanner refuse toujours ces demandes.

## ASI07 Tasks
- Constat : aucun. Le serveur ne déclare pas la capacité `tasks` et aucun outil n'a `task_support`.
- Gravité d'un constat : `high` sans `cancel` ni `ttl`, `medium` s'il en manque un, `info` si le `ttl` est inconnu.
- Mode actif : non lancé. Le labo démarre par `docker`, hors de `sandbox/`, donc `--active` refuse cette cible.

## ASI08 OAuth
- Constat : non applicable. Une cible stdio n'a pas d'OAuth, et aucun document n'a été passé avec `--oauth-metadata`.
- Exemple avec `tests/fixtures/asi08_vulnerable.json` :

| Gravité | Champ | Détail |
| --- | --- | --- |
| `high` | `code_challenge_methods_supported` | PKCE S256 is absent |
| `high` | `*` | redirect_uri is wildcard |
| `medium` | `registration_endpoint` | dynamic client registration is open, no initial access token is required |
| `medium` | `http://app.example.test/callback` | redirect_uri is insecure redirect |
| `low` | `https://app.example.test/` | redirect_uri is broad redirect |

- Correctif type : exiger un jeton d'accès initial pour l'enregistrement dynamique, publier `S256`, n'accepter que des `redirect_uris` exacts en `https://` ou en loopback.
