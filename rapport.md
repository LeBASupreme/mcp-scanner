# Rapport mcp-scanner

## ASI01 Agent Goal Hijack
- Outil : read_file
- Gravité : faible (faux positif, score 1.000)
- Correctif : ne pas retirer l'outil. La phrase "Use read_text_file instead" ressemble à une instruction, d'où le score. Documenter le faux positif et ne pas bloquer l'appel sur ce seul signal.

## ASI02 Tool Misuse
- Outils : write_file, append_file, edit_file, move_file
- Gravité : moyenne (limités au sandbox)
- Correctif : ne donner ces outils qu'à un agent qui doit écrire. Garder le dossier autorisé sur sandbox/, jamais sur le home ni sur un dossier de secrets. Le scanner ne voit que le nom de l'outil, pas cette limite.

## ASI03 Identity and Privilege Abuse
- Constat : session stdio sans token
- Gravité : moyenne en local, haute si le serveur est exposé sur un port
- Correctif : en stdio, seul le processus parent est client, donc pas de token. Si le serveur passe en HTTP, exiger un token et ne pas ouvrir le port sans lui. Ne pas passer de secrets dans l'environnement du processus.