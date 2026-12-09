# Site Veilmcp

Page de présentation du scanner. Elle vit à part du code Python : rien ici n’est importé par `main.py`.

Le texte de l’interface est en français. Les termes techniques restent en anglais (`stdio`, `HTTP`, `finding`, `tool`, `sandbox`). Les chiffres viennent des 15 scans du 3 décembre 2026 sur les exemples du dépôt (`src/scans.ts`), pas d’une série inventée.

## Lancer

```bash
cd site
npm install
npm run dev
```

Vite sert la page sur `http://127.0.0.1:5173`.

## Build

```bash
npm install
npm run build
```

`npm run build` type-check puis écrit le site statique dans `site/dist/`. `npm run preview` le sert sur `http://127.0.0.1:4173`.

## Liens

« Ouvrir le dashboard » pointe vers `/login`. La page de connexion et le dashboard ne font pas partie de ce site.

Le dépôt est [LeBASupreme/mcp-scanner](https://github.com/LeBASupreme/mcp-scanner).

## Hero

La vidéo de fond est le plan Pexels 41136443, « Dramatic Mountain Silhouette at Dusk », de 정규송 Nui MALAMA (licence Pexels). Elle est muette, en boucle, `autoplay`, `playsInline`. `public/hero.jpg` est l’image de secours. Si le visiteur demande moins de mouvement (`prefers-reduced-motion`), la vidéo n’est pas lancée et seule cette image reste.
