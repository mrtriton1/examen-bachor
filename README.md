# Examen Bachor — Site + Serveur

Plateforme de commande d'épreuves pour les élèves du Cameroun.
Le serveur héberge **à la fois le site et l'API** : tu n'as donc qu'une seule chose à déployer.

---

## Ce qu'il fait

- Inscription / connexion (numéro WhatsApp **ou** e-mail + mot de passe **chiffré**)
- Page d'infos de réception avec case obligatoire
- Choix niveau → série → matière → épreuve simple (1 700 FCFA) ou avec corrigé (2 100 FCFA)
- Panier modifiable + 4 moyens de paiement
- Bouton WhatsApp qui ouvre la commande déjà rédigée vers +1 (814) 593-6943
- Historique client (stocké dans la base TiDB)
- Espace administrateur : commandes, utilisateurs, revenus du jour/mois/total, changement de statut
- Sécurité : mots de passe chiffrés (bcrypt), requêtes protégées contre les injections SQL,
  anti-force brute, sessions par jeton (JWT), en-têtes sécurisés (helmet)

---

## Fichiers

```
examen-bachor/
├── server.js          → le serveur (API + connexion base)
├── package.json       → liste des dépendances
├── .env.example       → modèle des variables à configurer
└── public/
    └── index.html     → le site
```

Les tables de la base sont **créées automatiquement** au premier démarrage. Rien à faire à la main.

---

## Déploiement gratuit sur Render

### 1. Mettre le code sur GitHub
- Crée un compte sur **github.com**
- Crée un nouveau dépôt (repository), par ex. `examen-bachor`
- Téléverse-y les fichiers de ce dossier (server.js, package.json, et le dossier public/)
- **N'envoie PAS** de fichier `.env` (il contient des secrets)

### 2. Créer le service sur Render
- Va sur **render.com**, crée un compte gratuit
- Clique **New +** → **Web Service** → connecte ton dépôt GitHub
- Render détecte Node.js automatiquement
  - **Build Command** : `npm install`
  - **Start Command** : `npm start`
- Choisis le plan **Free**

### 3. Configurer les variables d'environnement (Environment)
Ajoute ces variables (les valeurs DB viennent de l'onglet **Connect** de TiDB Cloud) :

| Variable | Valeur |
|---|---|
| `DB_HOST` | l'adresse host de TiDB |
| `DB_PORT` | `4000` |
| `DB_USER` | l'utilisateur TiDB (avec son préfixe) |
| `DB_PASSWORD` | ton mot de passe TiDB |
| `DB_NAME` | `test` |
| `JWT_SECRET` | une longue chaîne secrète au hasard |
| `ADMIN_USER` | l'identifiant admin de ton choix |
| `ADMIN_PASS` | un mot de passe admin solide |

### 4. Déployer
Render installe et lance le site. Tu obtiens une adresse du type
`https://examen-bachor.onrender.com` → **c'est ton site complet**, prêt à l'emploi.

---

## Tester en local (optionnel, sur ordinateur)

1. Installe Node.js (≥ 18)
2. Copie `.env.example` en `.env` et remplis tes vraies valeurs
3. Dans le dossier : `npm install` puis `npm start`
4. Ouvre `http://localhost:3000`

---

## Notes importantes

- L'offre gratuite de Render **met le service en veille** après inactivité : la toute première
  requête après une pause peut prendre ~30 secondes, c'est normal.
- L'espace admin est protégé par `ADMIN_USER` / `ADMIN_PASS` : choisis un mot de passe fort
  et ne le partage avec personne.
- Le site n'autorise **aucun téléchargement de PDF**. Les épreuves sont envoyées manuellement
  par WhatsApp après confirmation du paiement, comme prévu.
