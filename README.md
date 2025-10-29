# 🚀 ShimCacheDatabaseParser


**WinToolsSuite Serie 3 - Forensics Tool #22**

## 📋 Description

ShimCacheDatabaseParser est un outil forensique spécialisé pour parser et analyser l'AppCompatCache (Shimcache) de Windows. Le ShimCache enregistre tous les exécutables lancés ou présents sur le système, même s'ils n'ont jamais été exécutés. C'est un artefact crucial pour la détection de malware persistant et l'investigation forensique.


## ✨ Fonctionnalités

### Parsing Multi-Versions Windows
- **Windows XP/2003** : Format NT 5.2 (signature `0xBADC0FFE`)
- **Windows Vista/7** : Format NT 6.0/6.1 (signature `0xBADC0FEE`)
- **Windows 8/8.1** : Format NT 6.2/6.3 (signature `0xBADC0FEE`)
- **Windows 10/11** : Format NT 10.0 (signature `0x34` ou `0x30`)

### Extraction de Métadonnées
- **Path** : Chemin complet de l'exécutable
- **File Size** : Taille du fichier (en bytes, KB, MB, GB)
- **Last Modified Time** : Timestamp de dernière modification (FILETIME)
- **Exec Flag** : Indicateur d'exécution (Win7/8 seulement)
- **Insert Order** : Ordre d'insertion dans le cache (LRU - Least Recently Used)

### Détection Automatique de Suspicion
L'outil analyse automatiquement les chemins et marque comme suspects :
- **Répertoires TEMP** : `\Temp\`, `\Tmp\`, `\AppData\Local\Temp\`
- **Répertoire Downloads** : `\Downloads\`
- **ProgramData** : `\ProgramData\` (rare pour exécutables légitimes)
- **Users Public** : `\Users\Public\`
- **Extensions suspectes** : `.tmp.exe`, `.temp.exe`
- **Noms usurpés** : `svchost.exe` hors `\System32\`, `csrss.exe` hors `\System32\`

### Interface Graphique
- **ListView 7 colonnes** :
  - **Ordre** : Position dans le cache LRU
  - **Chemin Exécutable** : Path complet
  - **Taille** : Taille formatée lisible
  - **Last Modified** : Date/heure de modification
  - **Exec Flag** : Indicateur d'exécution (si disponible)
  - **Suspect** : Marqueur automatique (SUSPECT/OK)
  - **Notes** : Raison de la suspicion

- **Fonctionnalités** :
  - **Parser Shimcache** : Extraction depuis le registre
  - **Trier Chronologique** : Tri par date de modification
  - **Rechercher Path** : Recherche dans les chemins
  - **Exporter CSV** : Export complet UTF-8

### Export et Logging
- **Export CSV UTF-8** avec BOM
- **Colonnes** : Ordre, CheminExec, Taille, LastModified, ExecFlag, Suspect, Notes
- **Logging automatique** : `ShimCacheDatabaseParser.log`


## Architecture Technique

### Clé Registry
```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache
```

**Important** : Nécessite droits administrateur pour accès.

### Format Binaire Windows 10

```
[Header - 48 bytes]
  +0x00 : DWORD magic (0x34 ou 0x30)
  +0x04 : DWORD entry count (peut être imprécis)
  +0x08 : ...

[Entry 1]
  +0x00 : WORD path length (en bytes)
  +0x02 : WCHAR[] path (Unicode)
  +0x.. : padding (alignement 4 bytes)
  +0x.. : FILETIME last modified (8 bytes)
  +0x.. : DWORD file size (4 bytes)

[Entry 2]
  ...
```

### Format Binaire Windows 7/8

```
[Header - 128 bytes]
  +0x00 : DWORD magic (0xBADC0FEE)
  +0x04 : DWORD entry count
  +0x08 : ...

[Entry 1]
  +0x00 : WORD path length
  +0x02 : WORD max path length
  +0x04 : DWORD path offset (relatif)
  +0x08 : FILETIME last modified (8 bytes)
  +0x10 : DWORD exec flags (bit 0x02 = executed)
  +0x14 : DWORD file size
  +0x18 : FILETIME last update (8 bytes)

[Entry 2]
  ...

[Strings Section]
  Path strings en Unicode
```

### Algorithme de Parsing

1. **Ouverture clé registry**
   - `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`
   - Lecture de la valeur binaire `AppCompatCache`

2. **Détection de version**
   - Lecture des 4 premiers bytes (magic number)
   - Sélection du parser approprié (Win10, Win7, ou fallback)

3. **Parsing des entrées**
   - Itération sur les entrées selon le format
   - Extraction des métadonnées
   - Reconstruction des paths (offset ou inline)

4. **Analyse de suspicion**
   - Vérification des chemins contre patterns suspects
   - Marquage automatique et génération de notes

5. **Affichage dans ListView**
   - Population de toutes les colonnes
   - Formatage lisible (tailles, dates)

### LRU Cache (Least Recently Used)

Le ShimCache est un **cache LRU** :
- Taille limitée (environ 512-1024 entrées selon version Windows)
- Les entrées les plus anciennes sont évincées
- L'ordre d'insertion reflète l'activité récente
- **Important** : Ordre ≠ ordre chronologique d'exécution

**Interprétation forensique** :
- Ordre #0 = entrée la plus récemment insérée
- Ordre élevé = entrée ancienne (peut être évincée)

### Threading
- **Worker thread** pour parsing (opération I/O intensive)
- **UI thread** reste réactive
- **Message WM_USER + 1** pour signaler fin de parsing

### RAII
- **RegKey** : Wrapper RAII pour `HKEY`
  - Fermeture automatique via `RegCloseKey`


## 🚀 Utilisation

### Scénario 1 : Détection de Malware

**Contexte** : Infection suspectée, recherche d'artefacts

1. **Lancer l'outil en Administrateur**
   - Clic droit > "Exécuter en tant qu'administrateur"

2. **Cliquer "Parser Shimcache"**
   - Extraction automatique depuis le registre
   - Affichage de toutes les entrées

3. **Trier par "Suspect"**
   - Cliquer sur la colonne "Suspect"
   - Examiner toutes les entrées marquées "SUSPECT"

4. **Analyser les chemins suspects**
   - `C:\Users\...\Downloads\malware.exe` → Suspect
   - `C:\Windows\Temp\update.exe` → Suspect
   - `C:\ProgramData\svchost.exe` → Très suspect

5. **Exporter pour analyse approfondie**
   - Cliquer "Exporter CSV"
   - Import dans Excel/SIEM pour corrélation

### Scénario 2 : Timeline d'Activité

**Objectif** : Reconstruire l'ordre d'exécution des programmes

1. **Parser Shimcache**

2. **Cliquer "Trier Chronologique"**
   - Tri par "Last Modified" (plus récent en premier)

3. **Analyser la séquence**
   - Identifier les pics d'activité
   - Corréler avec événements système

**Exemple** :
```
20/03/2024 14:23:15 - C:\Windows\System32\cmd.exe
20/03/2024 14:23:18 - C:\Users\John\Downloads\tool.exe
20/03/2024 14:23:45 - C:\Windows\System32\net.exe
```
→ Séquence suspecte : cmd → outil téléchargé → net.exe (reconnaissance réseau)

### Scénario 3 : Recherche d'Outil Spécifique

**Contexte** : Recherche de PSExec, Mimikatz, ou autre outil d'attaque

1. **Parser Shimcache**

2. **Entrer le nom dans "Rechercher"** :
   - `psexec`
   - `mimikatz`
   - `cobalt`

3. **Cliquer "Rechercher Path"**
   - Navigation automatique vers la première occurrence
   - Répéter pour toutes les occurrences

### Scénario 4 : Analyse Post-Incident

**Contexte** : Ransomware a chiffré le système

**ShimCache peut révéler** :
- L'exécutable initial du ransomware (même supprimé après)
- Les outils de reconnaissance exécutés avant
- Les utilitaires de suppression de traces

**Méthodologie** :
1. Parser Shimcache
2. Trier chronologique
3. Identifier les exécutables autour de l'heure de l'incident
4. Croiser avec Event Logs, Prefetch, UserAssist

### Scénario 5 : Lateral Movement

**Détection** : Attaquant utilise PsExec ou WMI pour mouvement latéral

**Indicateurs dans ShimCache** :
- `C:\Windows\psexesvc.exe` (service PsExec)
- `C:\Windows\System32\wbem\WMIC.exe`
- `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Exécutables dans `C:\Windows\Temp\` (déposés par attaquant)

**Timeline** :
```
Ordre | Chemin                                      | Suspect
- -----|---------------------------------------------|--------
#42   | C:\Windows\psexesvc.exe                     | OK
#45   | C:\Windows\Temp\beacon.exe                  | SUSPECT
#47   | C:\Windows\System32\WMIC.exe                | OK
```


## 🚀 Cas d'Usage Forensique

### 1. Preuve d'Existence d'un Fichier
- **Problème** : Fichier supprimé, aucune trace sur disque
- **Solution** : ShimCache conserve le chemin même après suppression
- **Légal** : Admissible comme preuve d'existence

### 2. Détection de Rootkit
- **Problème** : Rootkit cache son exécutable
- **Solution** : ShimCache enregistré avant que le rootkit soit actif
- **Exemple** : `C:\Windows\System32\drivers\malware.sys` dans ShimCache

### 3. Attribution de Malware
- **Problème** : Identifier la source d'infection
- **Solution** : Chercher exécutables dans Downloads/, média amovibles
- **Exemple** : `E:\AutoRun.exe` (clé USB infectée)

### 4. Détection de Persistence
- **Problème** : Malware revient après redémarrage
- **Solution** : Chercher exécutables dans `\Startup\`, `\AppData\Roaming\`
- **Exemple** : `C:\Users\...\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\malware.exe`

### 5. Living off the Land (LOLBins)
- **Détection** : Attaquant utilise outils Windows légitimes
- **Indicateurs** :
  - `certutil.exe` (download de fichiers)
  - `bitsadmin.exe` (download)
  - `regsvr32.exe` (execution de DLL malveillantes)
  - `mshta.exe` (execution de scripts HTA)
  - `rundll32.exe` (execution de DLL)

**Analyse** : Fréquence anormale ou timestamps suspects


## Exec Flag : Signification

### Windows 7/8/8.1
Le **Exec Flag** (bit 0x02) indique si le fichier a été **réellement exécuté**.

- **Exec Flag = Oui** : Fichier exécuté au moins une fois
- **Exec Flag = Non** : Fichier présent sur le système mais jamais exécuté

**Cas où Exec Flag = Non** :
- Fichier copié mais pas lancé
- Fichier scanné par explorateur Windows
- DLL chargée par un autre processus

### Windows 10/11
Le **Exec Flag a été supprimé** dans Windows 10+.
- Toutes les entrées sont enregistrées sans distinction d'exécution
- Compenser avec d'autres artefacts : Prefetch, UserAssist, BAM/DAM


## Limitations et Considérations

### Limitations Techniques
1. **Taille limitée** : Cache LRU, entrées anciennes évincées
2. **Pas de ligne de commande** : Seulement le chemin de l'EXE
3. **Pas de PID** : Impossible de corréler avec processus
4. **Pas de compte utilisateur** : Pas d'info sur quel user a exécuté
5. **Flush non immédiat** : Écrit sur disque au shutdown/reboot

### Considérations Forensiques
1. **Ordre ≠ chronologie** : LRU cache, ordre peut être trompeur
2. **Présence ≠ exécution** : Un fichier peut être dans le cache sans exécution (sauf Exec Flag)
3. **Suppression** : Entrées persistent même après suppression du fichier
4. **Contamination** : Outils forensiques ajoutent aussi des entrées

### Faux Positifs
1. **Outils légitimes dans Temp** : Certains installers utilisent Temp
2. **ProgramData** : Certaines applications légitimes s'installent là
3. **Downloads** : Fichiers téléchargés légitimes

### Contournements Possibles
1. **Attaquant averti** : Peut effacer le ShimCache (nécessite admin + reboot)
2. **Fileless malware** : Pas d'exécutable sur disque = pas de ShimCache
3. **Exécution in-memory** : Pas de fichier physique


## Évolutions Futures

### Fonctionnalités Planifiées
1. **Vérification de signature** :
   - Validation Authenticode de chaque exécutable
   - Marquage automatique des non-signés comme suspects

2. **VirusTotal integration** :
   - Calcul de hash (MD5/SHA256) de chaque fichier (si présent)
   - Requête VirusTotal API pour détection de malware

3. **Timeline multi-sources** :
   - Fusion avec Prefetch, UserAssist, BAM/DAM
   - Timeline unifiée d'exécution

4. **Base de données de signatures** :
   - Liste de malware connus (noms, paths)
   - Scoring de suspicion automatisé

5. **Export avancé** :
   - Format JSON pour SIEM
   - Format MACB (plaso) pour timeline forensique

### Améliorations Techniques
1. **Support complet de toutes versions Windows** :
   - Windows XP/2003 (format NT 5.2)
   - Windows Server 2008+ (formats spécifiques)

2. **Parsing résilient** :
   - Récupération sur corruption partielle
   - Reconstruction de données fragmentées

3. **Visualisation** :
   - Timeline graphique
   - Heatmap d'activité par répertoire


## Compilation

### Prérequis
- Visual Studio 2019 ou supérieur
- Windows SDK 10.0 ou supérieur
- Architecture : x86 ou x64

### Build
```batch
go.bat
```

### Fichiers Générés
- `ShimCacheDatabaseParser.exe` (exécutable principal)
- `ShimCacheDatabaseParser.log` (log runtime)


## Permissions

**Important** : L'outil nécessite **droits administrateur** pour accéder à la clé registry HKLM.

### Lancer en Administrateur
1. Clic droit sur `ShimCacheDatabaseParser.exe`
2. "Exécuter en tant qu'administrateur"

### Erreur de Permissions
Si vous obtenez "Impossible d'ouvrir la clé AppCompatCache" :
- Cause : Pas de droits admin
- Solution : Relancer en administrateur


## Références Techniques

### Documentation
- [AppCompatCache Forensics](https://www.fireeye.com/content/dam/fireeye-www/services/freeware/shimcache-whitepaper.pdf)
- [Shimcache Parser by Mandiant](https://github.com/mandiant/ShimCacheParser)
- [SANS DFIR - ShimCache Analysis](https://www.sans.org/blog/shim-cache-forensics/)

### Outils Similaires
- **ShimCacheParser (Mandiant)** : Python script pour parsing
- **AppCompatCacheParser (Zimmerman)** : CLI tool avancé
- **Registry Explorer** : GUI avec support ShimCache intégré

### Format Binaire
- **Documentation Mandiant** : Whitepaper complet sur le format
- **Reverse engineering** : Analyse des versions Windows
- **Evolution** : Changements majeurs à chaque version Windows


## 🔒 Sécurité et Bonnes Pratiques

### Données Sensibles
ShimCache contient :
- Liste complète des exécutables du système
- Chemins potentiellement sensibles
- Timeline d'activité système

### Recommandations
1. **Protection des exports** : Chiffrer les CSV
2. **Accès restreint** : Limiter qui peut exécuter l'outil
3. **Chain of custody** : Documenter toutes les analyses
4. **Logging** : Conserver les logs d'analyse


## 🔧 Troubleshooting

### Problème : "Impossible d'ouvrir la clé AppCompatCache"
- **Cause** : Permissions insuffisantes
- **Solution** : Exécuter en tant qu'Administrateur

### Problème : "Format ShimCache non reconnu"
- **Cause** : Version Windows non supportée ou corruption
- **Solution** : Vérifier la version Windows, tenter export manuel de la clé

### Problème : "Peu d'entrées trouvées"
- **Cause** : Cache récemment vidé ou système peu utilisé
- **Solution** : Normal sur systèmes fraîchement installés

### Problème : "Parsing très lent"
- **Cause** : Cache volumineux (> 100 MB sur systèmes anciens)
- **Solution** : Patience, parsing en thread background


## 📄 Licence

MIT License - WinToolsSuite Project


## 👤 Auteur

WinToolsSuite Development Team


## 📝 Changelog

### Version 1.0 (2025)
- Version initiale
- Support Windows 7 à Windows 11
- Détection automatique de suspicion
- Export CSV UTF-8
- Interface française
- Logging complet
- Recherche et tri


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>