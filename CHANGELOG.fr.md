# Nouveautés de NetScout

Ce fichier est affiché tel quel dans « Nouveautés » : un titre « ## » par version,
puis une ligne « - » par changement. Version anglaise : CHANGELOG.md.

## 0.9.2 — 24 décembre 2026

- Diagnostic : la durée d'une coupure est désormais mesurée jusqu'à la première réponse de l'appareil après la coupure. Avant, une coupure de 5 secondes pouvait s'afficher comme « 1,0 s ».
- Réseau du client : la fenêtre explique à quoi sert le nom donné à un réseau.
- Rapport PDF : les titres et les en-têtes de tableau ne restent plus seuls en bas de page.
- Rapport de réseau en anglais : le nom de fichier proposé contient désormais la date complète.
- Windows : dans une petite fenêtre, le message qui signale une alerte possible du pare-feu pendant la création d'un rapport s'affiche en entier.
- Windows : l'installation et la désinstallation ne retirent que les règles de pare-feu de NetScout, même si un autre programme utilise une règle du même nom.
- Arch Linux : le paquet inclut la liste des licences de ses composants.

## 0.9.1 — 23 décembre 2026

- Rapport PDF : dans la liste des appareils, un nom, un fabricant, des services ou un système trop longs passent à la ligne au lieu d'être coupés.
- Exports CSV du tableau et du rapport de réseau : Excel reconnaît maintenant les accents. L'import d'une liste accepte aussi un fichier texte enregistré en « UTF-8 avec BOM ».
- Petits écrans : dans une fenêtre interne, Échap et Tab répondent toujours, même quand le champ choisi est sorti de l'écran pendant le défilement. Avant, Échap ne fermait plus la fenêtre et Tab passait à celle de derrière.
- Écran tactile : dans le journal de la surveillance, la liste des coupures et les résultats d'un scan de ports, le premier glissement au doigt après l'utilisation de la souris fait maintenant défiler la liste.
- Un débit comme « 1 Gbit/s » n'est plus coupé en fin de ligne.
- Windows : l'icône de NetScout est plus nette dans le titre de la fenêtre et dans la barre des tâches.
- Windows : le pare-feu peut afficher une alerte lors d'une recherche de serveurs DHCP, y compris lors de la création d'un rapport de réseau. NetScout vous en prévient. Lors d'une installation avec les droits administrateur, l'installateur ajoute une règle qui permet à NetScout de recevoir les réponses DHCP sur les réseaux classés Privé ou Domaine. Sur un réseau classé Public, ou avec la commande `netscout-cli`, cette règle ne s'applique pas : l'alerte peut encore s'afficher à la première recherche. La règle est retirée à la désinstallation.

## 0.9.0 — 23 décembre 2026

- Nouvelle interface : une barre à gauche remplace les menus. Elle réunit les outils, l'import, l'export, le rapport de réseau et les réglages. Quand la fenêtre manque de hauteur, l'import d'une liste, l'export du tableau et le rapport de réseau sont regroupés sous « Importer / Exporter ». Quand la fenêtre est étroite, seules les icônes restent, avec leur nom au survol. F10 place le focus sur la barre latérale. Sous Windows, Alt seul n'ouvre plus de menu.
- Windows Server : NetScout démarre désormais même sans la fonctionnalité « Service de réseau local sans fil ». Si `wlanapi.dll` était absente, les versions 0.6.0 à 0.8.0 ne démarraient ni dans l'interface graphique ni en ligne de commande. Sans cette fonctionnalité, NetScout n'affiche ni le nom du réseau Wi-Fi ni la force du signal. Windows 10 et 11 n'étaient pas concernés par ce problème de démarrage.
- Windows Server 2016 : NetScout peut désormais détecter un appareil qui ne répond ni au ping ni à l'ARP, mais qui renvoie un refus de connexion sur un port testé.
- Nouvelles versions : NetScout signale désormais les nouvelles versions. Vous pouvez désactiver cette vérification dans Réglages › Nouvelles versions.
- Confirmation des actions sensibles : NetScout demande confirmation avant d'effacer l'historique, d'oublier un réseau, de retirer un favori qui a un nom ou une note, de redémarrer ou d'éteindre un appareil.
- Petits écrans : la fenêtre s'ouvre dans la zone disponible de l'écran, et les titres du tableau restent au-dessus de leurs colonnes quand on le fait défiler vers la droite. Quand la fenêtre est étroite, la fiche remplace le tableau. Appuyez sur Échap pour revenir au tableau.
- Échap ferme la fenêtre interne ouverte sans arrêter le scan. Dans Réglages, Surveillance et Réseau du client, NetScout demande quoi faire des changements non enregistrés. Avant, un clic à côté de la fenêtre les perdait.
- Tableau au clavier : Tab y mène, les flèches choisissent un appareil, Entrée ouvre sa fiche et Échap la ferme.
- « Tous », « En ligne » et « Favoris » remplacent les cases « En ligne seulement » et « Favoris seulement ». Quand le tableau est vide, NetScout dit pourquoi et quoi faire.
- Fiche d'un appareil : les actions les plus utiles sont en haut, et toutes les autres sous « Autres ».
- Tableau : pour un appareil sans nom, NetScout affiche en gris le nom du système NAS détecté ou « Imprimante », selon le cas. Ce repère n'entre ni dans les exports ni dans les noms enregistrés. « Linux, macOS ou mobile (probable) » s'y abrège en « Linux, macOS, mobile ? » ; la fiche et les exports gardent le texte complet.
- Réglages : les réglages techniques (sondes, ports, ARP, Wake-on-LAN, imprimantes) sont repliés sous « Avancé », en bas de la fenêtre.
- L'état de la surveillance est maintenant un vrai bouton, les exemples dans les champs vides commencent par « Ex. : », et le bouton principal de « Serveurs DHCP » est « Chercher ».

## 0.8.0 — 14 décembre 2026

- NetScout est disponible en français et en anglais. L'installateur demande la langue, et Outils › Réglages › Langue passe tout de suite de Langue du système à Français ou English. Avec « Langue du système », NetScout est en français sur un système en français, en anglais sinon.
- Ligne de commande : `netscout-cli` parle la même langue que NetScout. `--lang fr` ou `--lang en` la choisit pour une commande ; `--help` est traduit aussi. Les modes de surveillance s'écrivent en français comme avant ou en anglais (`fast`, `normal`, `low-traffic`, `custom`), et `debit receive` et `debit send` équivalent à `debit recevoir` et `debit envoyer`.
- Les sorties texte et les rapports de réseau suivent la langue choisie. En anglais, les dates donnent le mois en lettres, par exemple « 14 Dec 2026 10:30 ». Les en-têtes des CSV de la liste et du diagnostic ne changent pas, ni les clés JSON et les codes de sortie ; la colonne heure du CSV du diagnostic garde son format. Certaines valeurs de la liste sont traduites, comme le statut (« Online » en anglais pour « En ligne ») et la détection (« ARP only » pour « ARP seul »), et le CSV du rapport traduit aussi ses en-têtes. Pour lire la liste dans un script, utilisez `netscout-cli --json`. Pour un rapport CSV dans une langue prévisible, ajoutez `--lang fr` ou `--lang en` à la commande qui le génère.
- Surveillance : quand un autre appareil reprend l'adresse IP d'un appareil parti, la sonde de suivi les distingue désormais par leur adresse MAC. L'ancien appareil n'est plus maintenu en ligne par les réponses du nouveau, et ne revient plus quand le nouveau revient.
- Surveillance : sans balayage ARP (`--no-arp`, ARP désactivé dans les réglages, ou Linux sans le helper ARP), un nouvel appareil pouvait apparaître brièvement hors ligne après avoir repris une adresse IP qu'un autre appareil venait de libérer. Cela arrivait quand le nouvel appareil ne répondait pas au ping. NetScout le garde désormais en ligne dans ce cas si le système d'exploitation indique une adresse MAC différente de celle de l'appareil précédent.

## 0.7.1 — 13 décembre 2026

- Surveillance : un appareil parti passe « Hors-ligne » plus près du délai réglé. Sur notre réseau de test, avec un délai réglé à 10 s, NetScout a signalé l'appareil hors ligne après 10 à 11 s sans réponse, contre 15 à 22 s auparavant.
- Surveillance : quand un scan détecte qu'un autre appareil a repris l'adresse IP d'un appareil parti, les réponses du nouveau ne maintiennent plus l'ancien en ligne. L'ancien passe « Hors-ligne » après le délai réglé.
- Ligne de commande : `--report` refuse, avant de lancer le scan, un fichier dont l'extension n'est pas .pdf, .html, .htm ou .csv. Avant, `rapport.txt` recevait un PDF. Sans extension, le rapport reste en PDF.
- Windows : si l'interface de NetScout ne peut pas démarrer, une boîte de dialogue signale l'erreur et indique le chemin de `crash.log` si l'erreur a pu y être enregistrée. Avant, rien ne s'affichait et le double-clic semblait sans effet.

## 0.7.0 — 7 décembre 2026

- Surveillance : le délai avant « hors ligne » se règle en secondes, 10 s par défaut (de 10 s à 24 h). La sonde de suivi passe toutes les 5 s et décide du départ après deux sondes sans réponse. À la première ouverture de la 0.7.0, un délai réglé à 5 minutes passe à 10 s, même s'il avait été choisi à la main, et une sonde de suivi à 10 s passe à 5 s. Toute autre valeur est gardée. Un départ suivi d'un retour en moins de 2 minutes compte comme une micro-coupure.
- « Hors-ligne » en rouge pour un appareil connu qui ne répond plus (départ pendant la surveillance, favori absent) : dans la liste, même avec « En ligne seulement », dans la fiche, le journal, les notifications, les exports et la ligne de commande. Une adresse sans appareil s'affiche « Libre », en gris.
- Rapport de réseau (Fichier › Rapport de réseau…, bouton « Rapport… » de la surveillance, `netscout-cli --report` et `netscout-cli watch --report`) en PDF, HTML ou CSV : résumé en mots simples, fiche du réseau et second serveur DHCP, nouveautés, chronologie des connexions et déconnexions, appareils instables (coupures, temps hors ligne, pertes et temps de réponse) avec le critère, conflits d'adresses, appareils en ligne et adresses libres. Il lit le journal : il marche aussi pendant une surveillance en tâche de fond. Il remplace le rapport PDF du client.
- L'alerte « appareil instable » donne les pertes et le temps de réponse relevés par la sonde de suivi.
- Une pastille « Surveillance active » (ou « tâche de fond ») ou « Surveillance arrêtée » est toujours visible dans la fenêtre, et le titre de la fenêtre l'indique. Un clic ouvre la surveillance.
- Réglages : la barre de progression bleue peut aller en bas de la fenêtre, au-dessus de la barre d'état (en haut par défaut).
- Correctif : fermer NetScout pendant une surveillance ne provoque plus d'erreur.

## 0.6.1 — 3 décembre 2026

- Scan plus rapide sur le réseau local avec le mode ARP (Linux) : quand le balayage ARP est assez sûr, NetScout déclare vides les adresses restées muettes sans attendre le ping et le TCP. Il fait au moins trois passages et mesure combien de requêtes se perdent ; sur un lien qui en perd, il ajoute des passages, jusqu'à huit. S'il doute encore, le ping et le TCP décident comme avant : le gain ne s'applique donc que sur un réseau sans perte. Sur notre réseau de test, un /24 est passé de 7 à 3 s et un /22 de 28 à 6 s, avec les mêmes appareils trouvés qu'en 0.6.0. Derrière un routeur, sans le mode ARP ou sous Windows, rien ne change.
- Surveillance du réseau : la fenêtre est allégée. Il reste une ligne courte sous chaque réglage, et l'explication complète s'ouvre avec le bouton « ? » à côté de son titre.

## 0.6.0 — 2 décembre 2026

- Fiche du réseau sous l'en-tête : passerelle, DNS, serveur DHCP (ou adresse fixe), débit du lien, et pour le Wi-Fi le réseau et la force du signal. L'IP publique s'affiche en option (Réglages, désactivée par défaut : c'est une requête à OpenDNS, sur internet).
- Scan › Serveurs DHCP… : NetScout demande une seule fois qui distribue des adresses, sans accepter d'offre ni prendre de bail. Plus d'un serveur répond : alerte (une deuxième box branchée par erreur, par exemple). Le dialogue dit ce qui est envoyé.
- Conflits d'adresses : quand deux appareils répondent pour la même IP au balayage ARP, un encadré rouge le signale dans les détails.
- Scan › Adresses libres… : les adresses sans réponse de la plage scannée, à copier, pour choisir une IP fixe. Une adresse « libre » peut être celle d'un appareil éteint, et une adresse de la plage DHCP peut être distribuée plus tard.
- Titre de la page web des appareils (« TP-Link Archer C6 », « HP LaserJet ») : il nomme les appareils sans nom. HTTP et HTTPS, certificat non vérifié, sans identifiants. Réglage « titres web ».
- Scan de ports d'un appareil (Outils, ou « Scanner les ports… » depuis un appareil) : ports 1 à 1024 ou une liste, un seul appareil à la fois. La CLI refuse 0.0.0.0, la diffusion, la multidiffusion, et une adresse hors du réseau local sans `--outside-lan`.
- Imprimantes : niveau d'encre ou de toner et compteur de pages, lus par SNMP en lecture seule. Communauté « public » par défaut, modifiable dans les réglages.
- Scan › Réseau du client… : nommez le réseau (« Cabinet Dupont »). NetScout le reconnaît à la visite suivante par la MAC de sa passerelle, avec ses favoris.
- Fichier › Rapport PDF du client… : un rapport au nom du client, dans le style de ScanDisk, avec les nouveautés depuis la dernière visite et la liste des appareils. Limite : le PDF utilise la police standard Helvetica (jeu Windows-1252), donc un caractère hors de ce jeu, comme un idéogramme ou un emoji dans un nom, s'y écrit « ? ».
- Scan › Partages du réseau… : les partages disque de tous les serveurs et NAS du scan, à copier pour un inventaire, avec « Analyser avec ScanDisk ». Le bouton « ScanDisk » est aussi dans les partages de la fiche d'un appareil.
- Outils › Test de débit… : le débit réel entre deux PC du réseau local, dans les deux sens. Le PC qui reçoit attend seulement à la demande, avec un code à 6 chiffres, et s'arrête tout seul. L'installateur Windows (avec droits administrateur) ouvre le pare-feu pour NetScout sur les réseaux privés seulement.
- Ligne de commande : `--network`, `--public-ip`, `--dhcp`, `--free`, `--no-titles`, `--pdf`, et les commandes `ports`, `printer`, `shares`, `scandisk` et `debit`.

## 0.5.1 — 2 décembre 2026

- Surveillance : les durées se saisissent en clair, en secondes, minutes ou heures (« 90 », « 2 min 30 », « 1 h »), pour l'intervalle personnalisé, le délai avant « déconnecté », la fenêtre des micro-coupures et la sonde de suivi. La valeur comprise s'affiche à côté (« soit 2 min 30 s »).
- Sonde de suivi : le trafic annoncé compte aussi la requête ARP envoyée à chaque appareil qui ignore le ping, et cet ordinateur n'est plus sondé.
- Diagnostic d'un appareil : un premier ping perdu ne fait plus passer en TCP pour de bon. NetScout bascule après 3 pings perdus d'affilée, et revient au ping dès que l'appareil y répond.
- Les boîtes de dialogue prennent le clavier à l'ouverture : l'adresse du diagnostic se tape directement, et les touches ne vont plus à la barre de saisie de la fenêtre principale.
- Sur un petit écran (1024 × 768), la fenêtre s'ouvre à sa taille, au lieu de dépasser à droite et en bas.
- Après une mise à jour, ce message liste toutes les nouveautés depuis la version utilisée jusque-là, et non plus seulement la dernière.
- En cas de plantage, un rapport est écrit dans crash.log, dans le dossier des données.
- Paquets Linux : la fenêtre ne s'ouvrait pas sous X11 sans libxkbcommon-x11, libx11, libxcursor, libxi et libxrandr, désormais installées avec NetScout.
- Accords corrigés : « 1 sonde, 1 réponse », « 1 appareil présent », « 1/1 adresse sondée ».

## 0.5.0 — 1er décembre 2026

- Appareils instables : la surveillance repère les micro-coupures, quand un appareil présent ne répond plus, ni au ping ni à l'ARP, puis revient en moins de 2 minutes. Par défaut, 3 micro-coupures en 10 minutes (réglable) déclenchent un événement « instable » dans le journal et une notification. Un ping perdu seul ne compte pas si l'appareil répond toujours à l'ARP.
- Sonde de suivi des appareils présents toutes les 10 secondes (réglable de 5 à 60) ; la fenêtre indique le trafic qu'elle représente. Décocher la détection la coupe.
- Diagnostic d'un appareil (clic droit, panneau de détails ou Outils › Diagnostic d'un appareil…) : une sonde toutes les 0,5 à 10 secondes, graphique de latence et de pertes, disponibilité, latence minimale, moyenne et maximale, liste des coupures avec leur heure, leur durée et les sondes perdues, export CSV.
- Ligne de commande : netscout-cli monitor <ip> pour le même diagnostic, avec un bilan des coupures ; netscout-cli watch accepte --unstable, --unstable-window, --followup et --no-instability.

## 0.4.0 — 1er décembre 2026

- Surveillance du réseau (Scan › Surveillance du réseau…) : NetScout repasse régulièrement sur le réseau et note dans un journal chaque appareil qui arrive, qui part ou qui change d'adresse IP.
- Quatre rythmes au choix : Rapide (toutes les 10 secondes), Normal (toutes les minutes, conseillé), Discret (toutes les 5 minutes) ou Personnalisé. Le premier passage fait l'inventaire, sans notification.
- Délai avant « déconnecté » réglable (5 minutes par défaut) : un téléphone en veille n'est plus annoncé parti puis revenu.
- Notification du bureau à chaque événement, une seule notification groupée au-delà de trois ; en option, seulement pour les appareils jamais vus, et un son d'alerte.
- Tâche de fond : la surveillance peut continuer NetScout fermé et reprendre à chaque ouverture de session. La décocher l'arrête et la retire.
- Ligne de commande : netscout-cli watch, avec --journal pour relire le journal et --background on, off ou status.
- Correctif du scan sous Linux : quand l'ordinateur était très chargé, des adresses sans appareil pouvaient apparaître « en ligne » (détection ICMP). Seule une vraie réponse au ping compte désormais.

## 0.3.1 — 13 novembre 2026

- Windows : l'installateur propose deux types d'installation, « Installer NetScout sur cet ordinateur » ou « Version portable ». La version portable va dans un dossier autonome (sur le Bureau par défaut, modifiable) : ni raccourci, ni désinstallation, rien d'inscrit dans Windows.
- Mode portable : un fichier portable.txt à côté de netscout.exe suffit pour que réglages, favoris et historique soient enregistrés dans le sous-dossier « donnees ». L'archive .zip est désormais portable de la même façon.
- Aide › À propos indique où sont enregistrés les réglages et si NetScout est en version portable.

## 0.3.0 — 10 novembre 2026

- Interface retravaillée : en-tête avec la plage et le bouton Scanner, tableau dans une carte, pastilles d'état colorées, icônes, panneau de détails en sections. Le tableau s'adapte à la largeur de la fenêtre.
- Clic droit sur un appareil : un menu complet, identique sous Linux et Windows (détails, toutes les actions, favori, copie de l'IP, de la MAC, du nom, du lien ou de toutes les informations).
- Loupe de zoom en bas à droite : boutons - et +, et liste des niveaux au clic sur le pourcentage.
- NAS Synology, Ugreen et QNAP : reconnus à leur adresse MAC, avec un lien direct vers leur interface (DSM, UGOS, QTS) dans le panneau de détails et le menu du clic droit. Les ports 5000, 5001, 9443 et 9999 sont ajoutés aux services testés.
- Bouton « Tout copier » dans le panneau de détails.

## 0.2.0 — 10 novembre 2026

- Zoom de l'interface : Affichage › Zoom avant (Ctrl + +), Zoom arrière (Ctrl + -) et Taille normale (Ctrl + 0). Le niveau est gardé d'une ouverture à l'autre.
- Scans récents : bouton « Récents » à côté de la plage et menu Scan › Scans récents, pour relancer une plage en un clic.
- Historique des scans : bouton « Relancer » sur chaque scan enregistré.
- Menu Aide, avec ces nouveautés et « À propos de NetScout ». Les nouveautés s'affichent d'elles-mêmes une fois après une mise à jour.
- Windows : la fenêtre ne reste plus noire quand on la rouvre après l'avoir réduite.

## 0.1.0-3 — 9 novembre 2026

- Détection du système des hôtes : colonne « Système » (version de Windows, distribution Linux, appareil Apple…), avec dans le panneau de détails l'indice qui l'a révélé.
- La détection se désactive dans Outils › Réglages, ou avec l'option --no-os de netscout-cli.

## 0.1.0 pour Windows — 6 novembre 2026

- Version Windows 10 et 11 : archive portable et installateur.

## 0.1.0-2 — 5 novembre 2026

- Icône de la fenêtre et logo redessinés ; fabricant « Inconnu » au lieu de « MAC aléatoire ».

## 0.1.0 — 5 novembre 2026

- Première version : scan de plages IPv4 avec ping, repli TCP et table des voisins.
- Noms des hôtes (DNS, mDNS, NetBIOS), fabricants et services ouverts.
- Panneau de détails et actions : navigateur, SSH, partages SMB, bureau à distance, Wake-on-LAN, ping et traceroute.
- Favoris, historique des scans avec nouveaux et disparus, exports CSV, JSON et HTML.
- Mode ARP pour trouver les appareils qui ne répondent pas au ping.
- Paquets pour CachyOS (Arch) et Fedora.
