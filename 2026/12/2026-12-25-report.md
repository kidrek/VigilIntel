# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [PaperCut NG/MF : plusieurs vulnérabilités zero-day activement exploitées dans des attaques multi-étapes assistées par IA (avis CERT-FR CERTFR-2026-ALE-025)](#papercut-ngmf-plusieurs-vulnerabilites-zero-day-activement-exploitees-dans-des-attaques-multi-etapes-assistees-par-ia-avis-cert-fr-certfr-2026-ale-025)
  * [Détecter les vulnérabilités du système d'exploitation : les problèmes que nous avons rencontrés et comment nous les avons résolus dans Kaspersky VM](#detecter-les-vulnerabilites-du-systeme-dexploitation-les-problemes-que-nous-avons-rencontres-et-comment-nous-les-avons-resolus-dans-kaspersky-vm)
  * [UniNet By vexy](#uninet-by-vexy)
  * [Les trois mégabanques japonaises fixent iOS 18 comme version minimale pour les services bancaires sur iPhone en deux jours, après des signalements d'iPhone sous un ancien iOS détournés et de comptes vidés. SMBC retire son application des anciens iOS (et, pour certains utilisateurs, la connexion via navigateur), MUFG Bank bloque les virements depuis ces iPhone, et Mizuho met fin au support de l'application à partir du 25 décembre. MUFG et l'Association des banquiers japonais avertissent que les iPhone peuvent être infectés via des publicités.https://japancyberwatch.com/articles/japan-megabanks-cut-off-iphones-below-ios-18-2026#Japan #infosec #iOS #banking](#les-trois-megabanques-japonaises-fixent-ios-18-comme-version-minimale-pour-les-services-bancaires-sur-iphone-en-deux-jours-apres-des-signalements-diphone-sous-un-ancien-ios-detournes-et-de-comptes-vides-smbc-retire-son-application-des-anciens-ios-et-pour-certains-utilisateurs-la-connexion-via-navigateur-mufg-bank-bloque-les-virements-depuis-ces-iphone-et-mizuho-met-fin-au-support-de-lapplication-a-partir-du-25-decembre-mufg-et-lassociation-des-banquiers-japonais-avertissent-que-les-iphone-peuvent-etre-infectes-via-des-publiciteshttpsjapancyberwatchcomarticlesjapan-megabanks-cut-off-iphones-below-ios-18-2026japan-infosec-ios-banking)
  * [Porte dérobée dans anacron amont depuis décembre 2025 (versions 2.3-46 à 2.3-53)](#porte-derobee-dans-anacron-amont-depuis-decembre-2025-versions-23-46-a-23-53)
  * [TotalEnergies Belgium](#totalenergies-belgium)
  * [Singapore Health Group enquête sur une cyberattaque](#singapore-health-group-enquete-sur-une-cyberattaque)
  * [When we release a new version of SpamAssassin, we get distro maintainers coming to us looking for backport security patches. My *PERSONAL* view is that they can pound sand. We don’t write SA in a manner conducive to providing any more than a CVE->commit map, which is guaranteed to be inadequate. I’m glad that distros have packages for it, although CPAN or source tarball installation is just as functional, but the idea that our 2026 patches should apply to code from 2002 is silly.#InfoSec](#when-we-release-a-new-version-of-spamassassin-we-get-distro-maintainers-coming-to-us-looking-for-backport-security-patches-my-personal-view-is-that-they-can-pound-sand-we-dont-write-sa-in-a-manner-conducive-to-providing-any-more-than-a-cve-commit-map-which-is-guaranteed-to-be-inadequate-im-glad-that-distros-have-packages-for-it-although-cpan-or-source-tarball-installation-is-just-as-functional-but-the-idea-that-our-2026-patches-should-apply-to-code-from-2002-is-sillyinfosec)
  * [Les patients de la clinique dentaire de Melbourne avertis après le vol de données privées par deux anciens employés](#les-patients-de-la-clinique-dentaire-de-melbourne-avertis-apres-le-vol-de-donnees-privees-par-deux-anciens-employes)
  * [Rapports sur la violation de données Freshdesk et commentaires sur une gestion négligente des données](#rapports-sur-la-violation-de-donnees-freshdesk-et-commentaires-sur-une-gestion-negligente-des-donnees)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

Le corpus quotidien est dominé par 40 vulnérabilités et 27 violations de données, contre 10 articles, ce qui oriente la priorité vers la remédiation technique et la détection d’exposition plutôt que vers la seule veille acteurs. La faible volumétrie en threat actors, géopolitique et réglementaire (1 chacun) constitue un signal à surveiller mais ne doit pas être surinterprétée sans corroboration. La priorisation des vulnérabilités doit s’appuyer sur l’exploitabilité réelle, l’exposition externe, la criticité des actifs et l’existence de preuves d’exploitation plutôt que sur le seul volume. Les 27 violations de données imposent de corréler les fuites avec les vulnérabilités ouvertes, les identifiants exposés et les tiers critiques afin d’identifier les risques de réutilisation. Les 10 articles peuvent fournir le contexte nécessaire pour qualifier les signaux faibles, notamment autour des modes opératoires et des secteurs touchés. Enfin, l’unique item réglementaire doit être validé et suivi, mais son impact stratégique reste limité à ce stade face à la pression opérationnelle des vulnérabilités et des fuites.

---

<div id="syntheses"></div>

# SYNTHÈSES

<div id="synthese-des-acteurs-malveillants"></div>

## Synthèse des acteurs malveillants

| Nom de l'acteur | Secteur(s) ciblé(s) | Mode opératoire | TTP MITRE ATT&CK | Source(s) |
|---|---|---|---|---|
| **n0n** | e-commerce | Accès à des données e-commerce, exfiltration et extorsion via revendication publique. | T1213, T1567.002, T1657, T1583.001 | [https://defcon.social/@darkeye/117843456736531726](https://defcon.social/@darkeye/117843456736531726) |

---

<div id="synthese-geopolitique"></div>

## Synthèse géopolitique

| Pays/Région | Secteur | Thème | Description | Source(s) |
|---|---|---|---|---|
| **Europe, France** | Secteur public — ministère de l'Intérieur et forces de l'ordre | Intrusion dans les messageries du ministère de l'Intérieur français et accès non autorisé à des fichiers de police sensibles (TAJ, FPR) | Le ministère de l'Intérieur français a confirmé une intrusion malveillante ayant ciblé des comptes de messagerie professionnelle du site de la Place Beauvau, qui compte près de 300 000 agents. Selon le ministre Laurent Nuñez, l'attaque a duré plusieurs jours et a permis aux assaillants d'obtenir des codes d'accès, puis d'atteindre des fichiers sensibles : le Traitement d'Antécédents Judiciaires (TAJ) et le Fichier des Personnes Recherchées (FPR). L'ampleur exacte de la compromission reste inconnue ; « quelques dizaines de fichiers » auraient pu être extraits. Aucune demande de rançon n'a été reçue, ce qui rend l'hypothèse d'un rançongiciel classique moins probable sans pour autant éclairer les motivations réelles. Le mode opératoire décrit — compromission de boîtes mail puis réutilisation de codes d'accès — suggère une combinaison plausible de phishing/credential stuffing, de vol de secrets d'authentification, voire d'une compromission interne ou d'un prestataire, plutôt qu'une exploitation de vulnérabilité sophistiquée. Sur le plan géopolitique et de la sécurité nationale, l'incident touche le cœur régalien de l'État : l'intégrité des enquêtes pénales, la protection des personnes fichées (mis en cause, victimes, témoins, personnes recherchées), la sécurité des agents et des informateurs, ainsi que la confiance du public dans l'appareil policier. L'absence de revendication et de demande de rançon ouvre plusieurs hypothèses : service de renseignement étranger cherchant des données sur des cibles d'intérêt (opposants, journalistes, militaires, personnalités), acteur hacktiviste, groupe criminel en phase de reconnaissance ou de constitution de butin, ou menace interne. Une enquête judiciaire est en cours pour identifier rapidement l'auteur. L'incident s'inscrit dans une tendance plus large de ciblage des ministères de l'Intérieur et des infrastructures critiques européennes, où la valeur des données de police dépasse largement le gain financier immédiat. | [https://securityaffairs.com/206335/data-breach/cyberattack-on-frances-interior-ministry-exposes-sensitive-police-data.html](https://securityaffairs.com/206335/data-breach/cyberattack-on-frances-interior-ministry-exposes-sensitive-police-data.html) |

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

| Titre | Auteur/Organisme | Date | Juridiction | Référence | Description | Source(s) |
|---|---|---|---|---|---|---|
| https://securityaffairs.com/206354/security/meta-ray-ban-glasses-face-sales-ban-in-the-netherlands.html | Tribunal d'Amsterdam (Pays-Bas) | 2026-12-24 | Pays-Bas | https://securityaffairs.com/206354/security/meta-ray-ban-glasses-face-sales-ban-in-the-netherlands.html | Le tribunal d'Amsterdam a interdit la vente aux Pays-Bas des lunettes connectées Meta Ray-Ban, estimant qu'elles peuvent conduire à des atteintes à la vie privée « à grande échelle et structurelles ». La décision prend effet immédiatement. Meta conteste et annonce un appel. Le tribunal s'appuie sur la plausibilité, et non sur une preuve directe, que les lunettes sont utilisées pour enregistrer des personnes à leur insu. Il souligne que la simple présence de ces lunettes dans l'espace public modifie le comportement des individus et porte atteinte à la spontanéité nécessaire à la protection de la vie privée. Meta est également interdite d'utiliser des enregistrements de résidents néerlandais pour entraîner ses modèles d'IA. Cette décision crée un précédent pour les dispositifs portables équipés de caméras et renforce les obligations de conformité au RGPD et aux règles nationales de protection de la vie privée. | [https://securityaffairs.com/206354/security/meta-ray-ban-glasses-face-sales-ban-in-the-netherlands.html](https://securityaffairs.com/206354/security/meta-ray-ban-glasses-face-sales-ban-in-the-netherlands.html) |

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Électronique grand public / biens de consommation (montres, calculatrices, instruments) — exposition via un prestataire marketing tiers** | Casio (via le prestataire tiers Yotpo) | Enregistrements clients (environ 1,35 million) hébergés chez le prestataire tiers Yotpo. Le détail des champs (identité, e-mail, adresse, téléphone, historique de commande) n'est pas confirmé dans l'extrait de source et doit être vérifié auprès de la notification officielle. | 1350000 | `hxxps://www[.]bleepingcomputer[.]com/news/security/casio-says-yotpo-breach-exposed-135-million-customer-records/` |
| **Gaming / distribution numérique de jeux indépendants (place de marché en ligne)** | itch.io (place de marché de jeux indépendants) | Données de comptes utilisateurs historiques d'itch.io (identifiants, adresses e-mail et données de profil selon les éléments qui seront confirmés par la plateforme). Le périmètre exact n'est pas précisé dans l'extrait de source. | Inconnu | `hxxps://www[.]bleepingcomputer[.]com/news/security/game-marketplace-itchio-discloses-data-breach-affecting-early-users/` |
| **Restauration rapide / chaîne de restaurants (application mobile et programme de fidélité)** | KFC Japan (Kentucky Fried Chicken Japan) | Numéros d'adhérent, noms, numéros de téléphone, dates de naissance, certaines adresses e-mail, numéros et codes PIN de cartes prépayées KFC, identifiants liés à des services externes (Ponta, V Member). Données de salariés potentiellement concernées (en cours de vérification). Aucune donnée de carte de crédit ni mot de passe stocké selon l'entreprise. | 17450000 | `hxxps://securityaffairs[.]com/206366/uncategorized/kfc-japan-data-breach-may-expose-personal-information-of-17-45-million-users.html`<br>[https://www.bleepingcomputer.com/news/security/kfc-japan-warns-of-data-breach-affecting-up-to-1745-million-customers/](https://www.bleepingcomputer.com/news/security/kfc-japan-warns-of-data-breach-affecting-up-to-1745-million-customers/)<br>[https://infosec.exchange/@cloud/117842045815943431](https://infosec.exchange/@cloud/117842045815943431) |
| **Écosystème open source et chaîne d'approvisionnement logicielle (registres de skills, forges Git, CI/CD, bases de données de développement)** | Écosystème open source (skills.sh/Vercel, Redis, dépôts GitHub de projets majeurs) | Secrets de CI/CD et d'infrastructure (jetons GitHub Actions, clés cloud, identifiants de bases de données dont Redis), identifiants de comptes de développement et de registres de paquets. Aucune donnée client finale n'est directement concernée à ce stade. | Inconnu | `hxxps://opensourcemalware[.]com/blog/the-opensourcemalwareshow-episode35` |
| **Santé / parapharmacie et pharmacie en ligne (e-commerce, groupe Phoenix Pharma Switzerland)** | McDrogerie.ch et Benu.ch (Health and Life SA / Phoenix Pharma Switzerland) | Noms, adresses, adresses e-mail, numéros de téléphone et informations relatives aux commandes des clients des boutiques McDrogerie[.]ch et Benu[.]ch. Données de cartes de crédit non concernées (non stockées). | Inconnu | `hxxps://www[.]watson[.]ch/fr/suisse/technologie/576815854-pharmacies-en-ligne-encore-une-cyberattaque-en-suisse` |
| **Éducation / enseignement supérieur artistique (conservatoire national, concours d'entrée)** | CNSMD de Lyon (Conservatoire national supérieur de musique et de danse de Lyon) | Données de candidats aux concours d'entrée (coordonnées selon les éléments à confirmer), incluant potentiellement des mineurs. Nature exacte et volume non confirmés à ce stade. | Inconnu | `hxxps://infonewscyber[.]fr/info/cnsmd-de-lyon-fuite-de-donnees-revendiquee-visant-les-candidats-aux-co-3b7d99152bfdeee9` |
| **Santé / hôpital de proximité (établissement de soins, Illinois, États-Unis)** | Gibson Area Hospital (Illinois, États-Unis) | Noms, adresses, dates de naissance, numéros de dossier médical, numéros de permis de conduire, diagnostics, résultats d'analyses et informations d'assurance santé. Volume revendiqué : 600 Go ; 16 560 334 enregistrements indexés (un patient pouvant apparaître dans plusieurs enregistrements). | 16560334 | `hxxps://defcon[.]social/@darkeye/117843813871954651` |
| **Commerce de détail / mode en ligne** | Supré (détaillant de mode en ligne, Australie) | Données de carte de paiement (numéro, date d'expiration, cryptogramme selon le mode de saisie), données personnelles des clients en ligne (nom, coordonnées, adresse, historique de commande). | 32462 | [https://www.theguardian.com/australia-news/2026/dec/25/supre-apologises-to-32000-online-shoppers-after-hackers-stole-credit-card-details-over-six-weeks](https://www.theguardian.com/australia-news/2026/dec/25/supre-apologises-to-32000-online-shoppers-after-hackers-stole-credit-card-details-over-six-weeks) |
| **Santé** | NHG Health (National Healthcare Group, Singapour) | Noms, numéros NRIC, âges, codes de maladies chroniques, et selon les sources d'autres données patients contenues dans le CRM. | 1100000 | [https://www.bleepingcomputer.com/news/security/singapore-healthcare-data-breach-impacts-11-million-people/](https://www.bleepingcomputer.com/news/security/singapore-healthcare-data-breach-impacts-11-million-people/) |
| **E-commerce / services numériques** | Amazon (revendiqué par l'acteur, origine des fichiers non vérifiée) | Revendiqué : 55,9 millions d'enregistrements (sur 102 millions annoncés) décrits comme des « audiences » shopping, vendeurs et musique datées 2019-2022 ; nature publicitaire probable, authenticité et origine non vérifiées. | 55959071 | [https://defcon.social/@darkeye/117843456736531726](https://defcon.social/@darkeye/117843456736531726) |
| **Santé / télémédecine** | Avee Health (santé virtuelle, Colombie-Britannique, Canada) | Noms, adresses e-mail, numéros de téléphone, adresses postales, dates de naissance, informations d'assurance maladie, informations de prescription et autres données contenues dans les dossiers médicaux. | Inconnu | [https://cheknews.ca/b-c-virtual-health-breach-victoria-man-caught-in-avee-health-cyberattack-1371202/](https://cheknews.ca/b-c-virtual-health-breach-victoria-man-caught-in-avee-health-cyberattack-1371202/) |
| **E-commerce / fournisseur SaaS (reviews et programmes de fidélité)** | Yotpo (fournisseur e-commerce) et plus de 60 marchands, dont IKEA, Casio, Barnes & Noble, Liverpool FC, Kmart Australia et Rip Curl | Selon le marchand : noms, adresses e-mail, numéros de téléphone, détails de commande et de produit. Casio déclare 1 350 867 enregistrements clients ; les données de carte bancaire ne seraient pas concernées. | 1350867 | [https://alttabdaily.com/posts/yotpo-data-breach-casio-ikea-barnes-and-noble-am-i-affected/?utm_source=mastodon&utm_medium=video&utm_campaign=yotpo-data-breach-casio-ikea-barnes-and-noble-am-i-affected](https://alttabdaily.com/posts/yotpo-data-breach-casio-ikea-barnes-and-noble-am-i-affected/?utm_source=mastodon&utm_medium=video&utm_campaign=yotpo-data-breach-casio-ikea-barnes-and-noble-am-i-affected) |
| **Secteur public / organisme professionnel (presse)** | CCIJP – Commission de la carte d'identité des journalistes professionnels (France) | Noms, genres, dates et lieux de naissance, nationalités, adresses physiques, numéros de téléphone, adresses e-mail (≈85 000 uniques), numéros de carte de presse et photos ; plus de 156 000 enregistrements au total. | 85000 | [https://haveibeenpwned.com/Breach/CCIJP](https://haveibeenpwned.com/Breach/CCIJP)<br>[https://beesint.com/pulse/5946de3b-9f57-4992-ba05-c5b0b8f64a71](https://beesint.com/pulse/5946de3b-9f57-4992-ba05-c5b0b8f64a71)<br>[https://mastodon.social/@BeeSINT/117842225227886411](https://mastodon.social/@BeeSINT/117842225227886411) |
| **Services cloud / IoT / signalétique numérique** | Yodeck (fournisseur cloud de signalétique numérique, États-Unis) | Noms, adresses e-mail, numéros de téléphone, adresses de facturation et de livraison, détails de localisation des appareils ; contenu et données stockés dans les comptes clients potentiellement consultés. | Inconnu | [https://beyondmachines.net/event_details/yodeck-confirms-cloud-breach-pushing-cryptocurrency-miner-to-signage-players-b-j-1-w-j/gD2P6Ple2L](https://beyondmachines.net/event_details/yodeck-confirms-cloud-breach-pushing-cryptocurrency-miner-to-signage-players-b-j-1-w-j/gD2P6Ple2L) |
| **Banque / financement (affacturage)** | BNP Paribas Factor (filiale d'affacturage, France) | Non confirmé à ce stade. Aucune intrusion ni fuite de données n'a été reconnue par l'entreprise ; les données clients et financières traitées par le portail restent potentiellement exposées si une compromission est ultérieurement établie. | Inconnu | [https://www.lemondeinformatique.fr/cybersecurite-conformite/bnp-paribas-factor-suspend-son-portail-apres-la-detection-d-operations-inhabituelles](https://www.lemondeinformatique.fr/cybersecurite-conformite/bnp-paribas-factor-suspend-son-portail-apres-la-detection-d-operations-inhabituelles) |
| **Secteur public — Justice / Amendes** | Amendes.gouv.fr (portail des amendes, France) | Données d'amendes (identité, références de dossier, montants), informations de contact et, selon la revendication, informations bancaires (IBAN / coordonnées de paiement). | 2700000 | [https://infonewscyber.fr/info/amendes-gouv-fr-fuite-revendiquee-portant-sur-2-7-millions-d-amendes-ca67e6faf0428b1b](https://infonewscyber.fr/info/amendes-gouv-fr-fuite-revendiquee-portant-sur-2-7-millions-d-amendes-ca67e6faf0428b1b)<br>[https://infosec.exchange/@infonewscyber/117842524921565996](https://infosec.exchange/@infonewscyber/117842524921565996) |
| **Assurance (habitation et automobile)** | Erie Insurance / Erie Indemnity Company (Pennsylvanie, États-Unis) | Informations privées et confidentielles relatives aux polices d'assurance et informations de sinistres (données potentiellement nominatives, coordonnées, détails de couverture et d'indemnisation). | Inconnu | [https://beyondmachines.net/event_details/erie-insurance-reports-data-breach-exposing-policy-and-claims-information-c-y-z-0-b/gD2P6Ple2L](https://beyondmachines.net/event_details/erie-insurance-reports-data-breach-exposing-policy-and-claims-information-c-y-z-0-b/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117842122691617904](https://infosec.exchange/@beyondmachines1/117842122691617904) |
| **Santé — Hôpital universitaire et recherche clinique** | University Hospitals Health System (Cleveland, Ohio, États-Unis) | Données de participants à des études de recherche : noms, informations de santé, informations d'assurance santé, date de naissance, adresse, téléphone et, pour certaines personnes, numéro de sécurité sociale. Rhysida revendique en outre des formulaires de consentement signés, des certificats de décès et des enregistrements de base de données. | Inconnu | [https://blog.haveibeenransom.com/post/university-hospitals-cleveland-rhysida-research-data-auction-8b90dc2b4726](https://blog.haveibeenransom.com/post/university-hospitals-cleveland-rhysida-research-data-auction-8b90dc2b4726)<br>[https://defcon.social/@darkeye/117842086060376509](https://defcon.social/@darkeye/117842086060376509) |
| **Commerce de détail / e-commerce — instruments de musique et matériel audio (États-Unis)** | Guitar Center | Numéros de cartes de crédit et de débit, informations de comptes de carte, codes de comptes financiers, noms, adresses, adresses e-mail, numéros de téléphone, dates d'expiration — commandes en ligne de 2015 au 27 novembre 2026. Codes de sécurité (CVV) non exposés. | 4372397 | [https://takeyourside.com/cases/guitar-center-black-friday-breach-exposed?utm_source=mastodon](https://takeyourside.com/cases/guitar-center-black-friday-breach-exposed?utm_source=mastodon)<br>[https://mastodon.social/@takeyourside/117843868230245736](https://mastodon.social/@takeyourside/117843868230245736)<br>[https://takeyourside.com/cases/guitar-center-black-friday-breach-exposed](https://takeyourside.com/cases/guitar-center-black-friday-breach-exposed)<br>[https://www.techradar.com/pro/security/guitar-center-black-friday-data-breach-sees-more-than-4-3-million-customers-have-info-stolen](https://www.techradar.com/pro/security/guitar-center-black-friday-data-breach-sees-more-than-4-3-million-customers-have-info-stolen)<br>[https://beyondmachines.net/event_details/guitar-center-reports-data-breach-affecting-nearly-4-4-million-customers-y-0-x-2-0/gD2P6Ple2L](https://beyondmachines.net/event_details/guitar-center-reports-data-breach-affecting-nearly-4-4-million-customers-y-0-x-2-0/gD2P6Ple2L) |
| **Santé et bien-être — Application mobile de suivi nutritionnel** | Yazio (Allemagne) | Noms, adresses e-mail, dates de naissance, poids, taille, objectifs alimentaires, informations d'abonnement et de facturation, ville ou code postal (petit nombre), données du service Polar (petit nombre), photos et vidéos de repas, messages de support et données d'appareil. | 26500000 | [https://beyondmachines.net/event_details/yazio-reports-data-breach-affecting-26-5-million-people-j-l-s-e-i/gD2P6Ple2L](https://beyondmachines.net/event_details/yazio-reports-data-breach-affecting-26-5-million-people-j-l-s-e-i/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117843066357377299](https://infosec.exchange/@beyondmachines1/117843066357377299) |
| **E-commerce — Vente en ligne d'instruments de musique et d'équipements** | Muziker (Slovaquie) | Numéros de compte bancaire (clients ayant fourni un IBAN pour remboursement/réclamation), données de compte et mots de passe hachés, noms, coordonnées et adresses, détails de commande, correspondance avec le support client, informations d'enregistrement d'entreprise, SMS de code de retrait de colis. | Inconnu | [https://beyondmachines.net/event_details/muziker-reports-data-breach-exposing-customer-records-and-bank-details-r-p-v-9-8/gD2P6Ple2L](https://beyondmachines.net/event_details/muziker-reports-data-breach-exposing-customer-records-and-bank-details-r-p-v-9-8/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117842830428807548](https://infosec.exchange/@beyondmachines1/117842830428807548) |
| **Secteur public / institution paritaire — médias et presse (délivrance de la carte de presse)** | CCIJP (Commission de la carte d'identité des journalistes professionnels) | Dates de naissance, adresses e-mail, genre, noms, nationalités, numéros de téléphone, photos, adresses postales, lieux de naissance — 84 944 comptes vérifiés dans Have I Been Pwned, 156 242 lignes revendiquées. | 156242 | [https://infonewscyber.fr/organisation/ccijp](https://infonewscyber.fr/organisation/ccijp)<br>[https://www.lemonde.fr/societe/article/2026/12/24/piratage-de-la-commission-de-la-carte-de-presse-l-homme-suspecte-du-piratage-sera-juge-mais-l-enquete-se-poursuit-sur-les-diffuseurs-des-donnees-volees_6825076_3224.html](https://www.lemonde.fr/societe/article/2026/12/24/piratage-de-la-commission-de-la-carte-de-presse-l-homme-suspecte-du-piratage-sera-juge-mais-l-enquete-se-poursuit-sur-les-diffuseurs-des-donnees-volees_6825076_3224.html) |
| **E-commerce — matériel audio et hi-fi (France, Bordeaux)** | Audiophonics.fr | Données de commandes clients (périmètre exact non confirmé) — une partie des données a été copiée, une autre simplement exposée. | Inconnu | [https://infonewscyber.fr/info/audiophonics-fr-cyberattaque-et-commandes-de-clients-copiees-c65a9e941055cf94](https://infonewscyber.fr/info/audiophonics-fr-cyberattaque-et-commandes-de-clients-copiees-c65a9e941055cf94) |
| **Agroalimentaire / e-commerce — livraison de box repas (France)** | HelloFresh | Adresses e-mail, adresses postales (volume non communiqué). | Inconnu | [https://infonewscyber.fr/info/hellofresh-cyberattaque-et-acces-a-des-informations-de-clients-976eb41a1a72d813](https://infonewscyber.fr/info/hellofresh-cyberattaque-et-acces-a-des-informations-de-clients-976eb41a1a72d813) |
| **Événementiel — organisation de salons et d'expositions (France, Lyon)** | GL events | Informations collectées lors des inscriptions et commandes des exposants sur l'Espace Client (périmètre exact non confirmé). | Inconnu | [https://infonewscyber.fr/info/gl-events-fuite-de-donnees-apres-un-incident-sur-son-espace-client-bf5e2b8b98242f9b](https://infonewscyber.fr/info/gl-events-fuite-de-donnees-apres-un-incident-sur-son-espace-client-bf5e2b8b98242f9b) |
| **Commerce de détail / e-commerce — bijouterie et horlogerie (France)** | MATY | Données clients non confirmées (volume revendiqué : 1 981 291 personnes). | 1981291 | [https://infonewscyber.fr/info/maty-pres-de-2-millions-de-clients-du-bijoutier-francais-en-fuite-982124e5bb6845d3](https://infonewscyber.fr/info/maty-pres-de-2-millions-de-clients-du-bijoutier-francais-en-fuite-982124e5bb6845d3) |
| **Organisme de normalisation technique / communauté open web (gouvernance Internet)** | W3C (World Wide Web Consortium) | Comptes et identifiants d'accès aux systèmes du W3C (membres, contributeurs, personnel). Le périmètre exact (hachages de mots de passe, jetons de session, données de profil, contenus de dépôts) n'est pas confirmé dans l'extrait de source. | Inconnu | `hxxps://www[.]bleepingcomputer[.]com/news/security/w3c-resets-all-account-passwords-after-hackers-breach-its-systems/` |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-156441** | 9.1 | N/A | TRUE | Quantum CatDV Server (version 10.8.0 confirmée comme exploitée) | Absence d'authentification pour une fonction critique (CWE-306) | Compromission complète de l'application : création de comptes administrateurs, accès authentifié, exécution de commandes non autorisées sur le serveur, accès à des informations système sensibles, obtention des identifiants et secrets disponibles sur le serveur compromis, modification de la configuration ou des données. | Active | Mettre à jour vers CatDV Server 10.8.1. Dans l'attente du correctif, l'éditeur recommande de mettre le serveur hors ligne. Restreindre l'exposition réseau de l'interface, surveiller les créations de comptes administrateurs et auditer les écritures de fichiers via la fonctionnalité de reporting. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html)<br>[https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-156442** | 7.7 | N/A | TRUE | Quantum CatDV Server (version 10.8.0 confirmée comme exploitée) | Injection SQL (CWE-89) | Atteinte à la confidentialité et à l'intégrité des données applicatives, accès à des informations système sensibles, obtention d'identifiants et de secrets d'authentification, modification de la configuration ou des données du serveur. | Active | Mettre à jour vers CatDV Server 10.8.1 ; mettre le serveur hors ligne dans l'attente du correctif. Restreindre les privilèges des comptes applicatifs, surveiller les requêtes SQL anormales et auditer les écritures de fichiers issues de la fonctionnalité de reporting. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html)<br>[https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-125615** | 9.8 | N/A | TRUE | Six Apart Movable Type (y compris Advanced, Premium, AMI via AWS Marketplace) et PowerCMS | Injection de commandes système (CWE-78) dans le script d'installation mt-wizard.cgi | Exécution de commandes arbitraires sur le serveur, compromission complète de l'hôte, vol de données et d'identifiants, installation de persistance ou de webshells, pivot vers les systèmes internes. | Active | Mettre à jour vers Movable Type 9.3.2, 9.0.12 ou 8.8.8 (et éditions Advanced/AMI correspondantes). Restreindre ou supprimer l'accès à mt-wizard.cgi après installation, surveiller les requêtes vers ce script et rechercher les processus anormaux lancés par le serveur web. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html)<br>[https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-144980** | 8.7 | N/A | TRUE | Six Apart Movable Type (Data API) | Divergence observable / divulgation d'informations (CWE-203) | Divulgation d'informations sensibles (contenus, métadonnées, données utilisateurs ou configuration) à un attaquant non authentifié, facilitant la reconnaissance et des attaques ultérieures. | Active | Mettre à jour vers Movable Type 9.3.3, 9.0.13 ou 8.8.9 (et éditions Advanced/AMI). Restreindre l'accès non authentifié à la Data API, limiter le débit et surveiller les énumérations d'endpoints de liste. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html)<br>[https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-139968** | N/A | N/A | FALSE | Six Apart Movable Type | Vulnérabilité non détaillée dans la source (correctif groupé) | Impact non précisé dans la source ; le correctif est inclus dans les versions 9.3.3, 9.0.13 et 8.8.9. | None | Appliquer Movable Type 9.3.3, 9.0.13 ou 8.8.9 (et éditions Advanced/AMI) et consulter l'avis de sécurité de l'éditeur pour le détail technique. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html) |
| **CVE-2026-154040** | N/A | N/A | FALSE | Six Apart Movable Type | Vulnérabilité non détaillée dans la source (correctif groupé) | Impact non précisé dans la source ; le correctif est inclus dans les versions 9.3.3, 9.0.13 et 8.8.9. | None | Appliquer Movable Type 9.3.3, 9.0.13 ou 8.8.9 (et éditions Advanced/AMI) et consulter l'avis de sécurité de l'éditeur pour le détail technique. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html) |
| **CVE-2026-150519** | N/A | N/A | FALSE | Six Apart Movable Type | Vulnérabilité non détaillée dans la source (correctif groupé) | Impact non précisé dans la source ; le correctif est inclus dans les versions 9.3.3, 9.0.13 et 8.8.9. | None | Appliquer Movable Type 9.3.3, 9.0.13 ou 8.8.9 (et éditions Advanced/AMI) et consulter l'avis de sécurité de l'éditeur pour le détail technique. | [https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html](https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html) |
| **CVE-2026-138046** | 9.8 | N/A | FALSE | Apache Tomcat 10.1.x < 10.1.63, 11.0.x < 11.0.30, 9.0.x < 9.0.125 | Contournement de la politique de sécurité | Contournement des contrôles de sécurité de Tomcat, accès non autorisé à des ressources protégées et risque d'élévation de privilèges applicative. | Theoretical | Appliquer les correctifs de l'éditeur (Tomcat 10.1.63, 11.0.30, 9.0.125 ou versions supérieures) conformément au bulletin Apache du 23 décembre 2026. Réduire l'exposition des instances vulnérables et surveiller les tentatives de contournement. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1753/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1753/) |
| **CVE-2026-159296** | 8.7 | N/A | FALSE | Linksys MR7350 (firmware 1.1.7.216943), composant Web Server, fichier /etc/init.d/service_httpd/lighttpd-rainier-conf.lua | Consommation de ressources / déni de service (CWE-400) | Déni de service sur l'équipement : indisponibilité de l'interface d'administration web, dégradation ou interruption de la connectivité réseau des utilisateurs rattachés au routeur. | Theoretical | Mettre à jour le firmware du routeur Linksys MR7350 vers une version corrigée et vérifier le succès de la mise à jour. Restreindre l'accès à l'interface d'administration au réseau local et désactiver l'administration distante. | [https://cvefeed.io/vuln/detail/CVE-2026-159296](https://cvefeed.io/vuln/detail/CVE-2026-159296) |
| **CVE-2026-159612** | 9.6 | N/A | FALSE | MongoDB Ops Manager (API publique d'administration de sauvegarde) | Exposition d'informations sensibles / identifiants en clair (CWE-200, CWE-522) | Divulgation d'identifiants de la base de sauvegarde à des utilisateurs à faibles privilèges, permettant un accès non autorisé aux sauvegardes et une compromission potentielle des données sauvegardées. | None | Mettre à jour Ops Manager vers la dernière version corrigée, restreindre l'accès à l'API d'administration de sauvegarde, vérifier les réponses API et faire tourner les identifiants de la base de sauvegarde potentiellement exposés. | [https://cvefeed.io/vuln/detail/CVE-2026-159612](https://cvefeed.io/vuln/detail/CVE-2026-159612) |
| **CVE-2026-159580** | 9.0 | N/A | FALSE | Argo CD 2.8.0 avant 2.10.0 | Autorisation incorrecte (CWE-863) - contournement de l'allowlist des fournisseurs SCM | Exfiltration de secrets critiques (argocd-secret), obtention de jetons administrateur et prise de contrôle de l'instance Argo CD, avec un risque de compromission de la chaîne de déploiement GitOps et des clusters gérés. | None | Mettre à jour Argo CD vers 2.10.0 ou supérieur, configurer l'allowlist --allowed-scm-providers et restreindre la gestion des ApplicationSets aux administrateurs. Faire tourner argocd-secret si une compromission est suspectée. | [https://cvefeed.io/vuln/detail/CVE-2026-159580](https://cvefeed.io/vuln/detail/CVE-2026-159580) |
| **CVE-2026-159579** | N/A | N/A | FALSE | Argo CD 2.4.0 avant 3.3.19, 3.4.0 avant 3.4.13, 3.5.0 avant 3.5.7 et pré-versions 3.6.0 | Exposition d'identifiants via le générateur de clusters ApplicationSet | Exposition d'identifiants et de secrets de clusters Kubernetes gérés par Argo CD, pouvant mener à un accès non autorisé aux clusters et à la chaîne de déploiement GitOps. | None | Mettre à jour Argo CD vers les versions corrigées (3.3.19, 3.4.13, 3.5.7 ou supérieures), restreindre la gestion des ApplicationSets aux administrateurs et faire tourner les secrets de clusters potentiellement exposés. | [https://cvefeed.io/vuln/detail/CVE-2026-159579](https://cvefeed.io/vuln/detail/CVE-2026-159579) |
| **CVE-2026-159577** | 8.7 | N/A | FALSE | Argo CD 0.4.0 avant 3.1.0 | Validation incorrecte d'index de tableau (CWE-129) menant à un déni de service | Déni de service sur argocd-server : indisponibilité de la plateforme GitOps, interruption des synchronisations et des déploiements, et perturbation de la chaîne de livraison logicielle. | None | Mettre à jour Argo CD vers 3.1.0 ou supérieur, restreindre l'accès à /api/webhook aux sources légitimes et vérifier que les URL de dépôt des événements webhook contiennent un chemin valide. | [https://cvefeed.io/vuln/detail/CVE-2026-159577](https://cvefeed.io/vuln/detail/CVE-2026-159577) |
| **CVE-2026-159575** | 8.2 | N/A | FALSE | Argo CD (Argo CD 0.3.3 avant 3.4.15, 3.5.0 avant 3.5.9, 3.6.0 avant 3.6.3) | Insertion d'information sensible dans un fichier accessible (CWE-538) | Divulgation des secrets SSO permettant d'usurper Argo CD auprès des fournisseurs d'identité, voire d'accéder aux dépôts Git et aux annuaires LDAP. CVSS 4.0 : 8.2 (HIGH) ; CVSS 3.1 : 6.5 (MEDIUM). Exploitation distante non possible selon la source. | Theoretical | Mettre à jour Argo CD vers 3.4.15, 3.5.9, 3.6.3 ou ultérieur. Vérifier et corriger les permissions des fichiers de configuration Dex, supprimer les fichiers temporaires, faire tourner tous les secrets potentiellement exposés et restreindre l'accès local aux pods/nœuds Argo CD. | [https://cvefeed.io/vuln/detail/CVE-2026-159575](https://cvefeed.io/vuln/detail/CVE-2026-159575)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-8cfq-7w4v-ggm3](https://github.com/argoproj/argo-cd/security/advisories/GHSA-8cfq-7w4v-ggm3)<br>[https://www.vulncheck.com/advisories/argo-cd-0.3.3-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-world-readable-dex-configuration-exposes-sso-secrets](https://www.vulncheck.com/advisories/argo-cd-0.3.3-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-world-readable-dex-configuration-exposes-sso-secrets) |
| **CVE-2026-159574** | 8.9 | N/A | FALSE | Argo CD (3.1.0 avant 3.4.15, 3.5.0 avant 3.5.9, 3.6.0 avant 3.6.3) | Identifiants insuffisamment protégés (CWE-522) — fuite d'identifiants via webhook forgé | Vol de l'ensemble des identifiants de dépôts configurés dans Argo CD, permettant l'accès en lecture/écriture aux dépôts Git internes et la compromission de la chaîne de déploiement. CVSS 4.0 : 8.9 (HIGH) ; CVSS 3.1 : 6.8 (MEDIUM). Exploitation distante possible. | Theoretical | Mettre à jour Argo CD vers 3.4.15, 3.5.9, 3.6.3 ou ultérieur. Sécuriser et faire tourner la valeur X-Hook-UUID, restreindre l'accès à /api/webhook, et faire tourner tous les identifiants de dépôts potentiellement exposés. | [https://cvefeed.io/vuln/detail/CVE-2026-159574](https://cvefeed.io/vuln/detail/CVE-2026-159574)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-q4f6-wc8m-r246](https://github.com/argoproj/argo-cd/security/advisories/GHSA-q4f6-wc8m-r246)<br>[https://www.vulncheck.com/advisories/argo-cd-3.1.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-credential-leak-via-bitbucket-webhook](https://www.vulncheck.com/advisories/argo-cd-3.1.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-credential-leak-via-bitbucket-webhook) |
| **CVE-2026-159572** | 8.5 | N/A | FALSE | Argo CD (2.4.0 avant 3.3.16, 3.4.0 avant 3.4.11, 3.5.0 avant 3.5.5, 3.6.0-rc1/rc2) | Path Traversal (CWE-22) via symlinks lors de l'extraction d'archives tar | Écriture arbitraire de fichiers sur repo-server, altération de l'intégrité des manifestes et exécution de code dans le contexte du sidecar CMP, avec accès potentiel aux contenus de dépôts et aux identifiants. CVSS 3.1 : 8.5 (HIGH) ; CVSS 4.0 : 8.4 (HIGH). Exploitation distante possible avec un compte à faibles privilèges. | Theoretical | Mettre à jour Argo CD vers 3.3.16, 3.4.11, 3.5.5, 3.6.0-rc3 ou ultérieur. Restreindre l'accès à l'API GetManifestsWithFiles, auditer les archives traitées par repo-server et vérifier l'intégrité des plugins CMP. | [https://cvefeed.io/vuln/detail/CVE-2026-159572](https://cvefeed.io/vuln/detail/CVE-2026-159572)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-rq7v-q562-vwcq](https://github.com/argoproj/argo-cd/security/advisories/GHSA-rq7v-q562-vwcq)<br>[https://github.com/argoproj/argo-cd/commit/484181673835e1edede6b8652bdd4fc4fd84a917](https://github.com/argoproj/argo-cd/commit/484181673835e1edede6b8652bdd4fc4fd84a917)<br>[https://www.vulncheck.com/advisories/argo-cd-2.4.0-before-3.3.16-3.4.0-before-3.4.11-3.5.0-before-3.5.5-and-3.6.0-rc1-before-3.6.0-rc3-path-traversal-via-symlinks-in-tar-extraction](https://www.vulncheck.com/advisories/argo-cd-2.4.0-before-3.3.16-3.4.0-before-3.4.11-3.5.0-before-3.5.5-and-3.6.0-rc1-before-3.6.0-rc3-path-traversal-via-symlinks-in-tar-extraction) |
| **CVE-2026-159571** | N/A | N/A | FALSE | Argo CD (2.9.0 avant 3.4.19, 3.5.0 avant 3.5.13, 3.6.0 avant 3.6.7) | Usurpation d'en-têtes HTTP via les extensions de proxy | Contournement des contrôles d'authentification/identité et accès non autorisé à l'interface et à l'API Argo CD, avec risque de manipulation des applications et des déploiements. Score CVSS non disponible dans le flux. | Theoretical | Mettre à jour Argo CD vers 3.4.19, 3.5.13, 3.6.7 ou ultérieur. Supprimer les en-têtes d'identité fournis par les clients au niveau du proxy/ingress, restreindre l'accès direct à argocd-server et vérifier la configuration des extensions de proxy. | [https://cvefeed.io/vuln/detail/CVE-2026-159571](https://cvefeed.io/vuln/detail/CVE-2026-159571) |
| **CVE-2026-159570** | 8.3 | N/A | FALSE | Argo CD (2.x depuis 2.14.0, 3.x avant 3.4.15, 3.5.x avant 3.5.9, 3.6.x avant 3.6.3) | Autorisation incorrecte (CWE-863) — contournement via upsert | Empoisonnement de la chaîne d'approvisionnement logicielle : déploiement de manifestes contrôlés par l'attaquant dans les clusters cibles, ou déni de service sur la génération de manifestes. CVSS 4.0 : 8.3 (HIGH) ; CVSS 3.1 : 7.7 (HIGH). Exploitation distante possible avec un compte authentifié à privilèges limités. | Theoretical | Mettre à jour Argo CD vers 3.4.15, 3.5.9, 3.6.3 ou ultérieur. Revoir les configurations de dépôts pour détecter toute altération, renforcer le RBAC (séparer create et update) et restreindre les permissions de gestion des dépôts. | [https://cvefeed.io/vuln/detail/CVE-2026-159570](https://cvefeed.io/vuln/detail/CVE-2026-159570)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-mfgm-4p7x-3ccr](https://github.com/argoproj/argo-cd/security/advisories/GHSA-mfgm-4p7x-3ccr)<br>[https://www.vulncheck.com/advisories/argo-cd-2.14.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-authorization-bypass-via-repository-create-upsert](https://www.vulncheck.com/advisories/argo-cd-2.14.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-authorization-bypass-via-repository-create-upsert) |
| **CVE-2026-159568** | 9.3 | N/A | FALSE | Argo CD (1.2.0 avant 3.4.19, 3.5.x avant 3.5.13, 3.6.x avant 3.6.7) | Cross-Site Scripting stocké (CWE-79) dans l'endpoint /api/badge | Vol de session et exécution d'actions arbitraires dans Argo CD au nom des utilisateurs connectés (création/modification d'applications, de dépôts, de clusters), avec risque de compromission de la chaîne de déploiement. CVSS 4.0 : 9.3 (CRITICAL) ; CVSS 3.1 : 8.7 (HIGH). Exploitation distante possible. | Theoretical | Mettre à jour Argo CD vers 3.4.19, 3.5.13, 3.6.7 ou ultérieur. Assainir les entrées utilisées pour la génération des SVG de badge, restreindre les comptes autorisés à créer des Applications et déployer une CSP stricte. | [https://cvefeed.io/vuln/detail/CVE-2026-159568](https://cvefeed.io/vuln/detail/CVE-2026-159568)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-88wr-8qw5-5gwv](https://github.com/argoproj/argo-cd/security/advisories/GHSA-88wr-8qw5-5gwv)<br>[https://www.vulncheck.com/advisories/argo-cd-1.2.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-stored-xss-via-api-badge](https://www.vulncheck.com/advisories/argo-cd-1.2.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-stored-xss-via-api-badge) |
| **CVE-2026-159566** | 8.7 | N/A | FALSE | Argo CD (0.5.0 avant 3.4.15, 3.5.0 avant 3.5.9, 3.6.0 avant 3.6.3) | Déréférencement de pointeur nul (CWE-476) — déni de service non authentifié | Déni de service persistant sur le plan de contrôle Argo CD : impossibilité de consulter ou de synchroniser les applications, perturbation des déploiements. CVSS 4.0 : 8.7 (HIGH) ; CVSS 3.1 : 7.5 (HIGH). Exploitation distante et non authentifiée. | Theoretical | Mettre à jour Argo CD vers 3.4.15, 3.5.9, 3.6.3 ou ultérieur. Restreindre l'exposition de l'API Argo CD, mettre en place un rate limiting et surveiller les redémarrages d'argocd-server. | [https://cvefeed.io/vuln/detail/CVE-2026-159566](https://cvefeed.io/vuln/detail/CVE-2026-159566)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-w7rw-fg89-2cjf](https://github.com/argoproj/argo-cd/security/advisories/GHSA-w7rw-fg89-2cjf)<br>[https://www.vulncheck.com/advisories/argo-cd-0.5.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-unauthenticated-dos-via-repository-api](https://www.vulncheck.com/advisories/argo-cd-0.5.0-before-3.4.15-3.5.0-before-3.5.9-and-3.6.0-before-3.6.3-unauthenticated-dos-via-repository-api) |
| **CVE-2026-159564** | 9.9 | N/A | FALSE | Argo CD (2.1.0 avant 3.4.19, 3.5.0 avant 3.5.13, 3.6.0 avant 3.6.7) | Injection d'arguments (CWE-88) dans Kustomize helmCharts releaseName — exécution de code à distance | Exécution de code arbitraire dans le pod repo-server, exposition des contenus de dépôts et des identifiants, avec possibilité d'escalade vers les clusters gérés et la chaîne de déploiement. CVSS 3.1 : 9.9 (CRITICAL) ; CVSS 4.0 : 9.4 (CRITICAL). Exploitation distante possible avec un compte à faibles privilèges. | Theoretical | Mettre à jour Argo CD vers 3.4.19, 3.5.13, 3.6.7 ou ultérieur. Restreindre la permission applications.get, interdire l'usage de releaseName avec --post-renderer dans les Kustomizations et surveiller les processus lancés par repo-server. | [https://cvefeed.io/vuln/detail/CVE-2026-159564](https://cvefeed.io/vuln/detail/CVE-2026-159564)<br>[https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw)<br>[https://www.vulncheck.com/advisories/argo-cd-2.1.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-rce-via-kustomize-helm-releasename](https://www.vulncheck.com/advisories/argo-cd-2.1.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-rce-via-kustomize-helm-releasename) |
| **CVE-2026-159562** | 9.9 | N/A | FALSE | Argo CD (repo-server et commit-server avec Source Hydrator) | Exécution de code à distance via suivi de liens symboliques dans .git (CWE-59) | Exécution de code arbitraire avec les privilèges du serveur Argo CD, compromission de la chaîne de déploiement, accès potentiel aux secrets et aux clusters gérés. | Theoretical | Mettre à jour vers 3.4.19, 3.5.13 ou 3.6.7. Restreindre les droits de push sur les dépôts suivis. Auditer les dépôts pour des liens symboliques malveillants. Appliquer le moindre privilège au repo-server et au commit-server. | [https://cvefeed.io/vuln/detail/CVE-2026-159562](https://cvefeed.io/vuln/detail/CVE-2026-159562) |
| **CVE-2026-159548** | 8.8 | N/A | FALSE | OpenShift PTP Operator avec agrégation de rôles OLMv0 | Escalade de privilèges due à une agrégation de rôles RBAC incorrecte (CWE-266) | Escalade de privilèges hors du périmètre administratif prévu, accès potentiel à des ressources cluster et compromission de la configuration OpenShift. | Theoretical | Désactiver l'agrégation de rôles OLMv0 si elle n'est pas strictement requise. Limiter les permissions de création et de mise à jour des ressources PTP. Appliquer le moindre privilège aux rôles de l'opérateur. Mettre à jour OpenShift vers une version sécurisée. | [https://cvefeed.io/vuln/detail/CVE-2026-159548](https://cvefeed.io/vuln/detail/CVE-2026-159548) |
| **CVE-2026-159537** | 8.5 | N/A | FALSE | Argo CD (interface web, Helm Chart Home URL) | XSS stocké via une URL home de Chart.yaml non validée (CWE-79) | Vol de session, actions API au nom de la victime et compromission de l'application Argo CD. | Theoretical | Mettre à jour vers 3.4.15, 3.5.9 ou 3.6.3. Valider les schémas d'URL. Restreindre les dépôts Helm autorisés. Sensibiliser les utilisateurs aux liens de charts non fiables. | [https://cvefeed.io/vuln/detail/CVE-2026-159537](https://cvefeed.io/vuln/detail/CVE-2026-159537) |
| **CVE-2026-159510** | 8.8 | N/A | FALSE | treg (tools-registry) 0.1.0 avant 0.28.0 | Injection d'arguments via POST /run (CWE-88) | Exécution de programmes arbitraires avec les privilèges de l'utilisateur du serveur treg et compromission de l'hôte. | Theoretical | Mettre à jour vers 0.28.0 ou ultérieure. Restreindre les droits d'enregistrement d'outils. Surveiller les requêtes POST /run. Valider les arguments. | [https://cvefeed.io/vuln/detail/CVE-2026-159510](https://cvefeed.io/vuln/detail/CVE-2026-159510) |
| **CVE-2026-159508** | 8.7 | N/A | FALSE | RuView wifi-densepose-sensing-server 0.3.1 à 0.3.4 | Authentification manquante sur les endpoints de streaming (CWE-306) | Fuite de données de présence, de pose et de signes vitaux en temps réel, avec atteinte à la vie privée. | Theoretical | Mettre à jour wifi-densepose-sensing-server vers une version corrigée. Vérifier la configuration de RUVIEW_API_TOKEN. Restreindre l'accès réseau aux endpoints de streaming. Auditer les contrôles d'accès. | [https://cvefeed.io/vuln/detail/CVE-2026-159508](https://cvefeed.io/vuln/detail/CVE-2026-159508) |
| **CVE-2026-159039** | 8.1 | N/A | FALSE | psqlODBC (pilote ODBC PostgreSQL) | Accès hors limites, use-after-free et double free dans les curseurs keyset et scrollable | Crash de l'application, corruption mémoire, fuite de données mémoire via les colonnes et modification inattendue de lignes. | Theoretical | Mettre à jour vers psqlODBC 18.00.0010. Utiliser sslmode=verify-full. Restreindre les droits de base de données. Surveiller les crashs et erreurs ODBC. | [https://cvefeed.io/vuln/detail/CVE-2026-159039](https://cvefeed.io/vuln/detail/CVE-2026-159039) |
| **CVE-2026-157950** | 8.8 | N/A | FALSE | Quarkus MCP Server HTTP (extension Quarkus MCP), utilisé notamment dans Apicurio Registry | Identifiants prévisibles permettant le détournement de connexions transitoires (CWE-340) | Interception ou modification de notifications, atteinte à la confidentialité et à l'intégrité des flux MCP. | Theoretical | Mettre à jour l'extension Quarkus MCP. Utiliser des identifiants non séquentiels et imprévisibles. Implémenter une validation de propriété. Appliquer les correctifs Red Hat. | [https://cvefeed.io/vuln/detail/CVE-2026-157950](https://cvefeed.io/vuln/detail/CVE-2026-157950) |
| **CVE-2026-107101** | 9.2 | N/A | FALSE | Trellix HX (appliances HX-DMZ et console HX) | Contournement d'authentification par injection d'en-tête Host | Accès non autorisé à des informations sensibles de la console HX, pouvant servir de point d'entrée pour une compromission plus large de l'appliance et des systèmes gérés. | Active | Appliquer immédiatement le correctif HX-DMZ HF1, déconnecter les appliances HX-DMZ vulnérables du réseau, limiter l'accès Internet direct au contrôleur, restreindre WebUI/SSH aux plages IP de confiance, limiter l'accès au port 3000, faire tourner les clés PKI et redéployer les agents en cas de compromission. | [https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html](https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html) |
| **CVE-2026-107105** | 9.2 | N/A | FALSE | Trellix HX (console HX et appliances HX-DMZ) | Contournement d'authentification permettant le téléversement arbitraire de fichiers | Téléversement arbitraire de fichiers dans un répertoire sensible, pouvant conduire à l'exécution de code, à la persistance ou à la compromission de la chaîne de mise à jour de sécurité de l'appliance. | Active | Appliquer HX-DMZ HF1, déconnecter les appliances vulnérables, restreindre WebUI/SSH et le port 3000, limiter l'accès Internet direct, vérifier l'intégrité des contenus de sécurité, faire tourner les clés PKI et redéployer les agents en cas de compromission. | [https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html](https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html) |
| **CVE-2026-13403** | 10.0 | N/A | FALSE | Trellix HX (console HX et appliances HX-DMZ) | Server-Side Request Forgery (SSRF) permettant l'exécution de commandes arbitraires | Exécution de commandes arbitraires sur une appliance de sécurité exposée, pouvant mener à la prise de contrôle complète de l'appliance, à la modification des politiques de sécurité et à la compromission des systèmes gérés. | Active | Appliquer HX-DMZ HF1 sans délai, déconnecter les appliances vulnérables, restreindre l'accès au management, limiter le port 3000, faire tourner les clés PKI et redéployer les agents en cas de compromission. | [https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html](https://thehackernews.com/2026/12/attackers-exploit-3-critical-trellix-hx.html) |
| **CVE-2026-126983** | 7.4 | N/A | FALSE | Windows 11 (23H2 à 26H2) et Windows Server 2022/2025, y compris Server Core | Usurpation (spoofing) par réutilisation de nonce dans SMB signing AES-GMAC | Un attaquant positionné en homme-du-milieu peut lire, modifier ou supprimer les fichiers accessibles à l'utilisateur connecté sans disposer de compte sur le serveur, contournant ainsi la protection de SMB signing. | None | Appliquer le correctif Microsoft dès disponibilité. En attendant : activer le chiffrement SMB obligatoire, en particulier sur SMB over RDMA ; désactiver AES-128-GMAC des algorithmes de signature ; ne pas désactiver SMB Multichannel sur les systèmes RDMA ; appliquer les correctifs Samba sur les systèmes Linux. | [https://thehackernews.com/2026/12/microsoft-warns-of-unpatched-smb-flaw.html](https://thehackernews.com/2026/12/microsoft-warns-of-unpatched-smb-flaw.html) |
| **CVE-2026-143945** | N/A | N/A | FALSE | Node.js 26 versions 26.15.0 et antérieures ; Node.js 27 alpha versions 27.0.0-alpha.0.3.0 et antérieures | Corruption mémoire dans JSON.parse() permettant l'exécution de code à distance | Exécution de code arbitraire avec les privilèges du processus Node.js, pouvant permettre l'installation de programmes, la consultation ou modification de données, ou la création de comptes. | Theoretical | Appliquer les mises à jour Node.js corrigées, valider et filtrer les entrées JSON, restreindre l'exposition des services Node.js, surveiller les processus et appliquer les recommandations MS-ISAC. | [https://www.cisecurity.org/advisory/a-vulnerability-in-nodejs-could-allow-for-remote-code-execution_2026-165](https://www.cisecurity.org/advisory/a-vulnerability-in-nodejs-could-allow-for-remote-code-execution_2026-165) |
| **CVE-2026-146388** | N/A | N/A | FALSE | Noyau Linux (pilote TUN), versions depuis Linux 3.6 et backports 3.4.9/3.5.2 | Use-after-free dans le pilote TUN permettant une lecture arbitraire de mémoire noyau | Divulgation d'informations sensibles de la mémoire noyau à un utilisateur local non privilégié, pouvant faciliter des contournements de protections comme KASLR. | None | Appliquer les correctifs du noyau stable, mettre à jour les noyaux Debian dès disponibilité, restreindre la création de namespaces utilisateur et l'accès aux périphériques TUN. | [https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html](https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html)<br>[https://fosstodon.org/@sigint/117843774952112021](https://fosstodon.org/@sigint/117843774952112021) |
| **CVE-2026-146391** | N/A | N/A | FALSE | Noyau Linux (pilote TAP), versions depuis Linux 2.6.34 | Use-after-free dans le pilote TAP permettant une lecture de mémoire noyau | Divulgation d'informations de la mémoire noyau à un attaquant local disposant de privilèges réseau dans le namespace, pouvant faciliter d'autres attaques. | None | Appliquer les correctifs du noyau stable, restreindre l'accès aux périphériques TAP et les droits d'administration réseau dans les namespaces. | [https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html](https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html)<br>[https://fosstodon.org/@sigint/117843774952112021](https://fosstodon.org/@sigint/117843774952112021) |
| **CVE-2026-157425** | N/A | N/A | FALSE | Noyau Linux (cible iSCSI) | Condition de course dans la négociation de login iSCSI provoquant un crash du noyau | Déni de service par crash du noyau sur les serveurs de stockage Linux exposant des cibles iSCSI, pouvant entraîner l'indisponibilité des services de stockage. | None | Appliquer les correctifs noyau, restreindre l'accès réseau aux cibles iSCSI, surveiller les tentatives de login anormales et isoler les serveurs non patchés. | [https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html](https://thehackernews.com/2026/12/548-linux-kernel-cves-land-in-one-day.html)<br>[https://fosstodon.org/@sigint/117843774952112021](https://fosstodon.org/@sigint/117843774952112021) |
| **CVE-2026-155101** | 9.8 | N/A | FALSE | MongoDB Ops Manager 9.0.0 avant 9.0.3 et 8.0.0 avant 8.0.29 | Prise de contrôle de compte via confusion de nom d'utilisateur (case-fold twin) | Prise de contrôle administrative complète de la console Ops Manager, permettant de lire et modifier les données, de verrouiller l'utilisateur légitime et de compromettre les sauvegardes et la surveillance des serveurs MongoDB. | Theoretical | Mettre à jour vers 9.0.3 ou 8.0.29, désactiver l'auto-enregistrement, retirer la console d'Internet, vérifier les journaux d'audit et les comptes sans mot de passe local, et inclure les consoles de test et de reprise après sinistre. | [https://www.infoworld.com/article/4265192/mongodbs-christmas-gift-two-critical-account-takeover-flaws-amidst-a-herd-of-cves-2.html](https://www.infoworld.com/article/4265192/mongodbs-christmas-gift-two-critical-account-takeover-flaws-amidst-a-herd-of-cves-2.html)<br>[https://mastobot.ping.moi/@Bobe_bot/117843769666859563](https://mastobot.ping.moi/@Bobe_bot/117843769666859563) |
| **CVE-2026-159120** | 9.4 | N/A | FALSE | MongoDB Ops Manager 7.0.0 avant 7.0.23 et 8.0.0 avant la version corrigée | Exposition d'un identifiant de réinitialisation de mot de passe permettant la prise de contrôle de compte | Prise de contrôle de comptes Ops Manager, y compris des comptes privilégiés, permettant l'accès aux données et aux fonctions d'administration. | Theoretical | Appliquer les mises à jour corrigées, vérifier et corriger les comptes sans mot de passe local, restreindre l'accès à la console et surveiller les réinitialisations de mot de passe. | [https://www.infoworld.com/article/4265192/mongodbs-christmas-gift-two-critical-account-takeover-flaws-amidst-a-herd-of-cves-2.html](https://www.infoworld.com/article/4265192/mongodbs-christmas-gift-two-critical-account-takeover-flaws-amidst-a-herd-of-cves-2.html)<br>[https://mastobot.ping.moi/@Bobe_bot/117843769666859563](https://mastobot.ping.moi/@Bobe_bot/117843769666859563) |
| **CVE-2026-137688** | N/A | N/A | FALSE | QEMU (implémentation vhost-net) | Vulnérabilité dans l'implémentation vhost-net de QEMU | Selon la nature exacte de la faille, un attaquant pourrait affecter la confidentialité, l'intégrité ou la disponibilité de l'hôte de virtualisation ou des machines virtuelles. | None | Appliquer les correctifs QEMU dès disponibilité, restreindre les capacités réseau des machines virtuelles, isoler les charges non fiables et surveiller les hôtes de virtualisation. | [https://fed.brid.gy/r/https://bsky.app/profile/did:plc:wjohl6xdbk2az53ufpxzuujd/post/3n5gydd4gak2y](https://fed.brid.gy/r/https://bsky.app/profile/did:plc:wjohl6xdbk2az53ufpxzuujd/post/3n5gydd4gak2y) |
| **** | N/A | N/A | FALSE | PaperCut NG/MF (serveurs exposés sur Internet) | Exploitation active de plusieurs vulnérabilités zero-day non divulguées, via des chaînes d'exploitation assistées par IA | Compromission de serveurs d'impression exposés sur Internet, création de comptes administrateur, modification de configuration, exécution de code et mouvements latéraux. | Active | Bloquer l'accès Internet public aux serveurs affectés, y compris via reverse proxy, jusqu'à l'application des correctifs. Rechercher les signes de compromission. Mettre à jour vers 26.0.8 ou 25.0.15 dès disponibilité. Mettre à niveau les versions 24 et antérieures vers la version 26. Surveiller les connexions sortantes et les journaux. | [https://thehackernews.com/2026/12/papercut-warns-of-ai-generated-attacks.html](https://thehackernews.com/2026/12/papercut-warns-of-ai-generated-attacks.html) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="papercut-ngmf-plusieurs-vulnerabilites-zero-day-activement-exploitees-dans-des-attaques-multi-etapes-assistees-par-ia-avis-cert-fr-certfr-2026-ale-025"></div>

## PaperCut NG/MF : plusieurs vulnérabilités zero-day activement exploitées dans des attaques multi-étapes assistées par IA (avis CERT-FR CERTFR-2026-ALE-025)

### Résumé

Le 24 décembre 2026, l'éditeur PaperCut a publié une annonce anticipée d'une mise à jour de sécurité importante pour PaperCut NG et MF, planifiée le 29 décembre 2026 (Field Effect indique une publication le 28 décembre 2026 à 23h00 UTC). Les identifiants CVE et les détails techniques seront publiés avec cette mise à jour. Selon l'éditeur, des attaques multi-étapes complexes générées par intelligence artificielle sont actuellement développées et utilisées contre les serveurs PaperCut NG et MF, et des exploitations ciblées de serveurs accessibles depuis Internet ont été observées ; il s'agirait de la seconde campagne d'attaques assistées par IA visant ces produits en quelques mois, délibérément programmée pendant la période de fin d'année pour tirer parti de la réduction des effectifs. Les versions affectées sont PaperCut MF et NG 24 et antérieures, 25.0.x antérieures à 25.0.15 et 26.0.x antérieures à 26.0.8 ; les versions 26.0.7 et 25.0.14 (mise à jour du 10 décembre 2026) restent vulnérables. Pour la version 24 et antérieures, les correctifs ne peuvent pas être rétroportés : une mise à niveau vers la version 26 puis l'installation de 26.0.8 est nécessaire. PaperCut Hive, Pocket, Mobility Print et Print Deploy ne sont pas affectés. L'éditeur recommande de bloquer immédiatement toutes les connexions entrantes depuis Internet vers les serveurs PaperCut exposés, y compris via un proxy inverse, et de recourir à un VPN pour l'administration ; le masquage de l'adresse ou le changement de port ne constitue pas une protection. Les indicateurs de compromission fournis sont comportementaux : comptes administrateurs ou utilisateurs inconnus, créations puis suppressions de comptes, modifications inattendues de droits administrateur, scans et modifications de Site Servers ou de configuration non effectués par l'équipe, fichiers de plugin non installés dans [install dir]/server/lib-ext/, fichier server.log absent, tronqué ou modifié, redémarrages de service inexpliqués, connexions sortantes inconnues du serveur applicatif et alertes EDR/WAF/SIEM/IDS-IPS. Field Effect précise que l'exploitation dépend de l'accès réseau au serveur vulnérable, que les déploiements internes restent à risque si des utilisateurs ou équipements non fiables peuvent joindre le serveur applicatif, et que la désactivation de fonctionnalités produit n'élimine pas l'exposition.

---

### Analyse opérationnelle

Les serveurs applicatifs PaperCut NG/MF exposés sur Internet constituent la priorité absolue : ils sont directement attaquables via des chaînes de vulnérabilités et disposent souvent d'un accès à l'annuaire (AD/LDAP), aux Site Servers et aux imprimantes, ce qui en fait un point d'appui idéal pour un mouvement latéral. La fenêtre de risque est maximale entre le 24 et le 29 décembre 2026, faute de correctif et avec des effectifs réduits. La mesure technique immédiate est le blocage de tout flux entrant Internet (y compris via reverse proxy, NAT ou port forwarding) et la bascule de l'administration sur VPN. La détection repose exclusivement sur des indicateurs comportementaux : il faut donc instrumenter le serveur (journaux applicatifs, EDR, WAF, proxy, NetFlow) et lancer une chasse ciblée sur les comptes, les droits, les plugins dans [install dir]/server/lib-ext/, l'intégrité de server.log, les redémarrages de service et les connexions sortantes. Les versions 26.0.7 et 25.0.14 étant encore vulnérables, la mise à jour du 10 décembre ne doit pas être considérée comme une remédiation. Les organisations en version 24 ou antérieure doivent planifier une migration vers la version 26 avant d'appliquer 26.0.8, ce qui allonge le délai de remédiation et impose un confinement réseau prolongé.

---

### Implications stratégiques

Cette campagne illustre une tendance de fond : l'automatisation par IA d'enchaînements multi-vulnérabilités sur des applications d'entreprise exposées, avec un ciblage temporel des périodes de faible disponibilité des équipes (fêtes de fin d'année). Pour les dirigeants, elle rappelle que les serveurs d'impression, souvent perçus comme des actifs secondaires, sont en réalité des systèmes critiques connectés à l'annuaire et donc des vecteurs d'accès à fort impact. La publication d'une annonce anticipée sans CVE ni détails techniques crée une fenêtre d'incertitude de plusieurs jours qui doit être couverte par des mesures compensatoires organisationnelles (astreinte, blocage réseau, surveillance renforcée). L'absence de rétroportage des correctifs pour les versions 24 et antérieures impose une décision budgétaire et de planification de migration. Enfin, la répétition de campagnes assistées par IA sur un même produit en quelques mois signale une industrialisation de l'exploitation et justifie une revue de l'exposition Internet de l'ensemble du parc applicatif, au-delà de PaperCut.

---

### Recommandations

* Bloquer immédiatement tout accès entrant depuis Internet vers les serveurs PaperCut NG/MF, y compris au travers des reverse proxies, et ne pas se limiter à un changement de port ou à un masquage d'adresse.
* Basculer l'administration et les services distants sur VPN uniquement.
* Rechercher sans délai les indicateurs de compromission comportementaux listés par l'éditeur (comptes inconnus, plugins dans [install dir]/server/lib-ext/, server.log altéré, redémarrages inexpliqués, connexions sortantes anormales).
* Appliquer les versions 26.0.8 et 25.0.15 dès leur publication et planifier la migration des versions 24 et antérieures vers la version 26.
* Ne pas considérer les versions 26.0.7 et 25.0.14 comme corrigées.
* Renforcer la supervision (EDR, WAF, SIEM, proxy, NetFlow) sur les serveurs applicatifs PaperCut et maintenir une astreinte pendant la période de fin d'année.
* Vérifier l'absence de mouvement latéral vers les contrôleurs de domaine, les Site Servers et les partages de fichiers, et réinitialiser les secrets d'accès si compromission suspectée.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser exhaustivement tous les serveurs PaperCut NG/MF (versions 24 et antérieures, 25.0.x < 25.0.15, 26.0.x < 26.0.8) et cartographier leur exposition (Internet direct, reverse proxy, port forwarding, NAT).
* Préparer une règle de blocage d'urgence de tout trafic entrant Internet vers les serveurs PaperCut, y compris au travers des reverse proxies, et vérifier qu'elle peut être activée en moins d'une heure.
* Vérifier la disponibilité d'un accès VPN pour l'administration et les services distants ; interdire l'administration exposée.
* Confirmer les sauvegardes du serveur applicatif, de la base de données et des fichiers de configuration, et tester une restauration.
* Vérifier la collecte et la rétention des journaux (server.log, journaux Windows/Linux, journaux d'authentification AD/LDAP) vers le SIEM.
* Planifier une fenêtre de maintenance pour l'application des versions 26.0.8 et 25.0.15 dès leur publication (29 décembre 2026 selon le CERT-FR, 28 décembre 2026 23h00 UTC selon Field Effect).
* Préparer la communication de crise et la liste des contacts (RSSI, DSI, éditeur, autorités) pour la période de fin d'année à effectif réduit.

#### Phase 2 — Détection et analyse

* Rechercher la présence de comptes administrateurs ou utilisateurs inconnus de l'équipe d'administration.
* Analyser les journaux pour identifier des créations puis suppressions de comptes, ou des modifications inattendues de droits administrateur.
* Détecter des actions de scan, des modifications de Site Servers ou de configuration non effectuées par l'équipe.
* Rechercher des fichiers de plugin non installés par l'équipe dans [install dir]/server/lib-ext/.
* Vérifier l'intégrité et la présence du fichier server.log (absent, tronqué ou modifié).
* Corréler les redémarrages de service inexpliqués avec les journaux système et les alertes EDR.
* Surveiller les connexions sortantes inconnues du serveur applicatif vers des adresses non familières (proxy, pare-feu, NetFlow).
* Exploiter les alertes EDR, WAF, SIEM et IDS/IPS impliquant le serveur applicatif PaperCut.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer immédiatement l'ensemble des connexions entrantes depuis Internet vers les serveurs PaperCut exposés, y compris via reverse proxy ; ne pas se contenter d'un changement de port ou d'un masquage d'adresse.
* Restreindre l'administration et les services distants au seul VPN.
* Isoler du réseau le serveur applicatif suspecté compromis tout en préservant les preuves (image mémoire, copie des journaux, du répertoire d'installation et de lib-ext).
* Désactiver et révoquer les comptes suspects, réinitialiser les secrets (comptes de service, bind LDAP/AD, certificats, clés d'API).
* Appliquer les versions 26.0.8 / 25.0.15 dès leur publication ; pour les versions 24 et antérieures, migrer vers la version 26 puis appliquer 26.0.8 (correctifs non rétroportables).
* Vérifier l'absence de mouvement latéral vers les services connectés (contrôleurs de domaine, serveurs de fichiers, Site Servers).

#### Phase 4 — Activités post-incident

* Réaliser un post-mortem documenté : vecteur d'entrée, chaîne d'exploitation, comptes créés, données et systèmes impactés.
* Auditer l'ensemble des comptes et des droits sur le serveur applicatif et les systèmes connectés ; nettoyer les comptes et plugins non légitimes.
* Durcir la configuration : suppression de l'exposition Internet, authentification renforcée des administrateurs, restriction des sorties réseau, journalisation centralisée et immuable.
* Évaluer l'obligation de notification (autorités de contrôle, CNIL, clients) en cas d'accès à des données personnelles ou de fuite.
* Mettre à jour la CMDB, la politique de gestion des correctifs et le plan de continuité pour les serveurs d'impression.
* Programmer une revue de sécurité du serveur et un test de restauration après remédiation.

#### Phase 5 — Threat Hunting (proactif)

* Chasser rétroactivement (30 à 90 jours) les créations/suppressions de comptes et élévations de privilèges dans les journaux PaperCut et AD/LDAP.
* Rechercher des artefacts de persistance dans [install dir]/server/lib-ext/ et comparer les empreintes des plugins avec une base saine.
* Rechercher des connexions sortantes anormales depuis les serveurs applicatifs vers Internet (TLS, ports non standards, domaines récents).
* Corréler les fenêtres de redémarrage de service et de modification de configuration avec les journaux d'accès Web et WAF.
* Intégrer les CVE et indicateurs techniques publiés avec la mise à jour du 29 décembre 2026 dès leur disponibilité et relancer une chasse ciblée.
* Surveiller les TTP d'attaques assistées par IA (enchaînement automatisé de vulnérabilités, scans multi-étapes) sur les services d'impression et les applications exposées comparables.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxps://www[.]papercut[.]com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/` | High |
| DOMAIN | `papercut[.]com` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploitation d'une application exposée sur Internet (serveur applicatif PaperCut NG/MF) via un enchaînement de vulnérabilités |
| **T1505.003** | Dépôt de fichiers de plugin non autorisés dans [install dir]/server/lib-ext/ pouvant servir de point d'ancrage persistant |
| **T1136** | Création de comptes administrateurs ou utilisateurs inconnus de l'équipe d'administration |
| **T1098** | Modification inattendue des droits administrateur et de la configuration des Site Servers |
| **T1070** | Suppression ou troncature du fichier server.log et suppression de comptes créés pour effacer les traces |
| **T1078** | Utilisation de comptes légitimes ou créés pour maintenir l'accès au serveur applicatif |

---

### Sources

* [https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-025/](https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-025/)
* [https://fieldeffect.com/blog/active-exploitation-of-zero-day-vulnerabilities-in-ngmf-servers](https://fieldeffect.com/blog/active-exploitation-of-zero-day-vulnerabilities-in-ngmf-servers)


---

<div id="detecter-les-vulnerabilites-du-systeme-dexploitation-les-problemes-que-nous-avons-rencontres-et-comment-nous-les-avons-resolus-dans-kaspersky-vm"></div>

## Détecter les vulnérabilités du système d'exploitation : les problèmes que nous avons rencontrés et comment nous les avons résolus dans Kaspersky VM

### Résumé

L'article de Securelist (Kaspersky) décrit les difficultés rencontrées pour détecter de manière fiable les vulnérabilités des systèmes d'exploitation dans un outil de gestion des vulnérabilités. Le modèle naïf — récupérer l'avis éditeur, identifier la version affectée, récupérer la version installée, comparer — a produit un nombre anormalement élevé de faux positifs sur Windows. Windows ne dispose pas d'un emplacement unique recensant tous les correctifs installés : les informations sont réparties entre le registre, les sources WMI (API système, applications tierces), la base de mises à jour locale et les serveurs connectés via les objets COM de l'API Windows Update, ainsi que les journaux d'événements et fichiers ETL. Les mises à jour cumulatives posent un second problème : l'absence d'un KB listé dans un avis ne signifie pas que le système est vulnérable, un correctif plus récent pouvant intégrer les correctifs antérieurs. L'article évoque également des données MSRC incomplètes ou inexactes et la complexité du nommage des produits Microsoft. Côté Linux, l'éditeur explique ne pas avoir utilisé les données BDU, s'appuyer sur les données OVAL fournies par les éditeurs de distributions, mais se heurter à la multiplicité des implémentations d'un même standard et au fait qu'OVAL est conçu pour être exécuté ; les systèmes Debian ajoutent des cas où le paquet n'est pas listé dans OVAL et où les statuts sont cachés dans les commentaires, tandis que les systèmes RPM réservent aussi des surprises (backports, versions divergentes). L'article conclut sur la logique de détection actuellement retenue.

---

### Analyse opérationnelle

Pour les équipes SecOps et vuln management, cet article rappelle que la qualité de la détection de vulnérabilités dépend d'abord de la qualité de l'inventaire : un inventaire imprécis rend inutile une base de vulnérabilités exacte. Les praticiens doivent vérifier que leur scanner agrège plusieurs sources d'inventaire de correctifs Windows (registre, WMI, Windows Update COM, journaux/ETL) et gère la supersession des KB pour éviter des vagues de faux positifs qui saturent les équipes de remédiation. Sur Linux, la détection doit tenir compte des spécificités par distribution (Debian, RPM) et de la présence de backports, sous peine de classer à tort des systèmes comme vulnérables ou corrigés. Ces éléments ont un impact direct sur la priorisation, sur la charge de travail des équipes et sur la fiabilité du reporting de conformité.

---

### Implications stratégiques

La fiabilité des données de vulnérabilité est un enjeu de gouvernance : des faux positifs massifs érodent la confiance dans les tableaux de bord, faussent les indicateurs de risque présentés au management et détournent des ressources de remédiation. Les organisations doivent considérer l'inventaire et la normalisation des données comme un investissement de sécurité à part entière, et non comme un détail d'outillage. L'absence de source unique d'inventaire des correctifs Windows et l'hétérogénéité des implémentations OVAL sur Linux illustrent la dépendance aux données éditeurs et la nécessité d'une validation continue des chaînes de détection.

---

### Recommandations

* Agréger plusieurs sources d'inventaire des correctifs Windows (registre, WMI, API Windows Update COM, journaux d'événements, fichiers ETL) plutôt que de s'appuyer sur une source unique.
* Implémenter la gestion de la supersession des KB pour éviter les faux positifs liés aux mises à jour cumulatives.
* Valider et normaliser le nommage des produits Microsoft avant tout rapprochement avec les avis MSRC.
* Sur Linux, exécuter une logique de détection de type OVAL adaptée à chaque distribution et gérer explicitement les backports et les paquets absents des données OVAL.
* Mettre en place un processus de qualification et de déduplication des faux positifs avant escalade aux équipes de remédiation.
* Surveiller la fraîcheur et la complétude des flux de données vulnérabilités (MSRC, OVAL, avis éditeurs) et alerter en cas de rupture.
* Réconcilier périodiquement l'inventaire du scanner avec la CMDB et les agents de gestion de parc.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Définir les sources de vérité par système d'exploitation : MSRC et catalogue Windows Update pour Windows, avis éditeurs et données OVAL pour Linux.
* Cartographier les emplacements d'inventaire des correctifs Windows (registre, WMI/API système, base Windows Update via COM, journaux d'événements et fichiers ETL).
* Documenter la politique de gestion des mises à jour cumulatives et des correctifs supersédés pour éviter les faux positifs.
* Valider la couverture de l'inventaire logiciel (agents, CMDB, scanners) et la fraîcheur des flux de données vulnérabilités.
* Définir des règles de priorisation (score CVSS, exploitabilité, exposition, criticité de l'actif) et des seuils de remédiation.

#### Phase 2 — Détection et analyse

* Comparer la version d'OS et les correctifs réellement installés aux plages de versions affectées des avis éditeurs.
* Prendre en compte la supersession des KB : l'absence d'un KB listé n'implique pas nécessairement une vulnérabilité si un correctif plus récent est installé.
* Gérer les particularités de nommage des produits Microsoft pour éviter les rapprochements erronés.
* Pour Linux, exécuter une logique de détection de type OVAL en tenant compte des différences d'implémentation entre distributions.
* Traiter les cas Debian : paquets absents des données OVAL et statuts de vulnérabilité cachés dans les commentaires des avis.
* Traiter les cas RPM : backports et versions de paquets divergentes des versions amont.
* Qualifier et dédupliquer les faux positifs avant escalade vers les équipes de remédiation.

#### Phase 3 — Confinement, éradication et récupération

* Isoler ou restreindre les actifs porteurs de vulnérabilités critiques exploitables et exposées en attendant la remédiation.
* Appliquer les mesures compensatoires (pare-feu, segmentation, désactivation de services, WAF) sur les systèmes non patchables à court terme.
* Prioriser le patch management sur les actifs exposés sur Internet et les systèmes à privilèges.
* Documenter les exceptions et les risques acceptés avec validation formelle.

#### Phase 4 — Activités post-incident

* Mesurer l'efficacité de la détection (taux de faux positifs/négatifs) et corriger la logique de corrélation.
* Mettre à jour les sources de données et les connecteurs (MSRC, OVAL, avis éditeurs) et surveiller leur fraîcheur.
* Réconcilier l'inventaire avec la réalité des hôtes et améliorer la collecte multi-sources.
* Produire un reporting de conformité et de tendance à destination du management.
* Revoir les délais de remédiation et les SLA par criticité.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les hôtes dont l'inventaire de correctifs est incomplet ou incohérent (absence de données, sources en échec).
* Identifier les systèmes dont la version d'OS n'est plus supportée par l'éditeur et qui ne reçoivent plus de correctifs.
* Corréler les vulnérabilités détectées avec les alertes EDR/SIEM pour repérer une exploitation effective.
* Vérifier les écarts entre les paquets réellement installés et les versions attendues sur les systèmes Debian et RPM.
* Contrôler périodiquement la cohérence entre l'inventaire du scanner, la CMDB et les agents de gestion de parc.

---

### Sources

* [https://securelist.com/operation-system-vulnerability-management/122477/](https://securelist.com/operation-system-vulnerability-management/122477/)


---

<div id="uninet-by-vexy"></div>

## UniNet By vexy

### Résumé

La page RansomLook du groupe Vexy recense l'activité de son site de fuite : 51 publications au total, 18 sur les 30 derniers jours et 7 sur les 7 derniers jours, avec un uptime moyen de 93 % sur 30 jours et une dernière publication le 25 décembre 2026 à 00h20. Le groupe dispose d'un portail Tor (hxxp://vexytsr3chimdz6siwaqi2lvxxwfkxvffkpwyanr2llequ2hkm56jvqd[.]onion), d'un identifiant Tox et d'une règle d'affiliation. Les victimes récentes publiées incluent UniNet, présenté comme un organisme gouvernemental thaïlandais exploitant le réseau national d'éducation et de recherche pour les universités et collèges ; Regard Caméra, association française à but non lucratif de Plaisance-du-Touch organisant des festivals de cinéma ; TUS Network, fournisseur d'accès Internet et société d'infrastructure IT indonésienne ; Guangdong Nanfeng Group, conglomérat privé chinois diversifié ; Sunset Ripples Wedding, petite entreprise de photographie de mariage à Séoul ; SG Consultants, cabinet de conseil multidisciplinaire basé à Singapour ; ainsi que deux publications « Unknown - France » et « Unknown - Netherlands » non rattachées à une entité identifiée.

---

### Analyse opérationnelle

L'activité du groupe est soutenue (18 publications en 30 jours, 7 en 7 jours) et son portail Tor reste disponible 93 % du temps, ce qui en fait une source de veille prioritaire. Les équipes SOC doivent surveiller les nouvelles publications et qualifier rapidement toute mention de l'organisation ou de ses partenaires. Le blocage du domaine onion au niveau proxy/DNS et pare-feu est une mesure de réduction de surface simple, mais la véritable valeur opérationnelle réside dans la détection des exfiltrations et des accès anormaux précédant la publication. La présence de victimes françaises, y compris de petites structures associatives, rappelle que les entités à faible maturité de sécurité sont des cibles récurrentes et doivent être couvertes par des dispositifs de veille mutualisés.

---

### Implications stratégiques

Le ciblage d'un opérateur de réseau national d'éducation et de recherche (UniNet) et d'un fournisseur d'accès Internet indonésien (TUS Network) illustre la volonté des groupes d'extorsion de frapper des infrastructures critiques et des fournisseurs de connectivité, avec un effet de contagion potentiel sur leurs membres et clients. La dispersion géographique des victimes (Thaïlande, France, Indonésie, Chine, Corée du Sud, Singapour, Pays-Bas) indique une approche opportuniste plutôt que sectorielle. Pour les dirigeants, ces publications constituent un indicateur de risque de tiers à intégrer dans les programmes de gestion du risque fournisseurs et dans les exercices de crise, en particulier pour les organisations dont les données sont hébergées ou transitent par des prestataires réseau.

---

### Recommandations

* Mettre en place une veille quotidienne des publications du groupe Vexy et des agrégateurs de type RansomLook, avec alerte automatique sur les noms d'organisation, de filiales et de partenaires.
* Bloquer l'accès au portail onion du groupe au niveau proxy, DNS et pare-feu.
* Préparer et tester une procédure de qualification de revendication (vérification des échantillons de données, horodatage, préservation des preuves).
* Renforcer la détection des exfiltrations (volumes sortants anormaux, archives, transferts vers le cloud) et la supervision des accès distants.
* Intégrer le risque de tiers (FAI, hébergeurs, prestataires réseau) dans l'analyse de risque et les plans de continuité.
* Sensibiliser les entités à faible maturité (associations, PME) aux risques d'extorsion et aux mesures de base (sauvegardes hors ligne, MFA, correctifs).

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir une veille active sur les sites de fuite Tor (dont le portail onion de Vexy) et sur les agrégateurs de type RansomLook, avec collecte horodatée des publications.
* Disposer d'une liste de contacts de crise (RSSI, DSI, direction juridique, communication, assurance cyber, autorités) activable 24/7, y compris en période de fêtes.
* Préparer des modèles de notification de victimes et de communication de crise, ainsi que la procédure de qualification d'une revendication.
* Vérifier la couverture des sauvegardes hors ligne et l'existence d'un plan de restauration testé.
* Cartographier les données sensibles et les obligations de notification applicables (RGPD, CNIL, secteurs régulés).

#### Phase 2 — Détection et analyse

* Surveiller les nouvelles publications du groupe Vexy et détecter toute mention de l'organisation, de ses filiales, partenaires ou fournisseurs.
* Corréler les publications avec les journaux d'accès, les alertes EDR/SIEM et les éventuelles exfiltrations de données.
* Rechercher des indicateurs d'accès initial et de persistance (comptes créés, VPN, accès distants, tâches planifiées) en cas de revendication crédible.
* Vérifier l'intégrité et la disponibilité des sauvegardes et des journaux de sécurité.
* Qualifier la crédibilité de la revendication (échantillons de données, captures, descriptions de la victime).

#### Phase 3 — Confinement, éradication et récupération

* Bloquer au niveau proxy/DNS et pare-feu l'accès au domaine onion du groupe et aux domaines associés.
* En cas de compromission confirmée : isoler les systèmes concernés, révoquer les comptes et secrets exposés, couper les accès distants suspects.
* Préserver les preuves (images, journaux, échantillons de données publiées) pour l'analyse et les autorités.
* Activer la cellule de crise et interdire toute communication ou négociation non encadrée avec le groupe.
* Évaluer l'exposition des tiers (clients, partenaires, fournisseurs) mentionnés dans les publications.

#### Phase 4 — Activités post-incident

* Documenter l'incident, la chronologie et les données impactées ; mettre à jour l'analyse de risque.
* Notifier les autorités et les personnes concernées conformément aux obligations légales et sectorielles.
* Renforcer les contrôles d'accès, la segmentation, la MFA et la supervision des accès distants.
* Mettre à jour la veille sur le groupe Vexy et ses affiliés, et suivre l'évolution de son activité.
* Réaliser un retour d'expérience et ajuster le plan de réponse à incident et les scénarios de crise.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux les accès et exfiltrations anormaux précédant la publication (volumes sortants, archives, transferts cloud).
* Chasser les artefacts de persistance et les comptes non légitimes sur les systèmes exposés.
* Surveiller les mentions de l'organisation et de ses partenaires sur les canaux de fuite et les forums cybercriminels.
* Analyser les domaines victimes publiés pour identifier des corrélations sectorielles ou géographiques (France, Asie du Sud-Est, télécoms, éducation).
* Vérifier l'exposition des services d'accès distant et des infrastructures réseau des entités du même secteur.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxp://vexytsr3chimdz6siwaqi2lvxxwfkxvffkpwyanr2llequ2hkm56jvqd[.]onion` | High |
| DOMAIN | `sunset-ripples-wedding[.]com` | Medium |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Extorsion financière via la publication de victimes sur un site de fuite (leak site) et menace de divulgation de données |
| **T1591** | Collecte d'informations sur les victimes (secteur, localisation, activité) pour cibler et pressionner lors de l'extorsion |

---

### Sources

* [https://www.ransomlook.io//group/vexy](https://www.ransomlook.io//group/vexy)


---

<div id="les-trois-megabanques-japonaises-fixent-ios-18-comme-version-minimale-pour-les-services-bancaires-sur-iphone-en-deux-jours-apres-des-signalements-diphone-sous-un-ancien-ios-detournes-et-de-comptes-vides-smbc-retire-son-application-des-anciens-ios-et-pour-certains-utilisateurs-la-connexion-via-navigateur-mufg-bank-bloque-les-virements-depuis-ces-iphone-et-mizuho-met-fin-au-support-de-lapplication-a-partir-du-25-decembre-mufg-et-lassociation-des-banquiers-japonais-avertissent-que-les-iphone-peuvent-etre-infectes-via-des-publiciteshttpsjapancyberwatchcomarticlesjapan-megabanks-cut-off-iphones-below-ios-18-2026japan-infosec-ios-banking"></div>

## Les trois mégabanques japonaises fixent iOS 18 comme version minimale pour les services bancaires sur iPhone en deux jours, après des signalements d'iPhone sous un ancien iOS détournés et de comptes vidés. SMBC retire son application des anciens iOS (et, pour certains utilisateurs, la connexion via navigateur), MUFG Bank bloque les virements depuis ces iPhone, et Mizuho met fin au support de l'application à partir du 25 décembre. MUFG et l'Association des banquiers japonais avertissent que les iPhone peuvent être infectés via des publicités.https://japancyberwatch.com/articles/japan-megabanks-cut-off-iphones-below-ios-18-2026#Japan #infosec #iOS #banking

### Résumé

Les trois plus grandes banques japonaises ont fixé iOS 18 comme version minimale pour les services bancaires sur iPhone en deux jours, après des signalements de prises de contrôle d'iPhone sous d'anciennes versions d'iOS et de comptes vidés. Sumitomo Mitsui Banking Corporation (SMBC) a annoncé le 21 décembre 2026 la fin progressive du support de son application pour les iPhone sous iOS 18 à compter du 23 décembre ; les clients dont l'iPhone est enregistré pour SMBC Safety Pass et qui ne peuvent pas mettre à jour perdent également l'accès par navigateur jusqu'à régularisation en agence. MUFG Bank a indiqué le 22 décembre que, pour protéger les dépôts de ses clients, les iPhone sous iOS 18 ne peuvent plus effectuer de virements et paiements à compter du 23 décembre, la consultation des soldes et relevés restant possible ; son application cessera de fonctionner sur ces appareils après une mise à jour en janvier 2027. Mizuho Bank met fin au support de son application sous iOS 18 à compter du 25 décembre, deux semaines après avoir abandonné iOS 15, son service navigateur restant opérationnel. MUFG Bank et l'Association des banquiers japonais avertissent que les iPhone peuvent être infectés par un programme malveillant lors de l'affichage ou du clic sur des publicités sur les réseaux sociaux ou les sites vidéo, et que les téléphones infectés peuvent être opérés par un tiers ; ni l'un ni l'autre ne nomme de version d'iOS ni de vulnérabilité. Le Kobe Shimbun a rapporté le cas de trois clients SMBC ayant perdu plusieurs millions de yens chacun entre le 27 novembre et le 18 décembre, avec des plafonds de virement relevés à environ 10 millions de yens et, dans un cas, un prêt crédit contracté puis transféré ; la police a indiqué au journal que les téléphones étaient des iPhone sous iOS 16. Un client de Hyogo a validé une invite « update? » dans l'application SMBC le 17 ou 18 décembre, l'écran est devenu noir, puis quatre virements et l'annulation d'un dépôt à terme ont suivi. La National Police Agency avait adressé le 4 décembre une lettre avertissant que des applications malveillantes permettent à des criminels d'opérer des smartphones à distance pour des transferts illicites. iOS 18 est la plus ancienne version d'iOS encore corrigée par Apple ; les iPhone X, iPhone 8 et modèles antérieurs ne peuvent pas l'exécuter.

---

### Analyse opérationnelle

Le mode opératoire décrit combine ingénierie sociale in-app (invite « update? »), prise de contrôle à distance de l'appareil et contournement de l'approbation biométrique, avec pour effet des virements de montants élevés et la souscription de prêts crédit. Pour les équipes de lutte contre la fraude, la mesure la plus efficace à court terme est le contrôle de conformité de l'appareil : refuser ou restreindre les opérations sensibles depuis les versions d'iOS non supportées, tout en conservant les fonctions de consultation pour limiter l'impact client. La détection doit porter sur les relèvements de plafond, l'ajout de bénéficiaires, les prêts crédit suivis de transferts immédiats et les validations biométriques depuis des appareils incohérents. Les équipes SOC doivent également surveiller les signalements clients mentionnant une invite inattendue ou un écran noir, qui constituent des indicateurs précoces de compromission. La communication de crise doit être préparée, car l'application de seuils de version en quelques jours affecte des clients légitimes disposant de matériel ancien.

---

### Implications stratégiques

Cette affaire marque une évolution de la fraude bancaire mobile : le téléphone lui-même devient le point de compromission, et non plus seulement les identifiants. La réaction coordonnée des trois mégabanques japonaises en deux jours, sous pression de l'opinion et des autorités, montre que la gestion du risque client sur mobile est désormais un sujet de direction générale et de régulateur, pas seulement de sécurité informatique. L'avertissement conjoint de MUFG et de l'Association des banquiers japonais sur l'infection via la publicité, sans identification de vulnérabilité, souligne une zone d'incertitude technique qui pèse sur la communication. Pour les institutions financières d'autres régions, l'enseignements principal est la nécessité d'anticiper une politique de version minimale d'OS, son calendrier d'application et son impact sur les clients équipés de matériel ancien, ainsi que la coordination avec les autorités et les associations professionnelles.

---

### Recommandations

* Définir et publier une politique de version minimale d'iOS pour les applications bancaires, alignée sur les versions encore corrigées par Apple, avec un calendrier d'application annoncé à l'avance.
* Restreindre en priorité les opérations à fort impact (virements, paiements, ajout de bénéficiaires, prêts) depuis les appareils non conformes, tout en conservant la consultation des soldes.
* Renforcer la détection des relèvements de plafond, des ajouts de bénéficiaires et des prêts crédit suivis de transferts immédiats.
* Surveiller les signalements clients mentionnant une invite « update? » inattendue, un écran noir ou un comportement anormal de l'application.
* Prévoir un dispositif de régularisation en agence pour les clients dont l'appareil ne peut pas être mis à jour.
* Communiquer auprès des clients sur les risques liés aux publicités malveillantes sur les réseaux sociaux et les sites vidéo.
* Coordonner la réponse avec les autorités et les associations professionnelles, et documenter les cas pour la typologie de fraude.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Définir et publier une version minimale d'iOS supportée pour les applications bancaires et les services sensibles, alignée sur les versions encore corrigées par Apple.
* Mettre en place une gestion de parc mobile (MDM) imposant la version minimale d'OS et bloquant les appareils non conformes.
* Préparer des procédures de blocage gradué : restriction des virements, suspension de l'approbation biométrique, blocage de l'application, maintien des consultations de solde.
* Définir des seuils d'alerte sur les virements inhabituels, les relèvements de plafond et les demandes de prêt crédit soudaines.
* Préparer un canal de communication client (application, site, agences) pour expliquer les restrictions et les mises à jour requises.

#### Phase 2 — Détection et analyse

* Surveiller les virements et paiements initiés depuis des appareils dont la version d'iOS est inférieure au seuil minimal.
* Détecter les relèvements de plafond de virement, les ajouts de bénéficiaires et les prêts crédit suivis de transferts immédiats.
* Détecter les validations d'approbation biométrique (Safety Pass) depuis un appareil non conforme ou récemment modifié.
* Corréler les alertes de fraude avec les signalements clients (écran noir, invite « update? » inattendue, comportement anormal de l'application).
* Surveiller les campagnes publicitaires signalées comme vecteur d'infection sur les réseaux sociaux et les sites vidéo.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer les virements et paiements depuis les appareils sous le seuil d'iOS minimal tout en conservant la consultation des soldes.
* Suspendre l'approbation biométrique et, si nécessaire, l'accès navigateur pour les appareils non conformes jusqu'à régularisation en agence.
* Geler les comptes présentant des indicateurs de fraude et annuler les opérations en cours.
* Réinitialiser les identifiants et l'enrôlement de l'appareil après remise en conformité (mise à jour iOS ou changement d'appareil).
* Escalader vers les autorités et la police cyber pour les cas avérés.

#### Phase 4 — Activités post-incident

* Rembourser ou indemniser les clients victimes selon les obligations réglementaires et la politique de la banque.
* Documenter les cas, les montants et les modes opératoires ; mettre à jour la typologie de fraude.
* Renforcer les contrôles d'anomalie sur les plafonds, les bénéficiaires et les prêts crédit.
* Communiquer auprès des clients sur les risques liés aux publicités malveillantes et aux invites in-app.
* Revoir la politique de version minimale d'OS et son calendrier d'application pour limiter l'impact sur les clients.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les comptes ayant subi un relèvement de plafond suivi d'un transfert rapide sur la période concernée.
* Identifier les appareils enrôlés dont la version d'iOS est inférieure au seuil et n'ayant pas été mis à jour.
* Analyser les journaux d'approbation biométrique pour détecter des validations depuis des appareils incohérents.
* Rechercher les signalements clients mentionnant une invite « update? » ou un écran noir dans l'application.
* Corréler les campagnes publicitaires signalées avec les périodes d'infection rapportées.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Vol financier via virements et prêts bancaires déclenchés depuis des iPhone compromis |
| **T1204** | Interaction utilisateur : validation d'une invite « update? » dans l'application bancaire ou clic sur une publicité malveillante |
| **T1621** | Contournement de l'authentification multifacteur par prise de contrôle à distance de l'appareil de l'utilisateur |

---

### Sources

* [https://japancyberwatch.com/articles/japan-megabanks-cut-off-iphones-below-ios-18-2026](https://japancyberwatch.com/articles/japan-megabanks-cut-off-iphones-below-ios-18-2026)


---

<div id="porte-derobee-dans-anacron-amont-depuis-decembre-2025-versions-23-46-a-23-53"></div>

## Porte dérobée dans anacron amont depuis décembre 2025 (versions 2.3-46 à 2.3-53)

### Résumé

Lors d'un audit de paquets Debian, des chercheurs ont découvert une porte dérobée dans anacron, affectant les versions 2.3-46 à 2.3-53. Le code malveillant a été introduit par le commit 2ae4c0027845700e4ac8a9031c1804a0b318c8eb, présenté comme le correctif du bug Debian 1120956 et ajoutant une prise en charge de la vérification des hashs des fichiers anacron. Dans readtab.c, une chaîne base64 dissimulée dans la liste des messages d'erreur (err_msgs) encode un hash SHA-256. La fonction read_tab vérifie l'existence d'un fichier /tmp/anacron-XXXXXXX d'exactement 4 Ko ; si le contrôle passe, le hash caché est décodé et un job caché (sen_job_rec) est enregistré puis copié dans first_job_rec. Des modifications dans main.c (fake_jobs, explain_intentions) masquent ce job dans les journaux. Dans launch_job, une fonction setup_mail / message_id_header effectue la vérification du hash ; si le fichier temporaire correspond, son contenu est utilisé comme commande « mailer », puis run_job est forké et execl exécute ce payload en root. Le mécanisme ne fonctionne que pour un seul payload, correspondant au SHA-256 d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d ; la nature exacte de ce payload est inconnue mais il s'agirait probablement d'un stager permettant l'exécution de code arbitraire en root. Les chercheurs ont reproduit le fonctionnement en local en remplaçant le hash par le leur (exécution de « id > /tmp/backdoor ») et ont publié un script de déclenchement en Python.

---

### Analyse opérationnelle

Le backdoor est un mécanisme d'exécution root déclenché par un fichier temporaire de taille fixe (4 Ko) et un hash unique, ce qui le rend très discret : pas de port d'écoute, pas de connexion sortante propre, et un job volontairement masqué des journaux d'anacron. La surface d'attaque est locale : tout processus capable d'écrire dans /tmp avec un nom conforme au motif anacron-XXXXXXX peut tenter le déclenchement, mais seul le payload au hash exact est exécuté. Pour le SOC, la détection repose sur la télémétrie fichier (/tmp, fichiers de 4096 octets), sur l'analyse des binaires anacron (chaîne base64 dans les messages d'erreur) et sur la corrélation des processus enfants root d'anacron. La réponse impose de traiter les paquets de distribution comme non fiables jusqu'à reconstruction depuis les sources amont vérifiées, de préserver les artefacts avant nettoyage et de faire tourner les secrets des hôtes exposés depuis décembre 2025.

---

### Implications stratégiques

L'incident illustre la fragilité de la chaîne d'approvisionnement des distributions Linux : un correctif de sécurité légitime peut servir de vecteur d'implantation durable, avec une exposition de plusieurs mois avant détection. Le modèle de rétroportage des correctifs par les mainteneurs de distribution, déjà contesté, devient un point de risque majeur pour les organisations qui consomment des paquets anciens. Les enjeux décisionnels portent sur la vérification de provenance (builds reproductibles, signature, revue des commits touchant la logique de sécurité), sur la gouvernance des comptes de mainteneurs et sur la capacité des équipes à détecter une compromission silencieuse d'un binaire système exécuté en root.

---

### Recommandations

* Identifier et remplacer sans délai toute version d'anacron comprise entre 2.3-46 et 2.3-53.
* Rechercher les fichiers /tmp/anacron-* de 4096 octets et les comparer au hash SHA-256 publié.
* Reconstruire les paquets depuis les sources amont vérifiées plutôt que de dépendre des rétroportages de distribution.
* Mettre en place une surveillance de l'intégrité des binaires système et des tâches planifiées exécutées en root.
* Auditer les commits récents ajoutant des fonctionnalités de « vérification d'intégrité » dans les paquets critiques.
* Faire tourner les secrets et vérifier l'absence de persistance sur tout hôte ayant exécuté une version vulnérable.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier toutes les versions d'anacron déployées (paquets Debian/Ubuntu et dérivés) et identifier celles comprises entre 2.3-46 et 2.3-53.
* Constituer une liste blanche des versions saines et préparer un canal de mise à jour hors ligne (dépôts internes, miroirs validés) pour les hôtes isolés.
* Vérifier la couverture EDR/auditd sur l'exécution des tâches planifiées (cron, anacron) et la création de fichiers dans /tmp.
* Préparer une règle de détection sur la présence de fichiers de 4096 octets nommés /tmp/anacron-XXXXXXX et sur les chaînes base64 suspectes dans les binaires anacron.
* Documenter la procédure de reconstruction depuis les sources amont vérifiées (tarball signé, empreintes publiées) plutôt que via les paquets de distribution.

#### Phase 2 — Détection et analyse

* Rechercher sur les hôtes les fichiers /tmp/anacron-* d'exactement 4096 octets et calculer leur SHA-256 pour comparaison avec d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d.
* Analyser les binaires anacron installés à la recherche de la chaîne base64 dissimulée dans les messages d'erreur et de la fonctionnalité de hash d'anacrontab.
* Corréler les journaux : absence anormale de lignes de job dans la sortie d'anacron alors qu'un processus enfant root est lancé, exécution de commandes « mailer » inattendues.
* Surveiller les accès en lecture/écriture aux fichiers d'anacrontab et les modifications de /etc/anacrontab ou des scripts appelés.
* Rechercher des processus enfants d'anacron exécutant des binaires éphémères ou des chemins inhabituels en root (stager potentiel).

#### Phase 3 — Confinement, éradication et récupération

* Retirer ou remplacer immédiatement les paquets anacron vulnérables par une version saine reconstruite depuis les sources amont vérifiées.
* Désactiver temporairement le service anacron sur les hôtes critiques le temps de la remédiation, en basculant sur systemd timers ou cron si nécessaire.
* Isoler du réseau les hôtes présentant un fichier /tmp/anacron-* de 4 Ko ou une exécution root suspecte, et préserver les artefacts (copie mémoire, /tmp, journaux) avant nettoyage.
* Révoquer et faire tourner les secrets présents sur les hôtes confirmés compromis (clés SSH, jetons, mots de passe de service, identifiants de sauvegarde).
* Bloquer l'exécution de binaires non signés depuis /tmp via les politiques EDR/AppArmor/SELinux et vider les fichiers anacron temporaires légitimes.

#### Phase 4 — Activités post-incident

* Réaliser une analyse d'impact complète : durée d'exposition depuis décembre 2025, hôtes concernés, mouvements latéraux et exfiltrations potentielles.
* Reconstruire les hôtes compromis à partir d'images de référence et vérifier l'intégrité des binaires via empreintes publiées.
* Renforcer la chaîne de confiance : builds reproductibles, signature des paquets, revue obligatoire des commits touchant la logique de sécurité, contrôle des comptes de mainteneurs.
* Mettre à jour la politique de gestion des dépendances pour privilégier les sources amont vérifiées et suivre les avis de sécurité des distributions.
* Consigner les leçons apprises et notifier les parties prenantes conformément aux obligations de notification applicables.

#### Phase 5 — Threat Hunting (proactif)

* Chasser sur l'ensemble du parc les fichiers de 4096 octets dans /tmp dont le nom suit le motif anacron- suivi de 7 caractères alphanumériques.
* Rechercher les exécutions root dont le parent est anacron et dont la ligne de commande provient d'un fichier temporaire.
* Analyser rétrospectivement les journaux d'anacron sur 12 mois pour identifier des trous de séquence ou des jobs non journalisés.
* Rechercher des artefacts de stager (téléchargements, connexions sortantes, création de comptes) corrélés aux fenêtres d'exécution d'anacron.
* Étendre la chasse aux autres paquets maintenus par le même compte de commit et aux correctifs de « vérification d'intégrité » ajoutés récemment.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| HASH_SHA256 | `d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d` | High |
| URL | `hxxps://salsa[.]debian[.]org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb` | High |
| URL | `hxxps://bugs[.]debian[.]org/cgi-bin/bugreport[.]cgi?bug=1120956` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1195.002** | Compromise Software Supply Chain : backdoor inséré dans le code amont du paquet anacron (versions 2.3-46 à 2.3-53) via un commit présenté comme un correctif légitime. |
| **T1543** | Create or Modify System Process : le backdoor enregistre un job caché (sen_job_rec) dans la structure de jobs d'anacron, exécuté par le service planifié en root. |
| **T1027** | Obfuscated Files or Information : le hash SHA-256 cible est encodé en base64 et dissimulé dans une chaîne de message d'erreur (err_msgs) de readtab.c. |
| **T1070** | Indicator Removal : modification de main.c (fake_jobs, explain_intentions) pour masquer le job malveillant dans les journaux et sorties d'anacron. |
| **T1036** | Masquerading : la fonctionnalité de vérification d'intégrité (option -H) sert de couverture au code malveillant. |
| **T1059** | Command and Scripting Interpreter : execl() dans run_job exécute comme commande « mailer » le contenu du fichier /tmp/anacron-XXXXXXX, donc le payload attaquant en root. |

---

### Sources

* [https://www.openwall.com/lists/oss-security/2026/12/24/12](https://www.openwall.com/lists/oss-security/2026/12/24/12)
* [https://mastodon.well.com/@rk/117843241009031796](https://mastodon.well.com/@rk/117843241009031796)


---

<div id="totalenergies-belgium"></div>

## TotalEnergies Belgium

### Résumé

Une alerte publiée par FrenchBreaches rapporte une cyberattaque contre TotalEnergies concernant ses clients belges, avec une possible compromission de données clients. L'alerte ne fournit pas de détail sur le mode d'intrusion, le volume de données concernées ni les données précisément exposées.

---

### Analyse opérationnelle

L'information est encore peu détaillée, mais une fuite de données clients expose l'organisation à une recrudescence de phishing ciblé, d'usurpation et de fraude utilisant des informations personnelles authentiques. Les équipes SOC doivent surveiller les tentatives d'authentification anormales sur les portails clients, les réinitialisations de mot de passe et les campagnes de spear-phishing référençant l'entreprise. Côté IT, il convient de vérifier les journaux d'accès aux bases clients, de restreindre les exports et de renforcer l'authentification sur les interfaces exposées.

---

### Implications stratégiques

Le secteur de l'énergie reste une cible prioritaire en raison de son rôle critique et de la valeur des données clients et contractuelles. Une compromission de données personnelles en Belgique déclenche des obligations de notification au titre du RGPD et des réglementations sectorielles (NIS2), avec un risque réputationnel et contractuel significatif. La tendance est à l'exploitation secondaire des données fuitées pour des fraudes ciblées, ce qui impose d'intégrer la gestion de l'exposition des données dans la stratégie de risque globale.

---

### Recommandations

* Obtenir rapidement le périmètre exact des données et des personnes concernées auprès des équipes concernées.
* Surveiller les canaux de fuite et les places de marché pour détecter la mise en vente des données.
* Renforcer l'authentification et la détection d'anomalies sur les portails clients.
* Préparer la notification réglementaire et la communication client dans les délais applicables.
* Sensibiliser les clients aux risques de phishing utilisant leurs données personnelles.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les bases clients et les systèmes de facturation de l'entité belge, avec classification des données personnelles concernées.
* Définir les contacts de notification (autorité de protection des données, clients, direction) et les délais réglementaires applicables.
* Préparer des modèles de communication client et un canal de vérification d'identité pour absorber un pic de demandes.
* Vérifier la journalisation des accès aux bases clients et la capacité de rétro-analyse sur plusieurs mois.

#### Phase 2 — Détection et analyse

* Analyser les journaux d'accès aux bases clients pour identifier des extractions massives ou des requêtes anormales.
* Rechercher des indicateurs de compromission sur les serveurs exposés (web, VPN, messagerie) et les comptes à privilèges.
* Surveiller l'apparition des données clients sur les forums, places de marché et canaux de fuite.
* Détecter les tentatives d'utilisation des données fuitées (réinitialisations de mot de passe, connexions inhabituelles, phishing ciblé).

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les sessions et identifiants compromis, activer la double authentification sur les comptes sensibles.
* Isoler les systèmes ayant subi un accès non autorisé et préserver les journaux et images disque.
* Bloquer les accès sortants anormaux et restreindre les exports de bases clients aux seuls besoins opérationnels.
* Notifier les autorités compétentes et préparer la communication client conformément aux obligations légales.

#### Phase 4 — Activités post-incident

* Établir le périmètre exact des données et des personnes concernées et documenter la chronologie de l'incident.
* Renforcer le contrôle d'accès aux données clients (moindre privilège, segmentation, chiffrement au repos).
* Mettre en place une surveillance continue de l'exposition des données et un dispositif de réponse aux fraudes clients.
* Réaliser un retour d'expérience et mettre à jour le plan de continuité et les procédures de notification.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des requêtes d'extraction volumétriques et des accès hors horaires sur les bases clients.
* Chasser les comptes créés ou modifiés récemment et les élévations de privilèges non planifiées.
* Corréler les accès suspects avec les mouvements de données sortants et les journaux de passerelle.
* Surveiller les mentions de l'organisation sur les canaux de revente de données et les services de rançongiciel.

---

### Sources

* [https://frenchbreaches.com/en/alertes/totalenergies-belgium-cyberattack-customer-data-leak-my20iavgshy0f8u2](https://frenchbreaches.com/en/alertes/totalenergies-belgium-cyberattack-customer-data-leak-my20iavgshy0f8u2)


---

<div id="singapore-health-group-enquete-sur-une-cyberattaque"></div>

## Singapore Health Group enquête sur une cyberattaque

### Résumé

Le groupe de santé public singapourien NHG Health et l'agence nationale de technologie de santé Synapxe enquêtent sur une cyberattaque qui pourrait avoir impliqué des outils d'intelligence artificielle et avoir permis un accès non autorisé à des informations concernant environ 1,1 million de personnes. Les données potentiellement consultées comprennent des noms, coordonnées, numéros d'identification nationaux, âges et codes administratifs associés à des maladies chroniques. Les accès non autorisés se sont produits à trois reprises entre août et septembre.

---

### Analyse opérationnelle

L'implication potentielle d'outils d'IA élargit la surface d'attaque : intégrations, comptes de service, clés d'API et périmètres d'accès souvent mal cloisonnés. Pour le SOC, la priorité est l'analyse des journaux d'accès aux données patients sur la période août-septembre, la revue des habilitations des prestataires et des outils d'IA, et la détection d'exfiltrations volumétriques. La combinaison identifiant national + pathologie chronique constitue un ensemble à très fort impact pour la fraude et l'usurpation d'identité, imposant une réponse rapide et une notification encadrée.

---

### Implications stratégiques

Cet incident illustre la convergence entre santé numérique, externalisation technologique et adoption rapide de l'IA, qui crée de nouveaux vecteurs de compromission dans des environnements porteurs de données hautement sensibles. Pour les autorités sanitaires, l'enjeu dépasse la conformité (protection des données, sécurité des systèmes d'information de santé) : il touche à la confiance du public dans les services de santé numériques. La tendance est à l'exigence accrue de gouvernance des accès tiers et d'encadrement de l'IA dans les environnements critiques, avec des conséquences directes sur les modèles d'externalisation.

---

### Recommandations

* Auditer immédiatement les accès des outils d'IA et des comptes de service aux données patients.
* Révoquer les identifiants et jetons potentiellement exposés et renforcer le cloisonnement des données.
* Analyser les journaux des trois incidents survenus entre août et septembre pour établir le périmètre exact.
* Encadrer contractuellement et techniquement l'usage de l'IA sur les données de santé par les prestataires.
* Préparer la notification aux autorités et l'accompagnement des personnes concernées.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les entrepôts de données de santé et les accès des sous-traitants et fournisseurs, y compris les outils d'intelligence artificielle connectés aux données patients.
* Définir les obligations de notification (autorité de protection des données, ministère de la santé, patients) et les délais associés.
* Mettre en place une journalisation centralisée et immuable des accès aux dossiers patients et aux identifiants nationaux.
* Préparer un dispositif de communication de crise et de soutien aux patients concernés.

#### Phase 2 — Détection et analyse

* Analyser les journaux d'accès aux données patients pour identifier des consultations massives ou répétées et des accès hors périmètre métier.
* Auditer les intégrations d'outils d'IA et les comptes de service associés (jetons, clés d'API, périmètres d'accès).
* Rechercher des indicateurs de compromission sur les passerelles, serveurs d'API et environnements hébergés par le prestataire technologique.
* Surveiller les signaux d'exfiltration (volumes sortants anormaux, transferts vers des stockages externes).

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les accès, jetons et clés d'API potentiellement compromis, en priorité ceux liés aux outils d'IA et aux comptes de service.
* Isoler les systèmes concernés et préserver les journaux et preuves numériques.
* Restreindre temporairement les accès aux identifiants nationaux et aux données de maladies chroniques au strict nécessaire.
* Activer la notification aux autorités et préparer l'information des personnes concernées.

#### Phase 4 — Activités post-incident

* Déterminer précisément les personnes et les catégories de données touchées lors des trois accès non autorisés identifiés.
* Renforcer la gouvernance des accès des sous-traitants et encadrer contractuellement l'usage des outils d'IA sur les données de santé.
* Mettre en place une détection comportementale sur les accès aux dossiers patients et une revue périodique des habilitations.
* Documenter les leçons apprises et ajuster le plan de réponse et de continuité.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des schémas d'accès répétés ou scriptés aux données patients sur la période août-septembre et au-delà.
* Chasser les créations de comptes de service, jetons d'API et intégrations non référencés dans l'inventaire.
* Corréler les accès suspects avec les journaux des fournisseurs et prestataires technologiques.
* Surveiller les canaux de fuite pour détecter la mise en vente de données de santé ou d'identifiants nationaux.

---

### Sources

* [https://databreaches.net/2026/12/24/singapore-health-group-investigates-cyberattack/](https://databreaches.net/2026/12/24/singapore-health-group-investigates-cyberattack/)


---

<div id="when-we-release-a-new-version-of-spamassassin-we-get-distro-maintainers-coming-to-us-looking-for-backport-security-patches-my-personal-view-is-that-they-can-pound-sand-we-dont-write-sa-in-a-manner-conducive-to-providing-any-more-than-a-cve-commit-map-which-is-guaranteed-to-be-inadequate-im-glad-that-distros-have-packages-for-it-although-cpan-or-source-tarball-installation-is-just-as-functional-but-the-idea-that-our-2026-patches-should-apply-to-code-from-2002-is-sillyinfosec"></div>

## When we release a new version of SpamAssassin, we get distro maintainers coming to us looking for backport security patches. My *PERSONAL* view is that they can pound sand. We don’t write SA in a manner conducive to providing any more than a CVE->commit map, which is guaranteed to be inadequate. I’m glad that distros have packages for it, although CPAN or source tarball installation is just as functional, but the idea that our 2026 patches should apply to code from 2002 is silly.#InfoSec

### Résumé

Un mainteneur de SpamAssassin indique que les mainteneurs de distributions sollicitent le projet pour obtenir des correctifs de sécurité rétroportés à chaque nouvelle version. Selon son point de vue personnel, le projet ne fournit qu'une correspondance CVE -> commit, jugée par nature insuffisante pour un rétroportage fiable. Il rappelle que les paquets de distribution existent et que l'installation via CPAN ou l'archive source est tout aussi fonctionnelle, et estime déraisonnable d'appliquer des correctifs de 2026 à du code de 2002.

---

### Analyse opérationnelle

Pour les équipes IT et SOC, ce message signale un risque de latence et d'incomplétude des correctifs de sécurité pour les versions de SpamAssassin packagées par les distributions, en particulier les branches anciennes. La correspondance CVE -> commit n'étant pas un correctif prêt à l'emploi, les rétroportages peuvent être partiels ou retardés. Il convient d'inventorier les versions déployées, de privilégier les versions amont supportées (CPAN ou tarball source) et de prévoir des mesures compensatoires au niveau de la passerelle de messagerie lorsque les correctifs ne sont pas disponibles.

---

### Implications stratégiques

Le sujet dépasse SpamAssassin : il illustre la tension structurelle entre le modèle de maintenance des distributions, qui promet la stabilité des branches anciennes, et la réalité des projets amont qui ne peuvent pas garantir le rétroportage de correctifs sur des codebases anciennes. Les organisations qui s'appuient sur des paquets de distribution pour des composants de sécurité de la messagerie doivent intégrer ce risque dans leur politique de gestion des vulnérabilités et arbitrer entre stabilité opérationnelle et niveau de sécurité effectif.

---

### Recommandations

* Inventorier les versions de SpamAssassin déployées et leur origine d'installation.
* Privilégier les versions amont supportées (CPAN ou tarball source) pour les composants de sécurité exposés.
* Suivre la correspondance CVE -> commit et vérifier que les rétroportages de distribution couvrent réellement les vulnérabilités.
* Mettre en place des mesures compensatoires au niveau de la passerelle de messagerie en cas de correctif indisponible.
* Documenter les écarts de couverture entre correctifs amont et correctifs de distribution.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les versions de SpamAssassin déployées et leur origine (paquet de distribution, CPAN, tarball source).
* Identifier les versions de distribution encore supportées et les engagements de rétroportage de correctifs de sécurité.
* Définir une procédure de mise à jour vers les versions amont et un canal de validation des correctifs.
* Documenter les contrôles compensatoires applicables si un correctif n'est pas disponible pour la version en production.

#### Phase 2 — Détection et analyse

* Suivre les avis de sécurité et la correspondance CVE -> commit publiée par le projet amont.
* Comparer les correctifs appliqués par la distribution avec les commits amont pour détecter les écarts.
* Surveiller les indicateurs d'exploitation des vulnérabilités SpamAssassin non corrigées (filtrage contourné, traitement anormal de messages).
* Vérifier l'intégrité des règles et des modules chargés par SpamAssassin.

#### Phase 3 — Confinement, éradication et récupération

* Appliquer les correctifs disponibles ou migrer vers une version amont supportée.
* Mettre en place des règles de filtrage compensatoires au niveau de la passerelle de messagerie.
* Restreindre l'exposition des interfaces d'administration de SpamAssassin.
* Journaliser et alerter sur les tentatives d'exploitation connues.

#### Phase 4 — Activités post-incident

* Mettre à jour la politique de gestion des dépendances pour privilégier les versions amont supportées.
* Documenter les écarts entre correctifs de distribution et correctifs amont.
* Réévaluer la fréquence des cycles de mise à jour des composants de sécurité de la messagerie.
* Former les équipes aux limites du modèle de rétroportage des distributions.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des signes de contournement du filtrage antispam sur les journaux de messagerie.
* Vérifier l'absence de modules ou de règles non légitimes chargés par SpamAssassin.
* Corréler les versions déployées avec les vulnérabilités publiées et les exploits connus.
* Contrôler les accès administrateur et les modifications de configuration récentes.

---

### Sources

* [https://toad.social/@grumpybozo/117843631517152542](https://toad.social/@grumpybozo/117843631517152542)


---

<div id="les-patients-de-la-clinique-dentaire-de-melbourne-avertis-apres-le-vol-de-donnees-privees-par-deux-anciens-employes"></div>

## Les patients de la clinique dentaire de Melbourne avertis après le vol de données privées par deux anciens employés

### Résumé

Un cabinet dentaire de Melbourne a averti ses patients après que deux anciens employés ont dérobé des données privées. Les patients concernés ont été informés de la compromission de leurs données personnelles à la suite de ce vol interne.

---

### Analyse opérationnelle

L'incident relève d'une menace interne : des personnes ayant eu un accès légitime aux dossiers patients ont exfiltré des données privées, vraisemblablement avant ou après la fin de leur relation de travail. Pour un SOC ou une équipe IT, le point critique est la fenêtre entre le départ de l'employé et la révocation effective des accès : comptes applicatifs encore actifs, partages réseau non retirés, boîtes mail conservées, accès VPN ou distants non coupés. La détection repose sur la corrélation entre les journaux d'authentification et les journaux applicatifs du dossier patient, avec des règles sur les volumes de consultation, les exports et les impressions anormales. La réponse exige une identification rapide du périmètre exact des données touchées (identité, coordonnées, données de santé, éventuelles données de paiement) afin de calibrer la notification et d'éviter une sur- ou sous-déclaration.

---

### Implications stratégiques

Les cabinets de santé et structures de soins ambulatoires constituent une cible de choix : ils détiennent des données de santé à forte valeur, disposent de budgets de sécurité limités et reposent souvent sur des processus RH et IT peu formalisés. L'incident illustre le risque de conformité lié aux régimes de notification des violations de données (RGPD en Europe, Notifiable Data Breaches scheme et Privacy Act en Australie), avec un risque de sanction réglementaire, de contentieux et d'atteinte durable à la réputation de proximité du cabinet. Plus largement, il rappelle que la menace interne — négligence, vengeance ou opportunisme d'anciens salariés — reste un vecteur majeur de fuite de données dans les PME de santé, souvent moins couvertes que les attaques externes.

---

### Recommandations

* Appliquer une révocation immédiate et vérifiée des accès le jour du départ, avec attestation signée par le responsable IT et les RH.
* Imposer le MFA et le principe du moindre privilège sur toutes les applications contenant des dossiers patients.
* Mettre en place une journalisation centralisée des accès et des exports, avec alertes sur les comptes inactifs ou post-départ.
* Restreindre et tracer les exports en masse et les impressions de dossiers patients (DLP, filigrane, quotas).
* Préparer en amont un plan de notification patients et autorités, avec modèles de courriers et canal de support dédié.
* Sensibiliser les équipes RH et IT au risque d'anciens employés et intégrer une clause de confidentialité et de restitution des données aux contrats.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir à jour la matrice des accès et le registre des comptes pour chaque application métier (dossier patient, facturation, imagerie).
* Formaliser une procédure d'offboarding sécurité : révocation des comptes le jour du départ, restitution du matériel, suppression des accès distants et des partages.
* Cartographier les données personnelles de santé et leur classification pour prioriser les mesures de protection.
* Préparer des modèles de notification patients et un canal de communication dédié (centre d'appel, FAQ, courrier).
* Mettre en place une journalisation centralisée des accès aux dossiers patients avec rétention suffisante pour les enquêtes internes.

#### Phase 2 — Détection et analyse

* Surveiller les accès aux dossiers patients par des comptes inactifs, partis ou hors horaires d'ouverture du cabinet.
* Détecter les volumes anormaux de consultation, d'export ou d'impression de fiches patients par un même compte.
* Alerter sur les connexions depuis des adresses IP ou des localisations inhabituelles, notamment après une date de départ.
* Corréler les journaux applicatifs avec les journaux d'authentification (VPN, messagerie, partages réseau) pour repérer les accès post-départ.
* Recueillir les signalements internes et plaintes de patients comme source de détection complémentaire.

#### Phase 3 — Confinement, éradication et récupération

* Désactiver immédiatement les comptes concernés et révoquer les jetons, sessions actives et accès distants.
* Geler les partages et boîtes mail des anciens employés, conserver les preuves (journaux, exports, images forensiques) avant toute remise en service.
* Identifier précisément le périmètre des données dérobées (identité, coordonnées, données de santé, données de paiement) et le nombre de patients concernés.
* Engager la notification aux autorités compétentes et aux patients conformément aux obligations légales applicables.
* Renforcer temporairement la supervision des accès aux dossiers patients et restreindre les exports en masse.

#### Phase 4 — Activités post-incident

* Réaliser un retour d'expérience sur les failles d'offboarding et corriger les délais de révocation des accès.
* Mettre à jour les contrats de travail et chartes informatiques avec clauses de confidentialité et de restitution des données.
* Renforcer les contrôles techniques : MFA obligatoire, principe du moindre privilège, DLP sur les exports et impressions.
* Évaluer les recours juridiques et les obligations d'indemnisation, et documenter la conformité de la notification.
* Communiquer de manière transparente auprès des patients et surveiller l'apparition des données sur les forums et places de marché.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux historiques tous les accès effectués par des comptes d'anciens employés après leur date de départ.
* Identifier les requêtes d'export, d'impression ou de copie massive de dossiers patients sur les 12 derniers mois.
* Vérifier l'existence de comptes orphelins, de comptes de service partagés ou de mots de passe communs dans les applications métier.
* Rechercher les artefacts de collecte sur les postes et supports amovibles utilisés par les employés concernés.
* Surveiller les sources ouvertes et les canaux de revente de données de santé pour détecter une diffusion ultérieure.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1530** | Accès et collecte de données stockées dans les systèmes métier (dossiers patients) par des comptes internes |
| **T1078** | Usage potentiel de comptes valides d'anciens employés non révoqués lors du départ |
| **T1567** | Exfiltration de données vers des services externes ou supports personnels |

---

### Sources

* `hxxps://databreaches[.]net/2026/12/24/melbourne-dental-clinic-patients-warned-after-two-former-staff-steal-private-data/`


---

<div id="rapports-sur-la-violation-de-donnees-freshdesk-et-commentaires-sur-une-gestion-negligente-des-donnees"></div>

## Rapports sur la violation de données Freshdesk et commentaires sur une gestion négligente des données

### Résumé

Une publication sur le fédivers signale une série de violations de données liées à Freshdesk, avec six incidents recensés en quatre semaines. Un second message, publié le même jour, conteste la qualification d'intrusion dans un dossier de violation de données : il attribue l'incident à une négligence dans la conception et la délégation de traitements informatiques, estimant que les données ont été envoyées à toute personne remplissant certaines conditions, et appelle à des poursuites civiles et pénales pour mauvaise gestion de données privées.

---

### Analyse opérationnelle

La répétition d'incidents liés à une même plateforme SaaS de support client met en évidence le risque de concentration : les outils de ticketing agrègent identifiants, coordonnées, historiques de conversation et pièces jointes, souvent sans minimisation ni contrôle de visibilité. Pour les équipes SOC/IT, les points de contrôle sont les journaux d'audit de la plateforme (création de clés API, modification de rôles, exports de tickets), les configurations de portail public ou anonyme, et les intégrations tierces disposant d'accès étendus. Le second message rappelle un angle mort fréquent : une exposition résultant d'une erreur de configuration ou d'une délégation mal maîtrisée ne produit pas d'IOC classiques et échappe aux détections fondées sur les intrusions, d'où la nécessité de contrôles de conformité de configuration et de revues régulières des permissions.

---

### Implications stratégiques

La multiplication d'incidents chez un même prestataire SaaS illustre la dépendance des organisations à leurs fournisseurs de support et la difficulté à évaluer le risque tiers au-delà des certifications déclaratives. Sur le plan juridique, la qualification de l'incident — intrusion externe, faille de sécurité ou négligence dans la conception et la délégation — conditionne la responsabilité, les obligations de notification et l'exposition contentieuse. La pression publique croissante en faveur de poursuites pour mauvaise gestion de données privées annonce un durcissement des attentes de gouvernance : les donneurs d'ordre devront exiger des garanties contractuelles, des rapports d'audit et des capacités de notification rapides de leurs prestataires.

---

### Recommandations

* Auditer les configurations de visibilité des portails de support et supprimer tout accès public ou anonyme aux tickets et pièces jointes.
* Inventorier et réduire les clés API et intégrations tierces, avec rotation régulière des secrets et principe du moindre privilège.
* Mettre en place une surveillance continue des journaux d'audit SaaS (exports, changements de rôles, accès de service).
* Appliquer la minimisation : ne pas stocker de données sensibles dans les champs libres et pièces jointes des tickets.
* Renforcer les clauses contractuelles avec les prestataires : notification d'incident sous délai court, droit d'audit, engagement de sécurité.
* Prévoir une stratégie de sortie ou de cloisonnement pour éviter la concentration des données clients chez un unique fournisseur.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser les instances SaaS de support client (type Freshdesk) utilisées et les données personnelles qui y sont stockées (tickets, pièces jointes, coordonnées, données de facturation).
* Cartographier les intégrations et connecteurs tiers disposant d'un accès API à la plateforme de ticketing, avec leurs scopes et jetons.
* Définir une politique de rétention et de minimisation pour les pièces jointes et les champs libres des tickets.
* Prévoir des clauses de notification d'incident et des engagements de sécurité dans les contrats avec les éditeurs SaaS.
* Préparer un plan de notification des clients et des autorités en cas de compromission d'un prestataire.

#### Phase 2 — Détection et analyse

* Surveiller les journaux d'audit de la plateforme SaaS : création de clés API, modification des rôles, exports de tickets, accès anonymes ou publics.
* Alerter sur les changements de configuration de portails d'assistance (visibilité publique des tickets, formulaires ouverts, permissions de pièces jointes).
* Détecter les pics d'accès ou d'export de tickets et de contacts par des comptes de service ou des intégrations inhabituelles.
* Suivre les avis de sécurité de l'éditeur et les signalements communautaires (réseaux sociaux, forums) évoquant des incidents répétés chez le prestataire.
* Mettre en place une veille sur l'exposition de données de support sur les forums et places de marché.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les clés API et jetons suspects, désactiver les intégrations non indispensables et forcer la rotation des secrets.
* Restreindre la visibilité des tickets et pièces jointes, désactiver les accès publics ou anonymes au portail d'assistance.
* Isoler les données clients critiques de la plateforme de ticketing et limiter les champs contenant des données sensibles.
* Activer les notifications à l'éditeur et exiger un rapport d'incident détaillé (périmètre, vecteur, chronologie).
* Évaluer l'obligation de notification aux clients, aux autorités de contrôle et aux personnes concernées.

#### Phase 4 — Activités post-incident

* Réaliser un audit des configurations de la plateforme SaaS et corriger les paramètres d'exposition résiduels.
* Réviser la politique de partage de données avec les prestataires et renforcer les exigences contractuelles de sécurité et de notification.
* Documenter les leçons apprises sur la gestion des incidents chez un tiers et mettre à jour les procédures d'escalade.
* Former les équipes support à ne pas stocker de données sensibles dans les tickets et pièces jointes.
* Réévaluer la stratégie de concentration des données sur un unique fournisseur de support.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux d'audit les accès et exports de tickets réalisés sur les dernières semaines, en particulier via des clés API.
* Identifier les tickets contenant des données personnelles ou sensibles et vérifier leur niveau de visibilité.
* Rechercher les traces de scraping ou d'énumération des portails d'assistance publics.
* Vérifier l'absence de comptes ou d'intégrations orphelins hérités d'anciens projets ou prestataires.
* Surveiller les canaux de revente et les réseaux sociaux pour détecter la diffusion de données issues de plateformes de support.

---

### Sources

* `hxxps://hachyderm[.]io/@coldclimate/117842079533758767`
* `hxxps://net[.]miaumuh[.]ch/@clock/117842028526229396`
