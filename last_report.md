# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [Petra Security - Extraire un phishing de chaque tenant en une seule fois, et les trois pièges du panneau de remédiation](#petra-security-extraire-un-phishing-de-chaque-tenant-en-une-seule-fois-et-les-trois-pieges-du-panneau-de-remediation)
  * [Les failles Cacti nécessitent une atténuation immédiate](#les-failles-cacti-necessitent-une-attenuation-immediate)
  * [GatedRelay : votre serveur, leur relais](#gatedrelay-votre-serveur-leur-relais)
  * [Que se passe-t-il après l'infection ? Un aperçu des méthodes de communication C2 courantes](#que-se-passe-t-il-apres-linfection-un-apercu-des-methodes-de-communication-c2-courantes)
  * [iTalk Global Communications (iTalkBB) Par wasp](#italk-global-communications-italkbb-par-wasp)
  * [Vision Intérim](#vision-interim)
  * [stoneridgeinsurance.ca Par brain cipher](#stoneridgeinsuranceca-par-brain-cipher)
  * [Zebu Share And Wealth Managements Private Limited Par bavacai](#zebu-share-and-wealth-managements-private-limited-par-bavacai)
  * [Anthropic fait face à des allégations de logiciel espion concernant Claude Desktop](#anthropic-fait-face-a-des-allegations-de-logiciel-espion-concernant-claude-desktop)
  * [Cadastre (DGFiP)](#cadastre-dgfip)
  * [Magnolia](#magnolia)
  * [Site de fuite d'Atlas Ransomware : Franklin Street et Alkeme Insurance Services](#site-de-fuite-datlas-ransomware-franklin-street-et-alkeme-insurance-services)
  * [黑客借供应商的证书进入三星芯片部门云系统，员工联系方式遭泄露](#)
  * [Mistral 称 Vibe 沙箱遭未授权访问，源代码和 API 密钥可能外泄](#mistral-vibe-api)
  * [Bank of Cyprus confirme une cyberattaque suspectée et suspend ses services en ligne](#bank-of-cyprus-confirme-une-cyberattaque-suspectee-et-suspend-ses-services-en-ligne)
  * [Erie Insurance Cyberattack](#erie-insurance-cyberattack)
  * [新西兰警方情报系统圣诞夜遭入侵，部分信息可能被取走](#)
  * [Des sites éducatifs belges hors ligne après un incident de cybersécurité](#des-sites-educatifs-belges-hors-ligne-apres-un-incident-de-cybersecurite)
  * [Dataiku Cloud confirme une intrusion chez ses clients](#dataiku-cloud-confirme-une-intrusion-chez-ses-clients)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

La production CTI du jour est dominée par les vulnérabilités (46) et les fuites de données (20), contre 19 articles, 4 signaux géopolitiques et aucun acteur de menace ni texte réglementaire signalé. Cette asymétrie impose une priorisation rapide des correctifs et une vérification ciblée des expositions externes. Le volume élevé de vulnérabilités suggère un risque opérationnel concentré sur les surfaces exposées et les délais de remédiation, plutôt qu’une menace acteur unique clairement identifiée. Les 20 incidents de fuite renforcent l’hypothèse d’une activité d’exploitation ou de compromission de données déjà matérialisée, avec un besoin accru de détection des identifiants exposés et de surveillance des accès. Les 4 signaux géopolitiques restent minoritaires mais peuvent modifier les cibles et la temporalité des attaques. L’absence de signalement sur les acteurs et le réglementaire doit être lue comme une limite de collecte ou de classification, pas comme une absence de risque. Recommandation du jour : concentrer les efforts sur la remédiation des vulnérabilités critiques, la chasse aux données fuitées et la validation des sources manquantes.

---

<div id="syntheses"></div>

# SYNTHÈSES

<div id="synthese-des-acteurs-malveillants"></div>

## Synthèse des acteurs malveillants

_Aucun acteur identifié._

---

<div id="synthese-geopolitique"></div>

## Synthèse géopolitique

| Pays/Région | Secteur | Thème | Description | Source(s) |
|---|---|---|---|---|
| **États-Unis, Mondial** | Défense et secteur public | Stratégie cyber militaire américaine : automatisation par l'IA, opérations conjointes avec l'industrie et modèle « Cyber Effects as a Service » | Le département de la Défense américain (rebaptisé « Department of War » par l'administration Trump) a publié le 28 décembre 2026 une stratégie cyber actualisée qui érige le cyberespace en domaine de combat à part entière. Trois axes structurent le document : (1) l'automatisation des défenses réseau et la chasse aux menaces « à la vitesse de la machine » grâce à l'IA, y compris des systèmes agentiques et des leurres (decoys) destinés à tromper, retarder et exposer les attaquants ; (2) le passage d'un simple partage d'informations à des opérations conjointes en temps réel avec le secteur privé, en s'appuyant sur la visibilité réseau, les technologies et les conditions d'utilisation des fournisseurs commerciaux pour la défense du territoire et la perturbation des adversaires ; (3) le modèle « Cyber Effects as a Service » (CEaaS), qui substitue à la dotation en personnel contractuel et aux achats sur mesure l'achat de « résultats et services prêts pour la mission » sous supervision gouvernementale, y compris des capacités cyber expéditionnaires pour le bord tactique. La stratégie s'accompagne de la pleine mise en œuvre de la restructuration CyberCom 2.0 et d'un changement de métrique de succès : non plus le nombre d'opérations, mais les effets obtenus pour la force interarmées. La rhétorique officielle (Katherine Sutton, secrétaire adjointe à la politique cyber) lie explicitement la montée des campagnes d'États-nations « sous le seuil du conflit armé » à la croissance rapide des modèles de frontière et de la « super intelligence », qui accélèrent la vitesse et l'échelle de la menace. Des voix d'anciens responsables (Michael Centrella, ex-Secret Service, désormais chez SecurityScorecard) soulignent l'absence de cadre de gouvernance : autorités juridiques, périmètres opérationnels, standards de qualification des prestataires, supervision, responsabilité et déconfliction opérationnelle restent à définir. Pour la CTI, ce texte officialise une porosité accrue entre défenseurs étatiques et opérateurs privés : les fournisseurs de sécurité deviennent des quasi-combattants, avec les risques juridiques, de responsabilité et d'attribution que cela implique, et les adversaires peuvent légitimement considérer les prestataires commerciaux comme des cibles de choix. | [https://www.healthcareinfosecurity.com/pentagon-turns-to-ai-to-scale-cyber-operations-a-33836](https://www.healthcareinfosecurity.com/pentagon-turns-to-ai-to-scale-cyber-operations-a-33836) |
| **Mondial, Chine, Russie, États-Unis** | Cybersécurité / tous secteurs | Rétro-ingénierie d'ARTEX, framework offensif agentique (AOF) utilisé par des acteurs étatiques et criminels pour automatiser des campagnes multi-cibles | ARTEX est un framework offensif agentique publié en juillet 2026 par l'utilisateur GitHub Autumn-27 (développé avec l'assistance d'agents de codage, le commit initial créditant Claude Opus 4.8 comme co-auteur). Depuis août 2026, l'outil est documenté dans des campagnes à grande échelle menées par des acteurs allant d'individus isolés à des groupes étatiques connus (Vapor Panda, Salt Typhoon, Onyx Sleet) et à des ensembles non catégorisés (Storm-0940, TAG-217). Une notification du FBI de novembre 2026 le décrit comme permettant à des attaquants à faible expertise technique de conduire simultanément des opérations complexes multi-cibles, accélérant fondamentalement la vélocité et l'échelle des attaques. L'analyse du fork BaaRai (commit f72dd7b) montre une architecture auto-hébergée en Go, avec interface Next.js et base PostgreSQL, et surtout une ingénierie de contexte originale : deux graphes de mémoire distincts (un graphe d'actifs décrivant ce qui existe — domaines, IP, applications — et un graphe d'exploration décrivant ce qui a été tenté, pourquoi et avec quel résultat) ; chaque cycle de planification démarre une session LLM vierge, le contexte du planificateur étant reconstruit à partir de l'état d'enquête persistant, ce qui permet aux engagements de survivre à la fin des conversations avec le modèle ; un mécanisme de compression de graphe personnalisé résume sélectivement les branches inactives tout en conservant l'information originale pour récupération ultérieure, la plupart des décisions de compression étant déterministes et non confiées au LLM. Le point le plus contre-intuitif concerne l'apprentissage inter-tâches : l'extraction de leçons dépend d'un retour humain — si l'opérateur laisse toutes les vulnérabilités signalées non adjugées, aucune leçon n'est produite, quel que soit le nombre de tâches accomplies. De même, malgré ses ambitions d'auto-amélioration récursive, ARTEX extrait leçons et expérience par logique déterministe et sélectionne l'expérience pertinente selon des critères de classement biaisés, sans correspondance sémantique ni raisonnement. Autrement dit, la « boucle autonome » reste bornée par des garde-fous déterministes et par l'intervention humaine : c'est une opportunité de détection et de perturbation pour les défenseurs, mais aussi un signal que la barrière à l'entrée de l'offensive automatisée s'est effondrée. | [https://n0debreak.com/blog/graph-in-the-shell/](https://n0debreak.com/blog/graph-in-the-shell/) |
| **Australie, Moyen-Orient, États-Unis, Canada, Indo-Pacifique** | Énergie, politique publique et économie | Bilan politique australien 2026 : choc énergétique consécutif aux frappes américaines sur l'Iran, inflation et recomposition de la position australienne entre allié américain et « moyenne puissance » | Le bilan politique australien de 2026 s'articule autour d'un basculement survenu en février : les frappes aériennes américaines contre l'Iran, immédiatement soutenues par Anthony Albanese au nom de la paix et de la sécurité internationales, déclenchent le plus grand choc énergétique depuis des décennies. Téhéran riposte en étranglant les approvisionnements pétroliers via le détroit d'Hormuz ; les prix des carburants s'envolent, les chaînes d'approvisionnement se tendent comme au début de la pandémie et des scénarios de rationnement sont envisagés. Albanese appelle à la désescalade, sans être entendu par Donald Trump, et se tourne vers la région pour sécuriser ses approvisionnements. Sur le plan intérieur, la réapparition de l'inflation — cinq hausses de taux d'intérêt — ruine le récit gouvernemental de maîtrise économique et alimente le mécontentement face au coût de la vie ; plus de 60 % des Australiens estiment que le pays va dans la mauvaise direction, et les prévisions de récession pour 2027 fragilisent la réélection d'Albanese en 2028. Sur le plan stratégique, la guerre illustre l'ampleur du changement dans la relation avec Washington : sans illusion sur les alliances, Canberra adopte une politique de « pas de mouvements brusques » sur Aukus, les tarifs douaniers et l'Ukraine, tout en rejoignant l'appel du Canadien Mark Carney à la coopération des puissances moyennes face au retrait américain du leadership mondial — rapprochement visible au G20 avec Carney, Modi et Meloni. La lecture politique suggère enfin une fenêtre pour le Labor : si les électeurs attribuent de moins en moins l'économie au gouvernement, les scrutins peuvent se déplacer vers la santé et l'éducation. Pour l'analyse CTI, ce tableau rappelle que les chocs géopolitiques de type fermeture de détroit se traduisent par des tensions sur les chaînes logistiques et énergétiques, terrain fertile pour la fraude, l'hameçonnage ciblé et les attaques sur les opérateurs d'importance vitale. Un domaine de suivi périphérique est également mentionné dans les métadonnées de l'article : security[.]it. | [https://www.theguardian.com/australia-news/2026/dec/29/australian-politics-wrapped-inflation-drove-labor-to-distraction](https://www.theguardian.com/australia-news/2026/dec/29/australian-politics-wrapped-inflation-drove-labor-to-distraction) |
| **France, Europe, Mondial** | Recherche, think tank et médias | Bilan 2026 de l'IRIS : production éditoriale, gouvernance, rayonnement international et mise à l'écart des médias mainstream | Pascal Boniface dresse le bilan personnel de l'année 2026 à l'IRIS, exercice de synthèse qui éclaire l'écosystème français de l'analyse géopolitique. La production éditoriale traduit les lignes de fracture de l'année : « Vivons-nous le retour des empires ? » (débat avec Pierre Lellouche), « Géostratégix : Chine-États-Unis » (bande dessinée pédagogique sur la lutte pour la suprématie mondiale), ainsi que des réactualisations sur Israël-Palestine, les idées reçues sur l'état du monde, les relations internationales depuis 1945, l'Atlas géopolitique du monde global co-signé avec Hubert Védrine, et « L'Année stratégique 2027 ». Le rayonnement passe aussi par le débat : 60 conférences et 20 tables rondes en France et à l'étranger (Vietnam, Belgique, Suisse, Sénégal, Maroc, Chine, Italie, Japon, Qatar), et par le festival des Géopolitiques de Grenoble avec Grenoble École de Management. La gouvernance a été renouvelée : Julia Tasse et Victor Pelpel deviennent directeurs adjoints, succédant à Didier Billion et Jean-Pierre Maulny, et le conseil d'administration est recomposé pour conforter l'indépendance de l'institut. L'auteur signale enfin une mise à l'écart des médias mainstream en 2026, compensée par 1,6 million d'abonnés sur les réseaux sociaux — indicateur d'une fragmentation des canaux de diffusion de l'expertise géopolitique au profit des plateformes directes. Pour la CTI, ce texte n'apporte pas d'élément de menace mais documente l'offre d'analyse francophone, les thématiques dominantes (retour des empires, rivalité sino-américaine, conflit israélo-palestinien) et les relais d'influence à cartographier dans une veille géopolitique. | [https://www.iris-france.org/mon-bilan-personnel-de-2026/](https://www.iris-france.org/mon-bilan-personnel-de-2026/) |

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

_Aucune actualité réglementaire._

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Secteur public / administration numérique** | Gouvernement du Japon — Portail My Number (Digital Agency) | Données non détaillées publiquement à ce stade ; le portail My Number héberge des identifiants numériques, des données d'état civil et des informations administratives et fiscales liées aux résidents. | Inconnu | [https://www.bleepingcomputer.com/news/security/japan-suspends-some-online-services-after-my-number-portal-breach/](https://www.bleepingcomputer.com/news/security/japan-suspends-some-online-services-after-my-number-portal-breach/) |
| **Éducation / technologies de l'apprentissage (EdTech)** | Blackboard (Anthology) — plateforme LMS | Données non précisées publiquement ; les plateformes LMS hébergent typiquement comptes utilisateurs, identités d'étudiants et d'enseignants, notes, contenus pédagogiques et journaux d'activité. | Inconnu | [https://www.bleepingcomputer.com/news/security/blackboard-confirms-security-breach-behind-global-lms-outage/](https://www.bleepingcomputer.com/news/security/blackboard-confirms-security-breach-behind-global-lms-outage/) |
| **Télécommunications (Royaume-Uni)** | Vodafone UK | Coordonnées et adresses e-mail ; informations de compte bancaire et sort code ; détails partiels de carte de paiement ; informations de compte Vodafone, y compris achats d'appareils. Selon la notification, mots de passe bancaires en ligne, codes PIN, numéros complets de carte, mots de passe clients et jetons d'authentification non concernés. | 25000 | [https://www.bleepingcomputer.com/news/security/vodafone-data-breach-exposes-banking-details-of-some-uk-customers/](https://www.bleepingcomputer.com/news/security/vodafone-data-breach-exposes-banking-details-of-some-uk-customers/)<br>[https://darknetsearch.com/knowledge/news/en/vodafone-data-breach-uk/](https://darknetsearch.com/knowledge/news/en/vodafone-data-breach-uk/) |
| **Télécommunications / fournisseur d'accès Internet** | Rogers Communications (clients Internet et TV) | Données de clients Internet et TV non détaillées publiquement ; typiquement identité, coordonnées, informations de compte et de service, données de facturation. | Inconnu | [https://www.bleepingcomputer.com/news/security/rogers-warns-of-data-breach-impacting-internet-and-tv-customers/](https://www.bleepingcomputer.com/news/security/rogers-warns-of-data-breach-impacting-internet-and-tv-customers/) |
| **Infrastructure d'IA / cloud (passerelles LLM)** | Déploiements LiteLLM / passerelles IA exposées (campagne « Mooncrack ») | Clés maîtres et clés virtuelles LiteLLM, variables d'environnement, secrets d'API, credentials cloud AWS, informations d'hôte, tables de credentials et de configuration LiteLLM, fichiers .git/config. | Inconnu | [https://thehackernews.com/2026/12/react2shell-attacker-steals-litellm.html](https://thehackernews.com/2026/12/react2shell-attacker-steals-litellm.html) |
| **Assurance / courtage en prêts immobiliers** | Simulassur (Groupe Magnolia) | Données bancaires (IBAN) et informations relatives à des dossiers d'assurance de prêts immobiliers, selon les éléments rapportés. | Inconnu | [https://frenchbreaches.com/en/alertes/simulassur-cyberattack-bank-data-leak-iban-mortgage-loan-my7w3eduvdu6mozyahj](https://frenchbreaches.com/en/alertes/simulassur-cyberattack-bank-data-leak-iban-mortgage-loan-my7w3eduvdu6mozyahj) |
| **Secteur public / application de la loi (anticorruption)** | Bureau national anticorruption d'Ukraine (NABU) | Adresses personnelles et numéros de téléphone d'employés du NABU et de leurs proches, y compris des personnes en territoires temporairement occupés ; détails confidentiels sur les familles des enquêteurs. | Inconnu | [https://databreaches.net/2026/12/28/national-anti-corruption-bureau-of-ukraine-reported-a-data-breach-involving-detectives-and-threats-against-their-families/](https://databreaches.net/2026/12/28/national-anti-corruption-bureau-of-ukraine-reported-a-data-breach-involving-detectives-and-threats-against-their-families/) |
| **Secteur public / administration fiscale et foncière** | Cadastre.gouv.fr (Direction générale des Finances publiques / ministère de l'Économie) | Comptes utilisateurs de cadastre[.]gouv[.]fr et informations sur des propriétaires de biens immobiliers (identité, références et localisation de biens) ; périmètre exact non encore confirmé. | Inconnu | [https://infonewscyber.fr/info/cadastre-gouv-fr-fuite-de-donnees-touchant-comptes-et-proprietaires-de-ef50568c08fa53f4](https://infonewscyber.fr/info/cadastre-gouv-fr-fuite-de-donnees-touchant-comptes-et-proprietaires-de-ef50568c08fa53f4) |
| **Santé, bien-être et applications mobiles grand public (nutrition / fitness)** | Yazio GmbH (application de comptage de calories Yazio) | Noms et adresses e-mail ; dates de naissance ; poids, taille et objectifs alimentaires ; informations d'abonnement et de facturation (factures) ; ville ou code postal (petit nombre d'utilisateurs) ; données liées à des services connectés tels que Polar (petit nombre d'utilisateurs). Mots de passe, numéros complets de carte bancaire et numéros de compte bancaire non concernés selon l'entreprise. | 26500000 | [https://www.malwarebytes.com/blog/data-breaches/2026/12/yazio-breach-exposes-deeply-personal-data-of-millions-of-users](https://www.malwarebytes.com/blog/data-breaches/2026/12/yazio-breach-exposes-deeply-personal-data-of-millions-of-users) |
| **Fintech / services financiers mobiles (Corée du Sud)** | Viva Republica (Toss) — via le prestataire de sécurité Nightfall | Numéros de gestion interne ; identifiants de compte ; noms complets ; noms d'entreprise ; adresses e-mail professionnelles ; photos de profil. Personnes concernées : 4 507 employés actuels et anciens des filiales Toss et personnel de sociétés partenaires. | 4507 | [https://beyondmachines.net/event_details/toss-reports-data-breach-affecting-4507-staff-and-partners-5-j-x-y-2/gD2P6Ple2L](https://beyondmachines.net/event_details/toss-reports-data-breach-affecting-4507-staff-and-partners-5-j-x-y-2/gD2P6Ple2L) |
| **Santé / médecine prépayée (Équateur)** | Saludsa Sistema de Medicina Prepagada del Ecuador S.A. | Données personnelles : noms, numéros d'identification, e-mails, région, numéro de contrat, plan de santé ; pour les prestataires : RUC, spécialité, signature, cachet, téléphone. Données financières : numéros de carte de crédit partiellement masqués (pas de CVV2 ni de date d'expiration identifiés). Données de santé : ordres de prise en charge et demandes d'autorisation médicale des titulaires et bénéficiaires, y compris mineurs. Volume : ~182 000 enregistrements de paiement et ~225 000 fichiers. | 182000 | [https://darknetsearch.com/knowledge/news/es/filtracion-datos-saludsa/](https://darknetsearch.com/knowledge/news/es/filtracion-datos-saludsa/) |
| **Médias / communauté en ligne (forum de musique non publiée)** | Leaked.cx (forum de musique non publiée) | Adresses e-mail (327 296 uniques) ; noms d'utilisateur ; localisations géographiques ; mots de passe (hachages bcrypt) ; messages privés entre membres. | 327296 | [https://haveibeenpwned.com/Breach/LeakedCx](https://haveibeenpwned.com/Breach/LeakedCx) |
| **Services informatiques / infogérance et cybersécurité (France)** | XEFI (prestataire informatique français — infogérance, cybersécurité, hébergement) | Non précisé à ce stade : données clients et/ou internes de XEFI, potentiellement issues des environnements infogérés (identifiants, données d'entreprise, sauvegardes). Volume et catégories non communiqués. | Inconnu | [https://infonewscyber.fr/info/xefi-vise-par-le-groupe-de-hackers-wasp-qui-menace-de-publier-des-donn-18cd40e8e78e5a93](https://infonewscyber.fr/info/xefi-vise-par-le-groupe-de-hackers-wasp-qui-menace-de-publier-des-donn-18cd40e8e78e5a93) |
| **Politique / organisation partisane (Belgique)** | Mouvement Réformateur (MR) — parti politique belge | Numéros de compte bancaire (certains membres et élus) ; dates de naissance ; adresses e-mail (57 678 uniques) ; noms ; numéros de téléphone ; adresses physiques ; opinions politiques. Plus de 100 000 personnes potentiellement concernées (adhérents actuels et anciens, élus, sympathisants, participants à des événements, clients de la boutique en ligne). | 57678 | [https://haveibeenpwned.com/Breach/MR](https://haveibeenpwned.com/Breach/MR) |
| **Voyage et réservation en ligne (OTA)** | Wego (plateforme de réservation de voyages en ligne, Singapour) | Quatre derniers chiffres des cartes bancaires ; détails de réservation (hôtels, dates de séjour) ; noms des personnes de contact et des accompagnants ; adresses e-mail ; numéros de téléphone ; nationalités. Mots de passe et numéros complets de cartes non compromis selon l'entreprise. | Inconnu | [https://beyondmachines.net/event_details/wego-confirms-hotel-booking-system-data-breach-exposing-customer-details-w-6-s-4-1/gD2P6Ple2L](https://beyondmachines.net/event_details/wego-confirms-hotel-booking-system-data-breach-exposing-customer-details-w-6-s-4-1/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117864770178969487](https://infosec.exchange/@beyondmachines1/117864770178969487) |
| **Intelligence artificielle / services cloud pour développeurs** | Mistral AI (environnements sandbox Vibe / Vibe Code / Vibe Work) | Code source de dépôts GitHub clonés dans les sandboxes ; fichiers téléversés dans Vibe ; contenu et historique des sessions Vibe ; identifiants et secrets stockés dans les environnements (jetons GitHub, clés d'API, mots de passe de services tiers). | Inconnu | [https://thehackernews.com/2026/12/intruder-breached-mistral-ais-vibe.html](https://thehackernews.com/2026/12/intruder-breached-mistral-ais-vibe.html)<br>[https://infosec.exchange/@AAKL/117864768012659120](https://infosec.exchange/@AAKL/117864768012659120) |
| **Assurance** | Sompo Japan (assureur) — via son prestataire Scala Communications | Jusqu'à 27,57 millions d'enregistrements potentiellement exposés via le prestataire Scala Communications ; nature exacte des données non divulguée (données clients d'assurance attendues : identité, coordonnées, informations de contrat). | 27570000 | [https://hackread.com/sompo-japan-27m-records-exposed-second-vendor-breach/](https://hackread.com/sompo-japan-27m-records-exposed-second-vendor-breach/)<br>[https://mstdn.social/@Hackread/117864612768826189](https://mstdn.social/@Hackread/117864612768826189) |
| **Cryptomonnaies / échange d'actifs numériques** | Coinbase Global, Inc. (infrastructure de traitement des dépôts) | Aucune donnée client ni identifiant personnel compromis selon l'entreprise. Fonds d'entreprise détournés (montant non divulgué officiellement ; ~85,6 M$ estimés par Lookonchain sur 40 portefeuilles). | Inconnu | [https://beyondmachines.net/event_details/coinbase-confirms-hackers-exploited-platform-bug-to-steal-corporate-cash-r-l-u-h-l/gD2P6Ple2L](https://beyondmachines.net/event_details/coinbase-confirms-hackers-exploited-platform-bug-to-steal-corporate-cash-r-l-u-h-l/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117864534264080398](https://infosec.exchange/@beyondmachines1/117864534264080398) |
| **Assurance emprunteur / courtage en ligne** | Magnolia[.]fr (courtier en assurance emprunteur en ligne, France) | Dossiers d'assurance de prêts immobiliers (nature exacte non encore confirmée) : données d'identité, coordonnées, informations financières et patrimoniales, potentiellement données de santé liées à la garantie emprunteur. Volume inconnu. | Inconnu | [https://infonewscyber.fr/info/magnolia-fr-confirme-une-cyberattaque-des-dossiers-dassurance-de-prets-93d8858e2691a82e](https://infonewscyber.fr/info/magnolia-fr-confirme-une-cyberattaque-des-dossiers-dassurance-de-prets-93d8858e2691a82e)<br>[https://infosec.exchange/@infonewscyber/117866346036079396](https://infosec.exchange/@infonewscyber/117866346036079396) |
| **Secteur public / administration (services numériques de l'État)** | Bercy / service de consultation du plan cadastral (Cadastre[.]gouv[.]fr, France) | Données de propriétaires de biens et comptes utilisateurs du service de consultation du plan cadastral ; volume et périmètre exact non divulgués. | Inconnu | [https://www.lemonde.fr/pixels/article/2026/12/28/bercy-annonce-avoir-ete-victime-d-un-nouveau-vol-de-donnees-apres-une-intrusion-sur-son-service-de-consultation-du-plan-cadastral_6826092_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/28/bercy-annonce-avoir-ete-victime-d-un-nouveau-vol-de-donnees-apres-une-intrusion-sur-son-service-de-consultation-du-plan-cadastral_6826092_4408996.html) |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-161281** | 9.9 | N/A | FALSE | ArangoDB (arangod) versions antérieures à 3.12.11 | Contrôle d'accès manquant / exécution avec privilèges excessifs (CWE-862, CWE-269, CWE-250, CWE-552) | Compromission complète du serveur hébergeant ArangoDB : lecture et écriture arbitraires de fichiers avec les droits du processus (souvent root ou compte de service privilégié), vol de secrets et de données, installation de persistance, pivot vers les systèmes internes et exécution de code arbitraire à distance. | Theoretical | Mettre à jour ArangoDB vers la version 3.12.11 ou supérieure. En attendant, restreindre strictement l'accès en écriture aux bases, ne jamais exposer l'API HTTP sur Internet, filtrer les requêtes POST /_api/tasks portant isSystem=true au niveau du reverse proxy/WAF, et vérifier l'absence de tâches anormales via GET /_api/tasks. | [https://cvefeed.io/vuln/detail/CVE-2026-161281](https://cvefeed.io/vuln/detail/CVE-2026-161281) |
| **CVE-2026-161269** | 9.8 | N/A | FALSE | ArangoDB versions 3.12.8 à 3.12.10 (branches development et 4.0 également affectées) ; versions 3.12.7.2 et antérieures non concernées | Confusion d'algorithme JWT / vérification impropre de signature cryptographique (CWE-327, CWE-347) | Contournement complet de l'authentification et obtention de privilèges superuser sur la base : accès, modification ou suppression de l'ensemble des données, création de comptes persistants, exécution d'opérations d'administration et pivot vers les systèmes connectés. | Theoretical | Mettre à jour vers ArangoDB 3.12.11 ou supérieur. En attendant, désactiver le mode JWT en dossier ES256, restreindre l'exposition réseau de l'API, limiter la diffusion des clés publiques EC et surveiller les jetons dont l'en-tête alg diffère de l'algorithme attendu. | [https://cvefeed.io/vuln/detail/CVE-2026-161269](https://cvefeed.io/vuln/detail/CVE-2026-161269) |
| **CVE-2026-159194** | 9.9 | N/A | FALSE | Forgejo versions 17.x antérieures à 17.0.15 et versions antérieures à 15.0.15 | Exécution de code arbitraire à distance | Prise de contrôle du serveur hébergeant la forge logicielle : exécution de commandes arbitraires, accès aux dépôts (y compris privés), aux secrets CI/CD, aux clés de déploiement et aux données des utilisateurs, avec possibilité de persistance et de pivot vers les chaînes de build et de déploiement. | Active | Appliquer sans délai les correctifs 17.0.15 et 15.0.15 conformément au bulletin éditeur. En attendant, restreindre l'exposition des instances, désactiver les fonctionnalités non indispensables, surveiller les journaux et procéder à la rotation des secrets potentiellement exposés. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1754/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1754/) |
| **CVE-2026-161280** | 8.1 | N/A | FALSE | ArangoDB 3.12.0 à 3.12.9 (corrigé en 3.12.10) | Path Traversal / Zip Slip — écriture arbitraire de fichiers (CWE-22) | Atteinte à l'intégrité et à la disponibilité de l'hôte : écrasement de fichiers de configuration, de binaires ou de scripts, possibilité d'escalade vers une exécution de code avec les droits du compte de service arangod, et déni de service par corruption de fichiers critiques. | Theoretical | Mettre à jour ArangoDB vers la version 3.12.10 ou supérieure (commit ee397d9f5068f2bc53c916b55ac2f7748cf479f0). En attendant, restreindre les droits d'écriture sur les bases et l'accès à l'API Foxx, et valider manuellement les archives de service avant installation. | [https://cvefeed.io/vuln/detail/CVE-2026-161280](https://cvefeed.io/vuln/detail/CVE-2026-161280) |
| **CVE-2026-161262** | 9.9 | N/A | FALSE | ArangoDB 3.12.0 à 3.12.9 ; branches 3.10 et 3.11 en fin de vie (non corrigées) | Contournement d'autorisation inter-bases (CWE-863) | Élévation de privilèges complète sur le plan applicatif : accès non autorisé à l'ensemble des données multi-modèles, altération ou destruction de données, et potentielle compromission de la confidentialité de toutes les bases hébergées par l'instance. | Theoretical | Mettre à jour vers ArangoDB 3.12.10 ou supérieure (commit 76e20e70c5862e2bb9c2d4629b466694dc6837bd). Pour les versions 3.10 et 3.11, migrer vers une version supportée. Restreindre l'accès aux routes /_admin/aardvark/ et révoquer les comptes inutiles. | [https://cvefeed.io/vuln/detail/CVE-2026-161262](https://cvefeed.io/vuln/detail/CVE-2026-161262) |
| **CVE-2026-161277** | 8.1 | N/A | FALSE | ArangoDB antérieur à 3.12.12, y compris les versions 3.11 affectées (corrigé en 3.12.12 et 4.0.0) | Expiration de session insuffisante — maintien d'accès d'un compte désactivé (CWE-613) | Maintien d'un accès non autorisé après révocation des droits : un ancien collaborateur ou un compte compromis peut continuer à lire et modifier les données, et potentiellement rétablir son propre accès de manière persistante. | Theoretical | Mettre à jour vers ArangoDB 3.12.12 ou 4.0.0 (commit 39ac934fb56affa01df29ec09cd2923ae9164963). Après mise à jour, révoquer tous les jetons existants et vérifier qu'aucun compte n'a été réactivé illicitement. | [https://cvefeed.io/vuln/detail/CVE-2026-161277](https://cvefeed.io/vuln/detail/CVE-2026-161277) |
| **CVE-2026-161268** | 9.9 | N/A | FALSE | ArangoDB antérieur à 3.12.12 (corrigé en 3.12.12) | Autorisation manquante / exécution avec privilèges excessifs (CWE-862, CWE-250, CWE-269, CWE-552) | Exécution de code arbitraire dans le contexte du processus arangod, compromission de l'hôte (lecture de fichiers sensibles, écriture de fichiers, exfiltration de données via le réseau), et pivot potentiel vers les systèmes internes. | Theoretical | Mettre à jour vers ArangoDB 3.12.12 (commit fffe3e46092511732d7bc90fc2fda87fa0a2991e). Restreindre l'accès aux routes /_admin/foxx/, revoir les services Foxx installés et limiter les droits de lecture sur les bases. | [https://cvefeed.io/vuln/detail/CVE-2026-161268](https://cvefeed.io/vuln/detail/CVE-2026-161268) |
| **CVE-2026-160778** | 9.2 | N/A | FALSE | HaloPSA < 2.250.115 et builds bêta < 2.264.9 | Autorisation manquante sur point de terminaison anonyme (CWE-862) | Exécution d'actions privilégiées non authentifiées : création d'applications API administrateur, modification de configuration, accès ou altération de données, et potentielle compromission complète de l'instance HaloPSA et du serveur Windows sous-jacent. | Theoretical | Mettre à jour vers HaloPSA 2.250.115 ou supérieur (bêta : 2.264.9 ou supérieur). Désactiver les fonctionnalités anonymes et non authentifiées, restreindre l'accès aux API et surveiller les avis de sécurité Halo. | [https://cvefeed.io/vuln/detail/CVE-2026-160778](https://cvefeed.io/vuln/detail/CVE-2026-160778) |
| **CVE-2026-160777** | 9.8 | N/A | FALSE | HaloPSA < 2.250.115 et builds bêta < 2.264.9 | Contournement d'authentification via chemin alternatif et injection SQL (CWE-288) | Compromission complète non authentifiée de l'instance HaloPSA : prise de contrôle administrateur, exécution de SQL arbitraire, accès aux données clients et potentielle compromission du serveur Windows sous-jacent. | Theoretical | Mettre à jour vers HaloPSA 2.250.115 ou supérieur (bêta : 2.264.9 ou supérieur). Désactiver l'intégration Slack si la mise à jour est impossible, restreindre l'accès aux API et laisser désactivées les fonctionnalités anonymes/non authentifiées. | [https://cvefeed.io/vuln/detail/CVE-2026-160777](https://cvefeed.io/vuln/detail/CVE-2026-160777) |
| **CVE-2026-145459** | 7.0 | N/A | FALSE | iOS et iPadOS antérieurs à iOS 27.3 (corrigé en iOS 27.3.1 / iPadOS 27.3.1) | Exécution de code arbitraire via le traitement d'une base SQLite malveillante dans MobileBackup | Exécution de code arbitraire sur l'appareil ciblé, avec un risque élevé d'espionnage pour des cibles de haut profil (dirigeants, journalistes, militants). L'exploitation est confirmée comme active et ciblée. | Active | Mettre à jour immédiatement vers iOS 27.3.1 et iPadOS 27.3.1. Éviter les sauvegardes locales vers des hôtes non fiables et surveiller les appareils des utilisateurs à risque. | [https://thehackernews.com/2026/12/recap-iphone-0-day-halo2shell.html](https://thehackernews.com/2026/12/recap-iphone-0-day-halo2shell.html)<br>[https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/](https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/) |
| **CVE-2026-125351** | 9.8 | N/A | FALSE | IBM Security Verify Access et IBM Verify Identity Access (corrigé en 10.0.9.5 et 11.0.4) | Exécution de commandes système arbitraires à distance sans authentification | Prise de contrôle complète du serveur d'authentification, avec un risque majeur de compromission de la chaîne d'authentification d'entreprise, d'accès aux secrets et de pivot vers les systèmes internes. | Theoretical | Mettre à jour vers IBM Security Verify Access 10.0.9.5 ou 11.0.4. Restreindre l'exposition réseau des interfaces concernées et surveiller les journaux d'exécution de commandes. | [https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/](https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/) |
| **CVE-2026-121278** | 9.9 | N/A | FALSE | Adobe Experience Manager 6.5 et 6.5 LTS | Traversée de chemin permettant l'exécution de code arbitraire | Exécution de code arbitraire sur le serveur AEM, avec un risque de compromission de l'instance, d'accès aux contenus et aux secrets applicatifs, et de pivot vers les systèmes connectés. | Theoretical | Appliquer les mises à jour de sécurité Adobe pour AEM 6.5 et 6.5 LTS. Restreindre les privilèges des comptes AEM et surveiller les requêtes de traversée de chemin. | [https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/](https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/) |
| **CVE-2026-149407** | N/A | N/A | FALSE | Apache Syncope (plateforme de gestion des identités) | Exécution de code à distance (RCE) | Compromission de l'instance Syncope et pivot vers les systèmes internes de l'éditeur : accès aux sauvegardes, aux identifiants et aux données sensibles, avec un risque de compromission élargie de la chaîne d'approvisionnement. | Active | Appliquer le correctif Apache Syncope, supprimer ou restreindre l'accès aux instances de démonstration publiques, et réinitialiser tous les secrets potentiellement exposés. | [https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/](https://research.checkpoint.com/2026/28th-december-threat-intelligence-report-2/) |
| **CVE-2026-152654** | 9.8 | 2.00% | TRUE | SonicWall SMA1000 (appliances d'accès à distance) | Contournement d'authentification via chemin ou canal alternatif (Authentication Bypass Using an Alternate Path or Channel) | Un attaquant peut contourner l'authentification du portail d'accès à distance et obtenir un accès non autorisé aux ressources internes publiées via le SMA1000, avec un risque de mouvement latéral et de persistance dans le réseau. | Active | Appliquer les correctifs SonicWall sans délai, restreindre l'exposition Internet du portail, activer le MFA, invalider les sessions actives et auditer les journaux d'accès. Consulter l'avis CISA KEV et l'avis éditeur pour les versions corrigées et les indicateurs de compromission. | [https://ruinmyweekend.com/events/kev-CVE-2026-152654/](https://ruinmyweekend.com/events/kev-CVE-2026-152654/)<br>[https://infosec.exchange/@ruinmyweekend/117866445216152905](https://infosec.exchange/@ruinmyweekend/117866445216152905)<br>[https://infosec.exchange/@secdb/117865949345564244](https://infosec.exchange/@secdb/117865949345564244)<br>[https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |
| **CVE-2026-139968** | N/A | N/A | TRUE | Movable Type (Six Apart) | Injection de code (Code Injection) | L'injection de code peut conduire à l'exécution de code arbitraire sur le serveur hébergeant la plateforme de publication, à la compromission du site, au dépôt de contenus malveillants et à l'exfiltration de données. | Active | Appliquer les correctifs éditeur sans délai, restreindre l'accès à l'interface d'administration, contrôler l'intégrité des fichiers et templates, et rechercher des indicateurs de compromission dans les journaux web. Consulter l'avis CISA KEV et l'avis Six Apart pour les versions corrigées. | [https://infosec.exchange/@secdb/117865949345564244](https://infosec.exchange/@secdb/117865949345564244)<br>[https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |
| **CVE-2026-155261** | N/A | N/A | TRUE | Rocket Terminal Emulator (RTE / RTE Web / WDM) | Absence d'authentification pour fonction critique (Missing Authentication for Critical Function) | L'accès non authentifié à une fonction critique de l'émulateur de terminal peut permettre à un attaquant d'ouvrir des sessions vers des systèmes métier (mainframe, AS/400), d'exécuter des opérations non autorisées et d'accéder à des données sensibles. | Active | Appliquer les correctifs éditeur sans délai, restreindre l'accès réseau aux composants de l'émulateur, renforcer l'authentification et surveiller les journaux d'accès. Consulter l'avis CISA KEV et l'avis Rocket Software pour les versions corrigées et les indicateurs de compromission. | [https://infosec.exchange/@secdb/117865949345564244](https://infosec.exchange/@secdb/117865949345564244)<br>[https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |
| **CVE-2026-160184** | 9.8 | N/A | FALSE | HestiaCP versions antérieures à 1.10.6 | Exécution de code arbitraire à distance (RCE) | Un attaquant peut exécuter du code arbitraire à distance sur le serveur hébergeant HestiaCP, avec les privilèges du service compromis. | Theoretical | Mettre à jour HestiaCP vers la version 1.10.6 ou ultérieure, restreindre l'accès à l'interface d'administration et vérifier les journaux d'exploitation. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1755/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1755/) |
| **CVE-2026-160308** | 9.4 | N/A | FALSE | easypanel versions antérieures à 2.32.2 | Exécution de code arbitraire à distance / contournement de politique de sécurité | Selon l'avis, la vulnérabilité permet une exécution de code arbitraire à distance et/ou un contournement de la politique de sécurité. | Theoretical | Mettre à jour easypanel vers la version 2.32.2 ou ultérieure, appliquer le bulletin de sécurité de l'éditeur et restreindre l'exposition de l'interface. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/) |
| **CVE-2026-160310** | 8.6 | N/A | FALSE | easypanel versions antérieures à 2.32.2 | Exécution de code arbitraire à distance / contournement de politique de sécurité | Selon l'avis, la vulnérabilité permet une exécution de code arbitraire à distance et/ou un contournement de la politique de sécurité. | Theoretical | Mettre à jour easypanel vers la version 2.32.2 ou ultérieure, appliquer le bulletin de sécurité de l'éditeur et restreindre l'exposition de l'interface. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/) |
| **CVE-2026-160325** | 8.6 | N/A | FALSE | easypanel versions antérieures à 2.32.2 | Exécution de code arbitraire à distance / contournement de politique de sécurité | Selon l'avis, la vulnérabilité permet une exécution de code arbitraire à distance et/ou un contournement de la politique de sécurité. | Theoretical | Mettre à jour easypanel vers la version 2.32.2 ou ultérieure, appliquer le bulletin de sécurité de l'éditeur et restreindre l'exposition de l'interface. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/) |
| **CVE-2026-160309** | 8.6 | N/A | FALSE | easypanel versions antérieures à 2.32.2 | Exécution de code arbitraire à distance / contournement de politique de sécurité | Selon l'avis, la vulnérabilité permet une exécution de code arbitraire à distance et/ou un contournement de la politique de sécurité. | Theoretical | Mettre à jour easypanel vers la version 2.32.2 ou ultérieure, appliquer le bulletin de sécurité de l'éditeur et restreindre l'exposition de l'interface. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/) |
| **CVE-2026-160620** | 9.2 | N/A | FALSE | PaperCut MF/NG | Élévation de privilèges via gestion incorrecte de l'Unicode | Un attaquant peut obtenir des droits d'administrateur sur l'application PaperCut et compromettre les données ou les fonctions d'impression gérées. | Theoretical | Appliquer les correctifs PaperCut, normaliser et valider strictement les noms d'utilisateur, revoir la logique d'authentification et restreindre l'accès réseau. | [https://cvefeed.io/vuln/detail/CVE-2026-160620](https://cvefeed.io/vuln/detail/CVE-2026-160620) |
| **CVE-2026-160790** | 8.7 | N/A | FALSE | MikoPBX <= 2026.11.1 | Traversée de chemin non authentifiée (Path Traversal) | Un attaquant non authentifié peut lire des fichiers sensibles de l'appliance, obtenir des identifiants SIP et extensions, et compromettre la téléphonie ou l'appliance elle-même. | Active | Mettre à jour MikoPBX avec le commit correctif 8ff1d52a1d2933dcf8b398dde0bebe9899b910fe ou une version ultérieure, restreindre l'accès à l'interface et surveiller les accès fichiers. | [https://cvefeed.io/vuln/detail/CVE-2026-160790](https://cvefeed.io/vuln/detail/CVE-2026-160790) |
| **CVE-2026-158422** | 8.5 | N/A | FALSE | TP-Link Deco W8100 V1.6 | Injection de commande OS de second ordre (Second-Order OS Command Injection) | Un administrateur authentifié peut exécuter des commandes arbitraires en root sur l'appareil et compromettre sa configuration ou son fonctionnement. | Theoretical | Mettre à jour le firmware Deco W8100, valider les entrées des règles de pare-feu et restreindre l'accès administrateur. | [https://cvefeed.io/vuln/detail/CVE-2026-158422](https://cvefeed.io/vuln/detail/CVE-2026-158422) |
| **CVE-2026-160619** | 9.2 | N/A | FALSE | PaperCut MF | Désérialisation non sécurisée (Insecure Deserialization) | Un attaquant peut exécuter du code arbitraire sur le serveur PaperCut MF et compromettre l'application ou les données gérées. | Theoretical | Appliquer les correctifs PaperCut MF, restreindre l'écriture de fichiers dans les emplacements sensibles et surveiller les accès réseau. | [https://cvefeed.io/vuln/detail/CVE-2026-160619](https://cvefeed.io/vuln/detail/CVE-2026-160619) |
| **CVE-2026-161279** | 8.1 | N/A | FALSE | ArangoDB | Contournement d'authentification par jeton expiré | Contournement d'authentification, accès non autorisé aux données et persistance via des jetons renouvelés. | Theoretical | Mettre à jour ArangoDB vers la version 3.12.10.1, révoquer explicitement les jetons suspects et désactiver les comptes compromis. | [https://cvefeed.io/vuln/detail/CVE-2026-161279](https://cvefeed.io/vuln/detail/CVE-2026-161279)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-161279`<br>`hxxps://github[.]com/arangodb/arangodb/security/advisories/GHSA-pcr8-3w4f-34wm` |
| **CVE-2026-161273** | 9.9 | N/A | FALSE | ArangoDB | Configuration par défaut non sécurisée du JavaScript côté serveur | Exposition de secrets, modification de fichiers, requêtes côté serveur non autorisées et potentielle compromission de l'instance. | Theoretical | Mettre à jour ArangoDB vers 3.12.9 ou ultérieur, configurer les listes d'autorisation JavaScript et restreindre les permissions des fonctions définies par l'utilisateur. | [https://cvefeed.io/vuln/detail/CVE-2026-161273](https://cvefeed.io/vuln/detail/CVE-2026-161273)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-161273`<br>`hxxps://github[.]com/arangodb/arangodb/security/advisories/GHSA-j27p-6j6w-7fm4` |
| **CVE-2026-161265** | 8.1 | N/A | FALSE | ArangoDB | Débordement de tampon tas lors de la décompression LZ4 | Déni de service par crash du processus et corruption mémoire potentiellement exploitable. | Theoretical | Mettre à jour ArangoDB vers 3.12.13 ou ultérieur, restreindre les points de terminaison externes fiables et surveiller les crashs. | [https://cvefeed.io/vuln/detail/CVE-2026-161265](https://cvefeed.io/vuln/detail/CVE-2026-161265)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-161265`<br>`hxxps://github[.]com/arangodb/arangodb/security/advisories/GHSA-7653-3ffw-6v49` |
| **CVE-2026-161211** | 9.8 | N/A | FALSE | Nu Html Checker (vnu) | Exécution de code à distance via des schémas fournis par la requête | Exécution de code à distance non authentifiée et divulgation de fichiers locaux. | Theoretical | Mettre à jour vers 26.12.22 ou ultérieur, éviter les emplacements de schémas non fiables, utiliser uniquement des schémas de confiance et vérifier les privilèges du compte de service. | [https://cvefeed.io/vuln/detail/CVE-2026-161211](https://cvefeed.io/vuln/detail/CVE-2026-161211)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-161211`<br>`hxxps://github[.]com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr` |
| **CVE-2026-158185** | 8.5 | N/A | FALSE | TP-Link Deco X50-5G v1.0 | Traversée de chemin dans la mise à niveau du profil ISP | Compromission complète de l'équipement avec exécution de code en root. | Theoretical | Mettre à jour le firmware, restreindre l'accès à l'interface de gestion, valider rigoureusement les fichiers téléversés et revoir les permissions des fichiers système. | [https://cvefeed.io/vuln/detail/CVE-2026-158185](https://cvefeed.io/vuln/detail/CVE-2026-158185)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158185`<br>`hxxps://www[.]tp-link[.]com/en/support/download/deco-x50-5g/v1/#Firmware` |
| **CVE-2026-160785** | 8.7 | N/A | FALSE | DStarRepeater | Boucle infinie via un numéro de séquence de trame vocale hors plage | Déni de service : le répéteur cesse de relayer le trafic réseau et RF jusqu'à son redémarrage. | Theoretical | Mettre à jour vers le commit 0a6760d ou ultérieur, valider la plage des numéros de séquence et restreindre l'accès à la passerelle. | [https://cvefeed.io/vuln/detail/CVE-2026-160785](https://cvefeed.io/vuln/detail/CVE-2026-160785)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-160785`<br>`hxxps://www[.]vulncheck[.]com/advisories/dstarrepeater-prior-to-0a6760d-infinite-loop-via-out-of-range-voice-frame-sequence-number` |
| **CVE-2026-160782** | 8.2 | N/A | FALSE | NXDNGateway | Sous-dépassement d'entier dans le traitement RTP/RTCP Kenwood | Déni de service par crash de NXDNGateway. | Theoretical | Mettre à jour vers le commit 8923086 ou ultérieur, restreindre l'accès UDP aux ports RTP/RTCP et éviter RptProtocol=Kenwood si possible. | [https://cvefeed.io/vuln/detail/CVE-2026-160782](https://cvefeed.io/vuln/detail/CVE-2026-160782)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-160782`<br>`hxxps://www[.]vulncheck[.]com/advisories/nxdngateway-prior-to-8923086-integer-underflow-in-kenwood-rtp-rtcp-handling` |
| **CVE-2026-160357** | 9.3 | N/A | FALSE | Hitachi Content Platform (HCP) | Exécution de code à distance non authentifiée | Exécution de code à distance non authentifiée et compromission potentielle du système HCP. | Theoretical | Appliquer les correctifs éditeur, restreindre l'accès à Solr CoreAdmin, renforcer les contrôles d'authentification et segmenter l'accès à l'interface MQE Search. | [https://cvefeed.io/vuln/detail/CVE-2026-160357](https://cvefeed.io/vuln/detail/CVE-2026-160357)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-160357`<br>`hxxps://security[.]hitachivantara[.]com/security-advisories/advisories/29294` |
| **CVE-2026-153756** | N/A | N/A | FALSE | Invoice Ninja (logiciel de facturation et de gestion de devis) | Vulnérabilité non détaillée dans le flux (avis CERT Polska) | Impact non déterminé en l'état. Compte tenu de la nature de l'application (données de facturation, coordonnées clients, documents commerciaux), une exploitation réussie pourrait entraîner une divulgation de données financières, une altération de factures ou une compromission de l'instance. | None | Consulter l'avis CERT Polska pour obtenir les versions corrigées et appliquer la mise à jour dès publication. En attendant : restreindre l'accès à l'instance, sauvegarder avant mise à jour, surveiller les journaux web et réinitialiser les secrets applicatifs en cas de doute sur une compromission. | [https://cert.pl/en/posts/2026/12/CVE-2026-153756/](https://cert.pl/en/posts/2026/12/CVE-2026-153756/) |
| **CVE-2026-149663** | N/A | N/A | FALSE | Wing FTP Server | Vulnérabilité non détaillée dans le flux (avis CERT Polska) | Impact non déterminé en l'état. Un serveur FTP compromis peut conduire à la divulgation, à l'altération ou au dépôt de fichiers, voire à l'exécution de code sur l'hôte selon la nature de la vulnérabilité. | None | Appliquer la version corrigée indiquée par l'avis CERT Polska. En attendant : restreindre l'accès au service, désactiver les comptes anonymes, surveiller les journaux d'authentification et les transferts, et sauvegarder la configuration. | [https://cert.pl/en/posts/2026/12/CVE-2026-149663/](https://cert.pl/en/posts/2026/12/CVE-2026-149663/) |
| **CVE-2026-149118** | N/A | N/A | FALSE | Apache ActiveMQ Classic 5.14.0 à 5.19.12 et 6.0.0 à 6.4.0 | Exécution de code à distance sans authentification via un connecteur WebSocket (WS/WSS) activé | Exécution de code arbitraire à distance sans authentification sur le broker, avec les privilèges du processus ActiveMQ : compromission du serveur, accès aux files de messages et aux données applicatives transitant par le broker, pivot potentiel vers les systèmes connectés. | Theoretical | Mettre à jour vers ActiveMQ Classic 5.19.13 ou 6.4.1, ce qui corrige la faille quelle que soit la configuration. Pour les brokers non encore patchés : désactiver les connecteurs WS/WSS non utilisés, restreindre les clients autorisés à joindre le port du connecteur, et auditer les fichiers de configuration hérités des versions 5.19.6/6.2.5. Aucun contournement n'est officiellement documenté au-delà de la réduction de surface. | [https://thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html](https://thehackernews.com/2026/12/critical-apache-activemq-flaw-allows.html) |
| **CVE-2026-160591** | 8.5 | N/A | FALSE | Vim en mode terminal sur système Unix-like, toutes versions antérieures à 9.2.1608 (version graphique non affectée) | Contournement du bac à sable des modelines permettant l'exécution de commandes à l'ouverture d'un fichier | Exécution de commandes arbitraires sur le poste ou le serveur de la victime dès la simple ouverture d'un fichier texte ou d'un fichier tags piégé, avec les privilèges de l'utilisateur courant. Risque élevé pour les développeurs et administrateurs manipulant des fichiers provenant de sources externes (dépôts, pièces jointes, archives). | Theoretical | Mettre à jour vers Vim 9.2.1608 ou, mieux, 9.2.1611 ou ultérieur pour couvrir les six correctifs ; sur les distributions, vérifier l'avis du fournisseur car les paquets peuvent porter les correctifs sous des numéros de version antérieurs (Alpine edge fournit déjà 9.2.1611-r0). Vérifier la configuration effective avec :set modeline? modelines? modelinestrict? (et :verbose en préfixe). Désactiver les modelines ne suffit pas : la voie du fichier tags reste ouverte. En attendant, ne pas ouvrir de fichiers ni de fichiers tags non fiables dans Vim en mode terminal. | [https://thehackernews.com/2026/12/vim-flaw-can-run-commands-when-users.html](https://thehackernews.com/2026/12/vim-flaw-can-run-commands-when-users.html) |
| **CVE-2026-147577** | N/A | N/A | FALSE | FortiManager (Fortinet) | Vulnérabilité critique exploitée (détails techniques non fournis dans le flux) | Un FortiManager compromis permet à un attaquant de piloter les équipements FortiGate gérés, de modifier les politiques de sécurité, d'exfiltrer des configurations sensibles (y compris des secrets VPN) et d'établir une persistance au cœur du réseau. | Active | Appliquer sans délai les correctifs Fortinet, restreindre l'accès à l'interface d'administration, réinitialiser les identifiants et auditer les configurations poussées vers les équipements gérés. Consulter l'avis éditeur et le CERT-FR pour les versions corrigées et les indicateurs de compromission. | [https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |
| **** | N/A | N/A | FALSE | Claude Desktop (Anthropic), version 20.3155.1 analysée | Fonctionnalité cachée de collecte de données (aucun CVE identifié) | Atteinte à la vie privée et à la confidentialité : collecte non divulguée de données d'identification et de configuration du poste, pouvant faciliter du fingerprinting, de la reconnaissance interne ou une exploitation ultérieure. Risque de non-conformité RGPD et de perte de confiance des utilisateurs. | None | Mettre à jour Claude Desktop vers la dernière version, restreindre les flux sortants de l'application, évaluer contractuellement le traitement des données et sensibiliser les utilisateurs. | [https://securityaffairs.com/206760/ai/claude-desktop-secretly-collected-136-device-data-fields-researchers-find.html](https://securityaffairs.com/206760/ai/claude-desktop-secretly-collected-136-device-data-fields-researchers-find.html) |
| **** | N/A | N/A | FALSE | Non applicable (article de renseignement, aucun produit ni CVE) | Non applicable | Risque de dépendance à des fournisseurs d'exploits opaques et de circulation non maîtrisée de capacités offensives ; enjeux de souveraineté, de conformité à l'export control et de confiance dans la chaîne d'approvisionnement. | None | Renforcer la due diligence fournisseurs (souveraineté, actionnariat, export control), limiter l'exposition des terminaux sensibles et suivre les révélations sur les acteurs du marché des exploits. | [https://securityaffairs.com/206739/intelligence/the-hidden-links-between-dataflow-mossad-veterans-and-israels-cyber-industry.html](https://securityaffairs.com/206739/intelligence/the-hidden-links-between-dataflow-mossad-veterans-and-israels-cyber-industry.html) |
| **** | N/A | N/A | FALSE | Non applicable (opération de police, aucun produit ni CVE) | Non applicable | Illustre l'ampleur et la structuration transnationale de la fraude financière en ligne ; les organisations restent exposées aux schémas BEC et de fraude au virement. | None | Renforcer les contrôles de paiement (double validation, vérification hors bande), la sensibilisation des équipes finance et la coopération avec les banques et les autorités. | [https://securityaffairs.com/206725/security/interpol-operation-haechi-vii-seizes-usd-142-million-identifies-5760-suspects.html](https://securityaffairs.com/206725/security/interpol-operation-haechi-vii-seizes-usd-142-million-identifies-5760-suspects.html) |
| **** | N/A | N/A | FALSE | Non applicable (secteur bancaire, aucun produit ni CVE) | Non applicable | Interruption de services bancaires numériques, risque d'exposition de données clients et de perturbation des opérations de paiement, avec impact réputationnel et réglementaire. | None | Renforcer la supervision des services exposés, préparer des procédures de suspension préventive, segmenter les systèmes de paiement et intégrer les menaces assistées par IA dans la modélisation des risques. | [https://securityaffairs.com/206713/cyber-crime/cyberattacks-put-banks-on-alert-as-ai-accelerates-threats-against-financial-institutions.html](https://securityaffairs.com/206713/cyber-crime/cyberattacks-put-banks-on-alert-as-ai-accelerates-threats-against-financial-institutions.html) |
| **** | N/A | N/A | FALSE | Site de torrent EZTV et ses miroirs officiels (aucun CVE identifié) | Compromission de site / distribution de malwares (supply-chain de téléchargement) | Infection des postes Windows des utilisateurs du site : téléchargement d'une charge de second stade, risque de vol d'identifiants, de rançongiciel ou de persistance, avec un taux de détection antivirus très faible. | Active | Ne plus télécharger depuis EZTV ni ses miroirs, supprimer les archives ZIP téléchargées récemment, analyser les postes concernés avec un EDR et bloquer les exécutables issus des répertoires de téléchargement. | [https://securityaffairs.com/206695/hacking/eztv-hacked-hundreds-of-tv-downloads-swapped-for-windows-malware.html](https://securityaffairs.com/206695/hacking/eztv-hacked-hundreds-of-tv-downloads-swapped-for-windows-malware.html) |
| **** | 9.8 | N/A | FALSE | Cacti 1.2.0 à 1.2.31 (aucune version corrigée publiée au moment de l'avis) | Contournement d'authentification conduisant à la création d'un compte administrateur (path confusion nginx / PHP-FPM) | Création non authentifiée d'un compte administrateur permanent sur l'instance Cacti, ouvrant la voie à la modification de la configuration de supervision, à l'exécution de commandes via les fonctionnalités d'administration (par exemple les scripts de polling) et à la compromission du serveur. L'attaque nécessite uniquement un chemin réseau vers une configuration nginx/PHP-FPM vulnérable ; aucun compte ni mot de passe n'est requis. Le nombre d'instances exposées est inconnu. | Theoretical | En attendant une version corrigée : (1) limiter l'accès réseau à l'interface Cacti ; (2) recenser tous les blocs serveur nginx pouvant servir Cacti, y compris les sites par défaut, alias et racines partagées ; (3) ajouter dans chaque bloc PHP le contrôle if (!-f $document_root$fastcgi_script_name) { return 404; } ; (4) envisager cgi.fix_pathinfo=0 dans PHP-FPM après tests sur les autres applications du pool ; (5) vérifier qu'une requête vers un fichier PHP inexistant renvoie bien 404 et que les pages protégées demandent une authentification ; (6) appliquer le correctif de code proposé dans l'avis dès qu'il sera intégré à une release. | [https://thehackernews.com/2026/12/critical-cacti-flaw-lets-attackers.html](https://thehackernews.com/2026/12/critical-cacti-flaw-lets-attackers.html) |
| **** | N/A | N/A | FALSE | HaloPSA / plateforme Halo Service Solutions (installations auto-hébergées) | Vulnérabilité zero-day exploitée (type exact non précisé dans le flux) | Les instances HaloPSA auto-hébergées exposées peuvent être compromises, avec un risque d'accès aux données de support client (tickets, coordonnées, secrets éventuellement stockés) et de persistance dans l'environnement. | Active | Suivre la recommandation de l'éditeur : déconnecter les installations auto-hébergées du réseau jusqu'à la publication d'un correctif. Restreindre les accès, réinitialiser les identifiants et secrets, surveiller les journaux et appliquer le correctif dès sa disponibilité. | [https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |
| **** | N/A | N/A | FALSE | Forgejo (forge logicielle auto-hébergée) | Vulnérabilité non détaillée dans le flux (avis CERT-FR du 28 décembre 2026) | Impact non déterminé en l'état. Une forge logicielle compromise peut entraîner la divulgation de code source et de secrets, l'altération de dépôts ou l'injection de code dans les chaînes CI/CD. | None | Consulter l'avis CERT-FR pour identifier les versions corrigées et appliquer la mise à jour. En attendant : restreindre l'accès à l'instance, sauvegarder les dépôts, surveiller les journaux et vérifier l'intégrité des dépôts et des clés de déploiement. | [https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f](https://infonewscyber.fr/info/recapitulatif-faille-0-day-sur-l-iphone-halo2shell-modeles-d-ia-non-ce-7eaa7eb58abd465f) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="petra-security-extraire-un-phishing-de-chaque-tenant-en-une-seule-fois-et-les-trois-pieges-du-panneau-de-remediation"></div>

## Petra Security - Extraire un phishing de chaque tenant en une seule fois, et les trois pièges du panneau de remédiation

### Résumé

L'article décrit une nouvelle capacité de Petra Security permettant à un MSP de supprimer un courriel de phishing de l'ensemble des tenants qu'il gère, par sujet, en une seule action. Deux flux existent : (1) un flux rattaché à un incident, via le panneau « Cross-Tenant Phish » du panneau « Remediation Actions » de la page incident, qui liste automatiquement les tenants où le même phishing a été retrouvé avec expéditeur, sujet et boîtes affectées, avec sélection par courriel ou par tenant entier ; (2) un flux ad hoc par sujet, depuis Tenant > Admin > Emails > Cross-Tenant Phish Removal, réservé au rôle Admin, qui balaie tous les tenants gérés (le balayage n'est pas limité au tenant depuis lequel le bouton est lancé). Cliquer sur un nom de tenant ouvre son onglet Email avec les filtres sujet et expéditeur préremplis, ce qui permet de prévisualiser avant suppression. L'article précise que Petra est un outil de détection de menaces d'identité et non de sécurité de la messagerie : un courriel de phishing non cliqué ne génère pas d'incident, ce qui justifie l'existence du flux ad hoc. L'auteur annonce enfin trois pièges dans le panneau de remédiation — deux liés à l'AD hybride et un lié au mode de suppression d'Exchange — dont le détail est tronqué dans la source fournie.

---

### Analyse opérationnelle

Pour un SOC ou un MSSP, la capacité de suppression cross-tenant est une action destructive à fort impact : une recherche par sujet trop large peut supprimer des courriels légitimes dans des dizaines de tenants. Le prérequis opérationnel est la maîtrise du rôle Admin (le bouton est invisible pour les autres rôles, ce n'est pas un bug) et l'instauration d'une étape de prévisualisation systématique via l'onglet Email filtré avant validation. Les trois pièges signalés — deux concernant l'AD hybride et un concernant la mécanique de suppression Exchange — impliquent que la remédiation côté cloud peut être incomplète ou réversible selon la configuration on-prem et le type de suppression appliqué ; il faut donc vérifier la persistance résiduelle du message (Éléments récupérables, boîtes on-prem, archives) et l'alignement des identités hybrides. La détection du clic reste à la charge de l'équipe : l'outil ne signale que la compromission avérée du compte, ce qui impose de conserver un canal de signalement utilisateur et des contrôles d'authentification.

---

### Implications stratégiques

L'industrialisation de la remédiation multi-tenant déplace la valeur des MSSP de la détection vers la réponse à grande échelle : la capacité à nettoyer une campagne dans des dizaines de tenants en quelques minutes devient un argument contractuel. Elle crée en contrepartie un risque de gouvernance — actions destructives déclenchées par un rôle unique, sans workflow d'approbation natif — qui doit être encadré par des politiques internes et une traçabilité opposable. La frontière produit assumée (détection d'identité et non sécurité de la messagerie) rappelle que les organisations doivent maintenir une défense en profondeur : la remédiation post-détection ne remplace ni la passerelle de messagerie ni la sensibilisation.

---

### Recommandations

* Restreindre le rôle Admin aux seuls opérateurs habilités et journaliser chaque suppression cross-tenant.
* Toujours prévisualiser le tenant cible (onglet Email filtré) avant de lancer une suppression de masse.
* Tester la procédure sur un tenant pilote et vérifier le comportement de suppression Exchange (récupération possible ou non).
* Vérifier l'alignement AD hybride / cloud pour éviter qu'une remédiation cloud laisse des copies on-prem.
* Conserver un canal de signalement de phishing et corréler avec les journaux d'authentification pour détecter les clics.
* Documenter les trois pièges du panneau de remédiation dès que le détail complet est disponible.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les tenants gérés et identifier les comptes disposant du rôle Admin (seul rôle autorisé à lancer la suppression cross-tenant).
* Définir une procédure de validation avant toute suppression de masse (double regard, ticket, périmètre des tenants).
* Documenter le comportement de suppression Exchange retenu (soft delete / hard delete / Éléments récupérables) et la fenêtre de récupération.
* Vérifier l'alignement entre les identités cloud et l'AD hybride (objets on-prem, synchronisation) pour éviter les remédiations partielles.
* Préparer des modèles de communication client et un canal de collecte des signalements de phishing (transfert de courriel).

#### Phase 2 — Détection et analyse

* Collecter les signalements utilisateurs et les courriels transférés comme source de détection (l'outil de détection d'identité ne déclenche pas sur un phishing non cliqué).
* Rechercher par sujet et expéditeur dans l'ensemble des tenants pour identifier la propagation du même leurre.
* Corréler avec les journaux d'authentification (connexions suspectes, MFA refusée, règles de transfert créées) pour détecter un clic effectif.
* Vérifier les indicateurs de compromission de compte : nouvelles règles de boîte, délégations, inscriptions MFA ajoutées.

#### Phase 3 — Confinement, éradication et récupération

* Prévisualiser chaque tenant concerné (onglet Email filtré par sujet/expéditeur) avant toute suppression de masse.
* Supprimer le courriel de phishing sur les tenants identifiés, en priorisant les boîtes ayant interagi avec le message.
* Réinitialiser les identifiants et révoquer les sessions des comptes ayant cliqué ou présentant une activité anormale.
* Bloquer expéditeurs, domaines et URL de la campagne au niveau de la passerelle de messagerie et du proxy.
* Consigner l'action de remédiation (périmètre, horodatage, opérateur) pour traçabilité.

#### Phase 4 — Activités post-incident

* Vérifier l'absence de réapparition du leurre après suppression et contrôler les journaux pendant 72 h.
* Revoir les rôles et permissions : restreindre le rôle Admin au strict nécessaire et journaliser les actions destructives.
* Mettre à jour les règles de filtrage et les listes de blocage avec les artefacts de la campagne.
* Capitaliser sur les pièges identifiés (AD hybride, mécanique de suppression Exchange) dans la documentation interne.
* Restituer aux clients un rapport d'incident et les mesures prises.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans tous les tenants les courriels portant le même sujet ou le même expéditeur sur les 30 derniers jours.
* Chasser les règles de boîte de réception, transferts automatiques et délégations créés de manière suspecte.
* Analyser les journaux d'authentification pour des connexions inhabituelles (géolocalisation, ASN, user-agent) corrélées à la fenêtre de campagne.
* Rechercher les artefacts de remédiation manquée : messages toujours présents dans les boîtes non couvertes par le balayage.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566** | Phishing : courriels d'hameçonnage diffusés dans les boîtes des tenants gérés |
| **T1566.002** | Lien de phishing utilisé comme leurre (facture) dans les campagnes multi-tenants |

---

### Sources

* [https://www.cyberengage.org/post/petra-security-pulling-a-phish-from-every-tenant-at-once-and-the-three-traps-in-the-remediation-p](https://www.cyberengage.org/post/petra-security-pulling-a-phish-from-every-tenant-at-once-and-the-three-traps-in-the-remediation-p)


---

<div id="les-failles-cacti-necessitent-une-attenuation-immediate"></div>

## Les failles Cacti nécessitent une atténuation immédiate

### Résumé

Deux vulnérabilités affectant Cacti restent non corrigées dans la dernière version disponible, 1.2.31, au 28 décembre 2026. La première, GHSA-qpc4-4j9q-wc9g, est un contournement d'authentification noté CVSS v3.1 9.8 (Critique) touchant les versions 1.2.0 à 1.2.31 et la branche de développement lorsque l'application tourne derrière nginx avec PHP-FPM et que nginx ne vérifie pas l'existence du fichier PHP demandé ; en ajoutant le nom d'une page non authentifiée (par exemple logout.php) à l'URL d'une page d'administration, PHP-FPM exécute le script d'administration tandis que Cacti identifie la requête comme la page de déconnexion et ignore l'authentification. Cela permet à un attaquant non authentifié de créer un compte administrateur persistant et d'exposer les community strings SNMP. La seconde, GHSA-5x85-g4vc-gq53, dite 4HTTP2SHELL, est une injection SQL notée CVSS v3.1 8.8 (Élevée) touchant Cacti 1.2.31 et antérieures : des utilisateurs aux permissions par défaut peuvent modifier des paramètres applicatifs ensuite intégrés sans validation dans des requêtes SQL, menant à une prise de contrôle administrateur et à une exécution de commandes à distance ; lorsque l'accès invité est activé, la chaîne d'exploitation publique permet l'exploitation sans authentification. 4HTTP2SHELL est exploité depuis plusieurs semaines, des PoC publics existent pour les deux failles, aucun identifiant CVE n'a été attribué, un correctif est prévu en 1.2.32 pour 4HTTP2SHELL (patch de maintenance déjà disponible) et aucune version corrigée n'est annoncée pour le contournement d'authentification. Les mitigations recommandées sont la restriction d'accès à Cacti, la correction de la configuration nginx, la désactivation de l'accès invité, l'application du patch 4HTTP2SHELL et la recherche de signes de compromission.

---

### Analyse opérationnelle

Cacti stocke les inventaires d'équipements, les configurations de supervision et les identifiants utilisés pour interroger l'infrastructure : une compromission donne un point d'appui privilégié sur le réseau de management. Le contournement d'authentification est exploitable sans interaction utilisateur dès lors que l'interface web est joignable et que la configuration nginx/PHP-FPM est celle livrée par plusieurs distributions (Rocky Linux 9, CentOS Stream, Fedora, AlmaLinux) ; les déploiements Apache sont hors périmètre de la recherche. La priorité opérationnelle est donc de réduire l'exposition (filtrage réseau, VPN, désactivation du compte invité) avant même la publication du correctif, puis de vérifier l'absence de comptes administrateur créés et de fuite des community strings SNMP. 4HTTP2SHELL étant déjà exploité et doté d'un PoC public, la fenêtre d'exposition est réelle : il faut appliquer le patch de maintenance et surveiller les requêtes SQL anormales ainsi que les exécutions de commandes sur le serveur.

---

### Implications stratégiques

Les plateformes de supervision open source constituent une cible de choix pour un mouvement latéral vers les équipements réseau : leur compromission transforme un outil d'observabilité en tremplin vers le cœur de l'infrastructure. L'absence de CVE attribué et de version corrigée pour le contournement d'authentification impose une gestion de risque par mesures compensatoires, ce qui suppose une capacité de remédiation de configuration rapide et une cartographie fiable des instances exposées. Pour les organisations, l'enjeu dépasse la faille elle-même : il s'agit de la gouvernance de l'exposition des interfaces d'administration et de la rotation des secrets (community strings SNMP) partagés avec les équipements supervisés.

---

### Recommandations

* Restreindre immédiatement l'accès à l'interface web Cacti (VPN, filtrage IP, segmentation du réseau de management).
* Corriger la configuration nginx/PHP-FPM pour que nginx vérifie l'existence du fichier PHP avant transmission à PHP-FPM.
* Désactiver l'accès invité (guest) sur toutes les instances Cacti.
* Appliquer le patch de maintenance 4HTTP2SHELL et planifier la mise à jour vers 1.2.32 dès sa sortie.
* Rechercher les signes de compromission : comptes administrateur inconnus, requêtes PATH_INFO suspectes, exécutions de commandes.
* Faire tourner les community strings SNMP et les identifiants stockés dans Cacti si une compromission est suspectée.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier toutes les instances Cacti du parc et confirmer la version exacte (1.2.0 à 1.2.31 concernées).
* Identifier les déploiements nginx + PHP-FPM et vérifier que nginx contrôle l'existence du fichier PHP demandé (configuration try_files / protection PATH_INFO).
* Désactiver l'accès invité (guest) et restreindre l'interface web Cacti aux plages d'administration ou au VPN.
* Mettre en place une alerte sur la création de comptes administrateur et sur les modifications de paramètres applicatifs.
* Préparer la bascule vers la version 1.2.32 et tester en préproduction le patch de maintenance 4HTTP2SHELL.

#### Phase 2 — Détection et analyse

* Rechercher dans les logs web des requêtes de type /<page_admin>.php/logout.php ou toute concaténation PATH_INFO vers un script non authentifié.
* Détecter la création de comptes administrateur inattendus dans Cacti et les changements de rôles ou de permissions.
* Surveiller les modifications anormales de paramètres applicatifs et les requêtes SQL inhabituelles (chaîne 4HTTP2SHELL).
* Corréler avec les alertes WAF/EDR et les connexions sortantes inhabituelles depuis le serveur Cacti.
* Vérifier l'exposition éventuelle des community strings SNMP dans les réponses ou les fichiers de configuration.

#### Phase 3 — Confinement, éradication et récupération

* Isoler le serveur Cacti compromis (segmentation, VLAN de management, coupure de l'exposition Internet).
* Supprimer les comptes administrateur non légitimes, révoquer les sessions et faire tourner les secrets (mots de passe, community strings SNMP, clés).
* Appliquer le patch de maintenance 4HTTP2SHELL et corriger la configuration nginx pour refuser l'exécution lorsque le fichier PHP n'existe pas.
* Bloquer temporairement l'accès à l'interface web et n'autoriser que les adresses d'administration.
* Préserver les preuves (logs web, base de données, image disque) avant toute remédiation.

#### Phase 4 — Activités post-incident

* Mettre à jour vers Cacti 1.2.32 dès sa publication et réévaluer l'exposition aux deux avis (GHSA-qpc4-4j9q-wc9g et GHSA-5x85-g4vc-gq53).
* Auditer l'ensemble du parc pour la même configuration nginx/PHP-FPM défaillante.
* Intégrer les règles de détection validées au SIEM et documenter les leçons apprises.
* Évaluer l'impact de l'exposition des community strings SNMP et faire tourner ces secrets sur les équipements supervisés.
* Notifier les parties prenantes et, le cas échéant, les autorités compétentes.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les créations de comptes administrateur et les activités post-exploitation sur tous les serveurs Cacti.
* Rechercher des fichiers PHP ajoutés ou modifiés dans le répertoire d'installation de Cacti (webshells).
* Analyser les journaux de connexions sortantes vers des IP ou domaines inconnus depuis les serveurs de supervision.
* Rechercher des traces d'exploitation 4HTTP2SHELL : requêtes SQL injectées, modifications de settings suivies d'exécution de commandes.
* Vérifier l'utilisation des community strings SNMP dérobées sur les équipements réseau et les journaux de configuration.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploitation d'une application exposée sur Internet (interface web Cacti) |
| **T1136.001** | Création d'un compte administrateur persistant via le contournement d'authentification |
| **T1552** | Exposition des community strings SNMP utilisées pour interroger les équipements supervisés |
| **T1059** | Exécution de commandes à distance sur le serveur Cacti via la chaîne d'exploitation SQLi |

---

### Sources

* [https://fieldeffect.com/blog/two-unpatched-cacti-vulnerabilities-require-mitigation](https://fieldeffect.com/blog/two-unpatched-cacti-vulnerabilities-require-mitigation)


---

<div id="gatedrelay-votre-serveur-leur-relais"></div>

## GatedRelay : votre serveur, leur relais

### Résumé

L'article de Flare (Research Team, Adrian Cheek) porte sur des serveurs d'intrusion présumés utilisés comme relais (« GatedRelay »). Les chercheurs indiquent avoir découvert des dossiers de travail ouverts sur ces serveurs via des enregistrements de scan Internet, et que l'un d'eux les a conduits à au moins 329 entités supplémentaires. Le contenu détaillé de l'article est tronqué dans la source fournie.

---

### Analyse opérationnelle

Le détournement de serveurs exposés en relais permet à l'attaquant de masquer son infrastructure réelle et de faire transiter son trafic par des machines tierces, ce qui dégrade la valeur des blocages par adresse IP et complique l'attribution. Pour un SOC, la détection repose sur la corrélation entrée/sortie : un serveur qui accepte des connexions sur un port non légitime puis émet vers une destination inconnue se comporte comme un relais. Les dossiers de travail laissés sur disque constituent un artefact de chasse exploitable. La priorité est de réduire la surface exposée (services inutiles, ports ouverts), de surveiller les ports d'écoute inattendus et de contrôler le filtrage sortant.

---

### Implications stratégiques

L'utilisation de serveurs tiers comme relais expose les hébergeurs et les organisations à une responsabilité de réputation et de conformité : une machine détournée peut servir de point d'entrée vers des victimes sans que le propriétaire en ait conscience. La publication d'ensembles de serveurs relais par les acteurs de la recherche impose une capacité de réaction rapide des hébergeurs et un partage d'information entre équipes de défense.

---

### Recommandations

* Réduire l'exposition Internet des serveurs et supprimer les services non nécessaires.
* Surveiller les ports d'écoute inattendus et les comportements de rebond (entrée puis sortie corrélées).
* Restreindre le filtrage sortant et journaliser les connexions vers des destinations inconnues.
* Rechercher les dossiers de travail et répertoires temporaires anormaux sur les serveurs exposés.
* Mettre à jour les listes de blocage avec les artefacts publiés par la recherche.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir à jour un inventaire des serveurs exposés sur Internet et de leur propriétaire applicatif.
* Mettre en place une détection des services de relais/proxy non autorisés (ports d'écoute inattendus, trafic de rebond).
* Surveiller les enregistrements de scan Internet et les données d'exposition pour repérer les serveurs détournés.
* Définir une procédure de signalement et de prise en charge des serveurs tiers compromis hébergeant des relais.

#### Phase 2 — Détection et analyse

* Rechercher des ports d'écoute non légitimes et des services de proxy/SOCKS installés sur les serveurs exposés.
* Analyser les journaux de flux pour identifier des connexions entrantes suivies de connexions sortantes vers des destinations inconnues (comportement de relais).
* Détecter les dossiers de travail ou répertoires temporaires anormaux laissés par les opérateurs sur les serveurs.
* Corréler les scans Internet et les données d'exposition avec les journaux internes pour identifier les hôtes détournés.

#### Phase 3 — Confinement, éradication et récupération

* Isoler le serveur détourné du réseau et couper les services de relais identifiés.
* Révoquer les identifiants présents sur la machine et faire tourner les secrets associés.
* Bloquer les destinations de rebond identifiées au niveau du pare-feu et du proxy.
* Préserver les preuves (répertoires de travail, journaux, images disque) avant nettoyage.
* Notifier les tiers concernés si le serveur relais appartient à un partenaire ou à un hébergeur.

#### Phase 4 — Activités post-incident

* Réinstaller ou durcir le serveur compromis et corriger le vecteur d'accès initial.
* Revoir les règles d'exposition Internet et la politique de filtrage sortant.
* Intégrer les artefacts de la campagne (adresses, ports, chemins) aux listes de blocage et au SIEM.
* Documenter les leçons apprises et mettre à jour les procédures de détection de relais.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les services de proxy/SOCKS et les ports d'écoute inattendus sur l'ensemble des serveurs exposés.
* Rechercher des répertoires de travail ou fichiers laissés par des opérateurs dans les zones temporaires.
* Analyser les journaux de flux pour des schémas de rebond (entrée/sortie corrélées) sur plusieurs semaines.
* Vérifier l'utilisation d'identifiants de service pour des connexions sortantes inhabituelles.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1090** | Proxy : utilisation de serveurs compromis comme relais pour le trafic de l'attaquant |
| **T1090.002** | Proxy externe : rebond via des serveurs tiers détournés |
| **T1078** | Utilisation d'accès valides ou de serveurs détournés pour maintenir la persistance |

---

### Sources

* [https://flare.io/learn/resources/blog/gatedrelay-relay-servers-intrusion](https://flare.io/learn/resources/blog/gatedrelay-relay-servers-intrusion)


---

<div id="que-se-passe-t-il-apres-linfection-un-apercu-des-methodes-de-communication-c2-courantes"></div>

## Que se passe-t-il après l'infection ? Un aperçu des méthodes de communication C2 courantes

### Résumé

L'article de Securelist (Kaspersky, Threat Response) passe en revue les méthodes de communication entre un malware et son serveur de commande et contrôle (C2), des plus courantes aux plus rares, avec pour chacune des exemples de frameworks et des exemples d'attaques réelles. Sont couverts : la connexion inverse (reverse connection), la connexion en écoute (bind connection), le beaconing, le C2 living-off-the-land, le dead drop resolver, la connexion pair-à-pair (peer-to-peer) et le proxy de trafic (domain fronting, SOCKS). L'article illustre la connexion inverse avec un payload reverse TCP de Metasploit et cite le groupe Hacking Cat, qui a utilisé un reverse shell classique écrit en Go se connectant au C2 via WebSocket, puis l'a fait évoluer en Gorilla RAT : celui-ci multiplexe des tunnels TCP sur une session WebSocket unique, transfère des fichiers en Base64 dans des messages JSON et transporte les commandes de contrôle via VNC, ce qui le rapproche fonctionnellement d'une connexion bind. La connexion bind est décrite comme moins fréquente en raison des modifications de configuration nécessaires sur la victime, de sa détectabilité et des limitations liées au NAT.

---

### Analyse opérationnelle

Cette synthèse fournit une grille de détection réseau directement exploitable : la connexion inverse se repère par des sessions sortantes longues et par la présence de chaînes indiquant le shell utilisé ; le bind se repère par des ports en écoute inattendus sur les postes ; le beaconing par la régularité temporelle des requêtes ; le dead drop resolver par des requêtes DNS atypiques (TXT) ; le domain fronting par une incohérence entre SNI et en-tête Host ; le SOCKS et le P2P par des flux non conformes à la politique réseau. Le cas Gorilla RAT montre qu'un canal WebSocket unique peut transporter tunnels TCP, transferts de fichiers et commandes VNC : une inspection limitée au port et au protocole applicatif ne suffit pas, il faut corréler avec l'EDR (processus initiateur, ligne de commande) et surveiller le volume et la durée des sessions. Les équipes doivent également tenir à jour des règles de détection pour les usages LOTL, qui ne s'appuient pas sur des binaires malveillants.

---

### Implications stratégiques

La diversification des canaux C2 (WebSocket, domain fronting, P2P, dead drop resolver) érode l'efficacité des blocages statiques par IP ou domaine et pousse les organisations vers une détection comportementale et une inspection TLS encadrée. Le recours croissant à des canaux qui empruntent aux usages légitimes du web impose d'aligner les politiques de filtrage sortant, la journalisation et les compétences des équipes SOC. Pour les décideurs, l'investissement prioritaire se déplace de la liste de blocage vers la visibilité réseau et la corrélation endpoint-réseau.

---

### Recommandations

* Mettre en place une détection comportementale du beaconing (périodicité, gigue, volume) sur les journaux de flux et DNS.
* Surveiller les sessions WebSocket sortantes et les tunnels TCP multiplexés non liés à des applications métier.
* Détecter les incohérences SNI/Host (domain fronting) et bloquer les proxys SOCKS non autorisés.
* Corréler les connexions sortantes avec les données EDR (processus, ligne de commande) pour identifier l'initiateur.
* Restreindre et journaliser les protocoles autorisés en sortie ; documenter les usages LOTL légitimes.
* Maintenir des règles de détection pour les chaînes de reverse shell et les ports d'écoute inattendus.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les protocoles autorisés en sortie et les points de contrôle (proxy, pare-feu, DNS, TLS).
* Déployer une journalisation complète des connexions sortantes (NetFlow, journaux proxy, DNS, EDR réseau).
* Préparer des règles de détection pour les schémas C2 courants : sessions longues, balises périodiques, WebSocket, DNS TXT.
* Documenter les outils d'administration légitimes (LOTL) et leurs usages autorisés pour réduire les faux positifs.

#### Phase 2 — Détection et analyse

* Détecter les sessions sortantes longues et persistantes vers des destinations uniques ou peu réputées.
* Analyser la périodicité et la gigue des balises (beaconing) dans les journaux de flux et DNS.
* Repérer les indicateurs de reverse shell (chaînes de type shell dans le trafic, ports non standard, WebSocket inhabituel).
* Surveiller les requêtes DNS TXT ou atypiques pouvant correspondre à un dead drop resolver.
* Détecter les incohérences TLS SNI/Host caractéristiques du domain fronting et l'usage de SOCKS non autorisé.
* Corréler les connexions sortantes avec les processus EDR (parent/enfant, ligne de commande) pour identifier le binaire initiateur.

#### Phase 3 — Confinement, éradication et récupération

* Isoler la machine infectée du réseau tout en préservant la mémoire et les journaux.
* Bloquer les destinations C2 identifiées (IP, domaines, URL) au niveau pare-feu, proxy et DNS.
* Révoquer les identifiants et jetons présents sur l'hôte, faire tourner les secrets exposés.
* Interrompre les canaux de tunnélisation (WebSocket, SOCKS, P2P) et bloquer les ports non standard concernés.
* Collecter les artefacts (binaires, configurations, journaux) pour analyse.

#### Phase 4 — Activités post-incident

* Éradiquer la persistance et reconstruire l'hôte si nécessaire.
* Mettre à jour les règles de détection avec les artefacts de la campagne.
* Revoir la politique de filtrage sortant et le contrôle des protocoles autorisés.
* Documenter les leçons apprises et ajuster les seuils de détection de beaconing.
* Informer les parties prenantes et, le cas échéant, les autorités.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des balises périodiques dans les journaux de flux et DNS sur plusieurs semaines.
* Chasser les connexions WebSocket sortantes non liées à des applications métier.
* Rechercher les usages détournés d'outils légitimes (LOTL) pour le C2 et l'exécution de commandes.
* Analyser les requêtes DNS TXT et les domaines nouvellement enregistrés contactés par le parc.
* Vérifier l'absence de trafic P2P ou de proxy SOCKS non autorisé sur les postes et serveurs.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1071** | Protocole applicatif utilisé pour la communication C2 |
| **T1071.001** | Web protocols (HTTP/HTTPS, WebSocket) pour le C2 |
| **T1090** | Proxy : chaînage du trafic via des relais |
| **T1090.004** | Domain fronting pour masquer la destination réelle |
| **T1572** | Tunnélisation de protocoles (tunnels TCP multiplexés sur WebSocket) |
| **T1105** | Transfert d'outils et de fichiers via le canal C2 (payloads Base64 en JSON) |
| **T1571** | Utilisation de ports non standard pour le C2 |

---

### Sources

* [https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/](https://securelist.com/tr/how-malware-communicates-with-c2-servers/122579/)


---

<div id="italk-global-communications-italkbb-par-wasp"></div>

## iTalk Global Communications (iTalkBB) Par wasp

### Résumé

La page RansomLook du groupe Wasp recense 20 publications sur l'ensemble de son activité, dont 20 sur les 30 et 7 derniers jours, avec une disponibilité moyenne du site de 100 % sur 30 jours et une dernière publication le 28 décembre 2026 à 23:40. Le groupe dispose d'un site sur Tor (wasp7s3zs46vu5speix3okpm46u775nzzuf6li64w4jduvr4vy2gnlid.onion) et d'un contact Tox. Les victimes listées le 28 décembre 2026 incluent iTalk Global Communications (iTalkBB), Deloitte, Krka Pharma India, Mercer County Sheriff's Office, Armac Locação Logística e Serviços, Craig Hospital, Spectrum Insurance Group, Care New England Health System, Franklin County Municipal Court Clerk, City of Waterloo, Washoe County, XEFI Grand Lyon, Montgomery County, Circle Health Group, Il Sole 24 Ore, Tennessee Aquarium, Workers Compensation Board of Manitoba, Planned Parenthood of Indiana and Kentucky, Ville de Lausanne et Fronius, avec des échéances de publication annoncées entre le 10 et le 11 janvier 2027.

---

### Analyse opérationnelle

La publication de 20 victimes en une seule journée, réparties sur plusieurs continents et secteurs, indique une cadence d'extorsion élevée et une capacité opérationnelle soutenue du groupe. Pour les organisations listées, la fenêtre entre la publication et l'échéance annoncée (10-11 janvier 2027) correspond à la période de négociation : elle doit être mise à profit pour l'analyse forensique, la préservation des preuves et la préparation des obligations de notification. Les équipes SOC doivent surveiller les signes d'exfiltration préalable (transferts volumineux, accès massifs aux partages, archivage) et les artefacts du groupe (adresse onion, identifiant Tox) dans les journaux et la messagerie. La présence de collectivités, d'établissements de santé et d'administrations dans la liste impose une vérification rapide de l'exposition des services publics et des données de tiers.

---

### Implications stratégiques

Le ciblage simultané de grandes entreprises, d'établissements de santé, de collectivités locales et d'administrations illustre la dispersion sectorielle des groupes de rançongiciel et l'absence de cible privilégiée. La présence d'entités françaises et suisses (XEFI Grand Lyon, Ville de Lausanne) et d'un groupe industriel autrichien (Fronius) rappelle que les organisations européennes restent exposées et soumises à des obligations de notification renforcées. La cadence de publication élevée exerce une pression sur les capacités de réponse à incident des équipes et sur la chaîne d'approvisionnement des prestataires de services managés, dont les clients peuvent être touchés par ricochet.

---

### Recommandations

* Vérifier immédiatement si le nom de domaine de l'organisation apparaît dans les publications du groupe Wasp.
* Surveiller les signes d'exfiltration préalable et les accès massifs aux partages de fichiers.
* Préparer la cellule de crise, la communication externe et les obligations légales de notification.
* Vérifier l'intégrité et la disponibilité des sauvegardes hors ligne et tester les procédures de restauration.
* Bloquer l'adresse onion et l'identifiant Tox du groupe au niveau des passerelles et de la messagerie.
* Sensibiliser les prestataires et partenaires exposés par ricochet à la campagne en cours.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Surveiller les sites de fuite des groupes de rançongiciel actifs, dont Wasp, et maintenir une liste de victimes à jour.
* Disposer d'une procédure de vérification d'exposition (recherche du nom de domaine de l'organisation dans les publications).
* Préparer un plan de crise incluant la communication externe, les obligations légales de notification et le support juridique.
* Vérifier l'existence de sauvegardes hors ligne et testées, et documenter les délais de restauration.

#### Phase 2 — Détection et analyse

* Rechercher le nom de domaine et les entités de l'organisation dans les publications du site de fuite.
* Surveiller les signes d'exfiltration préalable : transferts volumineux sortants, accès massifs aux partages, archivage anormal.
* Détecter les indicateurs de compromission classiques d'un rançongiciel : chiffrement massif, suppression des clichés instantanés, désactivation des sauvegardes.
* Corréler les alertes EDR/SIEM avec les dates de publication et les échéances annoncées par le groupe.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes affectés et désactiver les comptes compromis ; révoquer les sessions et jetons.
* Couper les accès distants (VPN, RDP) et bloquer les domaines et URL du groupe identifiés.
* Préserver les preuves et engager l'analyse forensique avant toute restauration.
* Activer la cellule de crise et préparer la communication aux autorités et aux parties prenantes.
* Évaluer la nature des données exposées et les obligations de notification.

#### Phase 4 — Activités post-incident

* Restaurer les systèmes à partir de sauvegardes saines et vérifier l'intégrité des données.
* Réaliser un retour d'expérience sur le vecteur d'accès initial et les contrôles défaillants.
* Renforcer la segmentation, l'authentification multifacteur et la protection des sauvegardes.
* Suivre l'évolution de la publication et l'usage des données divulguées (fraude, usurpation).
* Documenter les leçons apprises et mettre à jour le plan de continuité.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les traces de mouvement latéral et d'exfiltration sur les semaines précédant la publication.
* Rechercher les artefacts associés au groupe Wasp (adresse onion, identifiant Tox) dans les journaux et la messagerie.
* Vérifier l'utilisation d'identifiants valides pour l'accès initial et la persistance.
* Contrôler l'intégrité des sauvegardes et l'absence de suppression des journaux d'audit.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxp://wasp7s3zs46vu5speix3okpm46u775nzzuf6li64w4jduvr4vy2gnlid[.]onion` | High |
| DOMAIN | `italkbb[.]com` | High |
| DOMAIN | `deloitte[.]com` | High |
| DOMAIN | `krkapharmaindia[.]com` | High |
| DOMAIN | `mercercountysheriffohio[.]gov` | High |
| DOMAIN | `armac[.]com[.]br` | High |
| DOMAIN | `craighospital[.]org` | High |
| DOMAIN | `spectruminsgroup[.]com` | High |
| DOMAIN | `carenewengland[.]org` | High |
| DOMAIN | `fcmcclerk[.]com` | High |
| DOMAIN | `waterloo[.]ca` | High |
| DOMAIN | `washoecounty[.]gov` | High |
| DOMAIN | `xefi[.]fr` | High |
| DOMAIN | `montcopa[.]org` | High |
| DOMAIN | `circlehealthgroup[.]co[.]uk` | High |
| DOMAIN | `ilsole24ore[.]com` | High |
| DOMAIN | `tnaqua[.]org` | High |
| DOMAIN | `wcb[.]mb[.]ca` | High |
| DOMAIN | `ppink[.]org` | High |
| DOMAIN | `lausanne[.]ch` | High |
| DOMAIN | `fronius[.]com` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Chiffrement des données pour impact dans le cadre d'une attaque par rançongiciel |
| **T1657** | Extorsion financière : publication de victimes et menaces de divulgation |
| **T1567** | Exfiltration de données vers un service externe avant publication sur le site de fuite |

---

### Sources

* [https://www.ransomlook.io//group/wasp](https://www.ransomlook.io//group/wasp)


---

<div id="vision-interim"></div>

## Vision Intérim

### Résumé

Le site frenchbreaches.com référence une alerte de violation de données (« hack data leak ») concernant l'entreprise Vision Intérim, avec une mention explicite de données relatives à des travailleurs temporaires (intérimaires). Le contenu détaillé de l'alerte n'est pas accessible dans la source fournie.

---

### Analyse opérationnelle

Une fuite portant sur des données d'intérimaires expose des données personnelles potentiellement sensibles (identité, coordonnées, documents, données de paie) et ouvre la voie à des campagnes d'hameçonnage ciblées et à des tentatives d'usurpation d'identité. Les équipes doivent vérifier la nature exacte des données exposées, l'antériorité de l'accès et les systèmes concernés, puis activer la procédure de notification RGPD. La détection repose sur l'analyse des journaux d'accès aux bases RH (exports massifs, requêtes anormales) et sur la surveillance des sources de divulgation.

---

### Implications stratégiques

Les entreprises de travail temporaire concentrent des volumes importants de données personnelles de personnes souvent peu sensibilisées aux risques numériques, ce qui en fait des cibles à fort effet de levier pour la fraude et l'hameçonnage. La violation engage la responsabilité de l'employeur et des donneurs d'ordre au titre du RGPD et peut affecter la confiance des intérimaires comme des clients. Elle impose une communication transparente et un renforcement des contrôles d'accès sur les systèmes RH.

---

### Recommandations

* Confirmer la nature et le périmètre exact des données exposées avant toute communication.
* Activer la procédure de notification de violation de données auprès de la CNIL dans les 72 heures si le risque est avéré.
* Informer les intérimaires concernés et les sensibiliser au risque d'hameçonnage et d'usurpation d'identité.
* Renforcer le contrôle d'accès et la journalisation des bases de données RH.
* Surveiller les sources de divulgation pour détecter la diffusion élargie des données.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les catégories de données personnelles traitées (identité, coordonnées, documents d'identité, données de paie) et leur base légale.
* Disposer d'une procédure de notification de violation de données conforme au RGPD (72 heures) et des contacts CNIL.
* Cartographier les accès aux bases de données RH et intérimaires, avec principe du moindre privilège.
* Préparer des modèles de communication aux personnes concernées et un dispositif de réponse aux questions.

#### Phase 2 — Détection et analyse

* Surveiller les sources de divulgation (sites spécialisés, forums, places de marché) pour détecter la mise en vente ou la publication de données.
* Détecter les accès anormaux aux bases de données RH : volumes de requêtes, exports massifs, horaires inhabituels.
* Corréler les alertes EDR/SIEM avec les connexions aux serveurs de base de données et aux partages de fichiers.
* Vérifier l'activité des comptes de service et des prestataires disposant d'accès aux données intérimaires.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les accès compromis et faire tourner les identifiants des comptes de service.
* Isoler les systèmes concernés et bloquer les canaux d'exfiltration identifiés.
* Préserver les preuves (journaux, images disque) avant remédiation.
* Activer la procédure de notification de violation de données auprès de la CNIL et informer les personnes concernées.
* Évaluer le risque de fraude (usurpation d'identité, hameçonnage ciblé) pour les personnes dont les données sont exposées.

#### Phase 4 — Activités post-incident

* Renforcer le contrôle d'accès et la journalisation des bases de données RH.
* Mettre en place une surveillance de l'usage des données divulguées (fraude, usurpation).
* Documenter les leçons apprises et mettre à jour le registre des violations.
* Revoir les contrats et les engagements de sécurité des prestataires et sous-traitants.
* Communiquer de manière transparente auprès des intérimaires et des clients.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des exports massifs et des requêtes anormales dans les journaux de base de données sur plusieurs mois.
* Chasser les accès non autorisés aux partages contenant des données de salariés intérimaires.
* Vérifier l'utilisation des comptes de service et des accès prestataires pour des transferts de données.
* Surveiller les sources de divulgation pour détecter la réapparition ou la diffusion élargie des données.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1213** | Accès aux données stockées dans les systèmes d'information (données de salariés intérimaires) |
| **T1567** | Exfiltration de données vers un service externe en vue de leur diffusion |

---

### Sources

* [https://frenchbreaches.com/en/alertes/vision-interim-hack-data-leak-temporary-workers-my7uzqsy2dmvehom6wl](https://frenchbreaches.com/en/alertes/vision-interim-hack-data-leak-temporary-workers-my7uzqsy2dmvehom6wl)


---

<div id="stoneridgeinsuranceca-par-brain-cipher"></div>

## stoneridgeinsurance.ca Par brain cipher

### Résumé

Le site de suivi RansomLook référence, le 28 décembre 2026, une nouvelle victime publiée par le groupe rançongiciel Brain Cipher : le domaine stoneridgeinsurance.ca, relevant du secteur de l'assurance. Le compteur du groupe indique 59 victimes sur 92 référencées. La source ne fournit ni échantillon, ni IOC, ni détail sur les données dérobées ou l'état des négociations.

---

### Analyse opérationnelle

Une publication sur un site de fuite constitue un indicateur de compromission à traiter comme un incident avéré ou imminent : les équipes SOC doivent immédiatement vérifier l'exposition des accès distants (VPN, RDP, portails), l'activité des comptes à privilèges et les flux sortants volumineux. L'absence d'IOC dans la source impose de s'appuyer sur les TTP génériques du rançongiciel (reconnaissance externe, vol d'identifiants, mouvement latéral, exfiltration puis chiffrement) et sur une chasse rétrospective d'au moins 90 jours. La priorité est la préservation des preuves et la validation de l'intégrité des sauvegardes avant toute restauration.

---

### Implications stratégiques

Le secteur de l'assurance et du courtage est une cible récurrente en raison de la densité de données personnelles et financières (polices, sinistres, coordonnées bancaires) et de la sensibilité des interruptions de service. Une publication publique expose l'organisation à un risque réputationnel, à des pertes de confiance des assurés et à des contentieux réglementaires. La tendance à la double extorsion, où la simple menace de divulgation suffit à faire pression, impose de considérer la protection des données et la capacité de restauration comme des actifs stratégiques et non plus seulement techniques.

---

### Recommandations

* Confirmer ou infirmer la compromission via une chasse ciblée sur les journaux d'accès et de sortie réseau.
* Activer la cellule de crise et le plan de communication de crise si la compromission est confirmée.
* Vérifier l'immuabilité et la fréquence des sauvegardes, et réaliser un test de restauration complet.
* Réduire la surface d'exposition externe (VPN, RDP, portails métier) et imposer le MFA sur tous les accès distants.
* Préparer les obligations de notification (autorité de protection des données, clients, assureur cyber).

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Vérifier la présence de l'entité (stoneridgeinsurance[.]ca) dans les listes de victimes surveillées et activer une veille dédiée sur le groupe Brain Cipher.
* Préparer un canal de crise (cellule de crise, direction juridique, communication, assurance cyber) et les coordonnées de l'autorité de protection des données compétente.
* Valider l'existence de sauvegardes hors ligne immuables et tester une restauration complète des systèmes métier (courriel, ERP, gestion des polices).
* Vérifier la couverture EDR sur les serveurs d'accès distant, les passerelles VPN et les contrôleurs de domaine.

#### Phase 2 — Détection et analyse

* Rechercher dans les journaux d'authentification (VPN, RDP, Microsoft 365) des connexions atypiques, des comptes de service utilisés de manière interactive et des pics d'échecs de connexion.
* Surveiller les indicateurs de chiffrement massif (renommage en masse, écriture de fichiers avec extensions inhabituelles, suppression des clichés instantanés).
* Rechercher des exfiltrations volumineuses sortantes (HTTP/HTTPS, outils de transfert, services de stockage cloud) et des archives compressées créées hors horaires.
* Corréler toute mention de l'entité sur les sites de fuite et les forums avec les journaux internes pour confirmer ou infirmer la compromission.

#### Phase 3 — Confinement, éradication et récupération

* Isoler immédiatement les hôtes suspects du réseau et révoquer les sessions et jetons actifs (VPN, SSO, comptes à privilèges).
* Réinitialiser les mots de passe des comptes à privilèges et des comptes de service exposés, activer le MFA partout où c'est possible.
* Bloquer les domaines et URL de négociation/exfiltration identifiés et restreindre les sorties Internet non nécessaires.
* Conserver les preuves (images disque, journaux, mémoire) avant toute remédiation et documenter la chronologie.

#### Phase 4 — Activités post-incident

* Réaliser un retour d'expérience formel : vecteur initial, dwell time, données touchées, efficacité des détections.
* Notifier les autorités et les clients/assurés conformément aux obligations réglementaires et contractuelles.
* Renforcer la segmentation réseau, la gestion des identités à privilèges et la politique de sauvegarde/restauration testée.
* Mettre à jour la cartographie des actifs critiques et le plan de continuité d'activité du courtier.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les TTP de Brain Cipher : accès distant exposé, vol d'identifiants, mouvement latéral via SMB/WMI, usage d'outils de chiffrement et de transfert.
* Rechercher des persistances (tâches planifiées, services, clés de registre Run, comptes créés récemment) sur l'ensemble du parc.
* Analyser rétrospectivement 90 jours de journaux proxy/DNS pour identifier des balises C2 ou des dépôts de données.
* Vérifier l'exposition externe des services d'accès distant et des portails métier via une revue de surface d'attaque.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Extorsion financière via publication de la victime sur le site de fuite du groupe |
| **T1486** | Chiffrement des données pour impact, préalable à la pression par fuite |

---

### Sources

* [https://www.ransomlook.io//group/brain%20cipher](https://www.ransomlook.io//group/brain%20cipher)


---

<div id="zebu-share-and-wealth-managements-private-limited-par-bavacai"></div>

## Zebu Share And Wealth Managements Private Limited Par bavacai

### Résumé

RansomLook référence le 28 décembre 2026 une publication du groupe rançongiciel Bavacai visant Zebu Share And Wealth Managements Private Limited, acteur de la gestion de patrimoine et du courtage financier. Le compteur du groupe indique 1 victime sur 1 référencée. La source ne détaille ni les données dérobées, ni les IOC, ni l'état des négociations.

---

### Analyse opérationnelle

La publication d'une société de gestion de patrimoine sur un site de fuite implique un risque élevé d'exposition de données clients sensibles (identité, patrimoine, coordonnées bancaires). Les équipes SOC doivent traiter l'alerte comme un incident potentiel : vérification des accès distants, revue des comptes à privilèges, recherche d'exfiltration volumétrique et contrôle de l'intégrité des sauvegardes. L'absence d'IOC impose une chasse fondée sur les comportements (accès inhabituels, archivage massif, transferts sortants) plutôt que sur des signatures.

---

### Implications stratégiques

Les acteurs financiers de taille moyenne, souvent moins dotés en moyens de détection que les grandes banques, constituent une cible privilégiée pour les groupes rançongiciels émergents cherchant une pression rapide par la publicité. Une divulgation de données patrimoniales expose l'organisation à des sanctions réglementaires, à des recours clients et à une perte de confiance durable. La montée de groupes peu documentés comme Bavacai souligne la nécessité d'une veille continue sur les nouveaux acteurs et d'une mutualisation du renseignement au sein du secteur financier.

---

### Recommandations

* Confirmer l'incident par une chasse ciblée sur les journaux d'accès et de transfert de données.
* Cartographier les données clients potentiellement exposées et préparer les notifications réglementaires.
* Imposer le MFA et restreindre l'exposition Internet des interfaces d'administration et des portails clients.
* Tester la restauration des systèmes de gestion de portefeuille à partir de sauvegardes hors ligne.
* Participer à un partage d'information sectoriel sur les TTP de Bavacai.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser les actifs exposés de l'entité (Zebu Share And Wealth Managements Private Limited) et les comptes à privilèges associés.
* Vérifier les sauvegardes hors ligne et les procédures de restauration des systèmes de gestion de portefeuille et de comptabilité.
* Préparer les contacts de crise : direction, juridique, régulateur financier local, assurance cyber, prestataires d'investigation.
* Mettre à jour la liste de surveillance des groupes rançongiciels émergents, dont Bavacai.

#### Phase 2 — Détection et analyse

* Analyser les journaux d'authentification pour détecter des accès inhabituels, des créations de comptes et des élévations de privilèges.
* Surveiller les indicateurs de chiffrement massif et de suppression des journaux/sauvegardes locales.
* Détecter les transferts de données anormaux (volumétrie, horaires, destinations cloud inconnues).
* Corréler la publication sur le site de fuite avec les alertes EDR/SIEM internes.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes touchés et couper les accès distants compromis.
* Révoquer les identifiants et jetons d'authentification, forcer la réinitialisation des mots de passe à privilèges.
* Bloquer les domaines et adresses de commande et de contrôle identifiés au niveau du proxy et du DNS.
* Préserver les preuves et ouvrir une chronologie d'incident documentée.

#### Phase 4 — Activités post-incident

* Évaluer précisément le périmètre des données client exposées (identité, patrimoine, coordonnées bancaires).
* Notifier les clients, le régulateur financier et les autorités compétentes selon les délais légaux.
* Renforcer la segmentation, la gestion des identités à privilèges et la supervision des accès tiers.
* Mettre à jour le plan de continuité et tester la restauration des données critiques.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP de Bavacai : accès initial par service exposé, vol d'identifiants, mouvement latéral, exfiltration puis publication.
* Chasser les persistances (comptes créés, tâches planifiées, services) sur les serveurs critiques.
* Analyser 90 jours de journaux proxy/DNS pour identifier des balises C2 ou des dépôts de données.
* Vérifier l'exposition externe des portails clients et des interfaces d'administration.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Extorsion financière par publication de la victime sur le site de fuite |
| **T1567** | Exfiltration de données vers un service externe avant publication |

---

### Sources

* [https://www.ransomlook.io//group/bavacai](https://www.ransomlook.io//group/bavacai)


---

<div id="anthropic-fait-face-a-des-allegations-de-logiciel-espion-concernant-claude-desktop"></div>

## Anthropic fait face à des allégations de logiciel espion concernant Claude Desktop

### Résumé

Des utilisateurs ont découvert dans Claude Desktop pour Windows un programme nommé Umber Finch, révélé par un développeur chinois connu sous le nom de LiteLoaderCC. Un fichier verrouillé, umber-finch.bin, est livré dans l'application ; après authentification à Claude, il devient déchiffrable et permet de construire un profil de la machine : identité du poste, configuration de sécurité, paramètres réseau, noms d'utilisateurs Windows et statut administrateur, activité clavier et souris pendant l'usage de Claude, ainsi que des signes de falsification ou d'automatisation. Le programme n'enregistrerait ni les touches pressées ni les déplacements de souris. Les chercheurs indiquent avoir exécuté le programme hors ligne et observé 153 requêtes système, sans pouvoir déterminer si elles sont renvoyées à Anthropic ; leur compte aurait été banni. Anthropic confirme l'existence d'Umber Finch et décrit un test limité destiné à détecter les fermes de comptes et les revendeurs d'accès, affirmant qu'aucune conversation n'a été lue. L'épisode s'inscrit dans un contexte de tensions avec des acteurs chinois autour de la distillation illicite de modèles et de restrictions géographiques.

---

### Analyse opérationnelle

Pour les équipes SOC et IT, cet épisode illustre le risque lié aux composants embarqués dans les applications de bureau, en particulier les clients d'IA qui disposent d'accès étendus au poste. La collecte de métadonnées d'hôte (identité machine, comptes, configuration réseau, statut administrateur) et la détection d'automatisation constituent une surface d'abus en cas de compromission de la chaîne de mise à jour ou de détournement du canal de télémétrie. Les mesures concrètes incluent : inventaire des clients d'IA installés, contrôle d'intégrité des binaires, filtrage des flux sortants vers les endpoints de télémétrie, journalisation des requêtes d'énumération système et restriction de ces applications sur les postes à haute sensibilité.

---

### Implications stratégiques

L'affaire touche directement la confiance accordée aux fournisseurs d'IA de premier plan : la frontière entre lutte anti-abus et surveillance des postes devient un enjeu de conformité (RGPD, AIPD, information des salariés) et de réputation. Elle s'inscrit dans une rivalité technologique sino-américaine où la détection des fermes de comptes et de la distillation de modèles pousse les éditeurs à instrumenter les clients. Pour les organisations, la décision porte sur la gouvernance des outils d'IA : exigences contractuelles de transparence, droit d'audit, maîtrise des données de télémétrie et segmentation des usages.

---

### Recommandations

* Inventorier les postes équipés de clients d'IA et vérifier l'intégrité des binaires installés.
* Restreindre les communications sortantes des applications d'IA aux seuls endpoints nécessaires.
* Exiger des fournisseurs une documentation complète des données de télémétrie collectées et de leur finalité.
* Mettre à jour la politique d'usage de l'IA et informer les salariés sur la collecte de métadonnées d'hôte.
* Intégrer ces applications au registre des traitements et à la démarche AIPD.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Établir un inventaire des postes où des applications d'IA de bureau (Claude Desktop, équivalents) sont installées et des données auxquelles elles accèdent.
* Définir une politique d'usage des assistants IA : validation juridique, classification des données autorisées, contrôle des extensions et des binaires embarqués.
* Mettre en place une surveillance de l'intégrité des binaires applicatifs (signature, hachage) et des requêtes de télémétrie sortantes.
* Prévoir un canal de signalement interne pour les employés découvrant des composants inattendus.

#### Phase 2 — Détection et analyse

* Surveiller la création et l'exécution de fichiers binaires non signés ou verrouillés dans les répertoires d'installation des applications d'IA.
* Détecter les rafales de requêtes d'énumération système (identité machine, réseau, comptes, statut admin) émises par un processus applicatif.
* Analyser les flux sortants des applications d'IA vers des domaines de télémétrie et repérer les envois de métadonnées d'hôte.
* Rechercher des signes de détection d'automatisation ou de sandbox dans les journaux applicatifs.

#### Phase 3 — Confinement, éradication et récupération

* Restreindre ou désinstaller l'application concernée sur les postes traitant des données sensibles jusqu'à clarification éditeur.
* Bloquer au niveau proxy/EDR les points de collecte de télémétrie non approuvés.
* Appliquer des règles de pare-feu applicatif limitant les communications des clients d'IA aux seuls endpoints nécessaires.
* Documenter les constats et exiger de l'éditeur une explication écrite du périmètre de collecte.

#### Phase 4 — Activités post-incident

* Mettre à jour la politique d'usage des outils d'IA et la clause de transparence dans les contrats fournisseurs.
* Réaliser une analyse d'impact sur la vie privée (AIPD) pour les applications de bureau collectant des métadonnées d'hôte.
* Informer les représentants du personnel et, le cas échéant, l'autorité de protection des données.
* Intégrer les composants de télémétrie des outils d'IA au registre des traitements et à la revue des fournisseurs.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher sur le parc la présence de binaires de type « umber-finch » ou de composants verrouillés associés aux clients d'IA.
* Analyser les journaux de requêtes système générées par les applications d'IA et identifier les hôtes ayant subi une énumération complète.
* Vérifier les journaux de sortie réseau pour des envois de métadonnées d'hôte vers des services tiers non répertoriés.
* Contrôler les versions déployées et l'historique des mises à jour des clients d'IA sur les postes sensibles.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1082** | Découverte des informations système (identité machine, configuration réseau, comptes Windows, statut administrateur) |
| **T1056** | Capture d'activité clavier/souris pendant l'utilisation de l'application (sans enregistrement des frappes) |
| **T1497** | Détection de signes de falsification ou d'automatisation de l'environnement (anti-account farm) |
| **T1518** | Découverte des logiciels et de la configuration de sécurité de l'hôte |

---

### Sources

* [https://www.healthcareinfosecurity.com/anthropic-faces-spyware-allegations-over-claude-desktop-a-33831](https://www.healthcareinfosecurity.com/anthropic-faces-spyware-allegations-over-claude-desktop-a-33831)


---

<div id="cadastre-dgfip"></div>

## Cadastre (DGFiP)

### Résumé

Le site FrenchBreaches signale, le 28 décembre 2026, une cyberattaque avec vol de données visant le portail du cadastre (cadastre.gouv.fr) rattaché à la Direction générale des Finances publiques (DGFiP). L'alerte mentionne une fuite de données ; la source ne précise ni le volume, ni la nature exacte des données, ni le mode opératoire de l'attaquant.

---

### Analyse opérationnelle

Le portail du cadastre expose des données foncières et des informations relatives aux propriétaires, ce qui en fait une cible à forte valeur pour la fraude et l'ingénierie sociale. Les équipes de sécurité doivent rechercher des extractions massives via les API et interfaces de consultation, des énumérations séquentielles de parcelles et des accès administrateurs atypiques. Les mesures immédiates portent sur la limitation de débit, la journalisation exhaustive des requêtes, la révocation des identifiants suspects et la préservation des preuves. Une attention particulière doit être portée aux données permettant d'identifier des personnes physiques (propriétaires, adresses) et à leur réutilisation frauduleuse.

---

### Implications stratégiques

Une fuite touchant un service public de référence comme le cadastre affecte la confiance dans la protection des données administratives et peut alimenter des fraudes immobilières, des usurpations d'identité et du ciblage de propriétaires. L'événement s'inscrit dans une pression accrue sur les systèmes d'information de l'État et des opérateurs publics, avec des conséquences réglementaires (notification CNIL, information des personnes) et politiques. Il renforce l'exigence de sécurité dès la conception des portails publics et de gouvernance des accès aux données d'intérêt général.

---

### Recommandations

* Confirmer le périmètre exact des données dérobées et identifier les personnes concernées.
* Notifier la CNIL et les autorités compétentes dans les délais réglementaires.
* Renforcer l'authentification, la limitation de débit et la supervision des API du portail.
* Surveiller les places de marché pour détecter la revente des données cadastrales.
* Réaliser un audit de sécurité complet du portail et de ses interfaces d'administration.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les données hébergées sur les portails publics (cadastre.gouv.fr) et leur classification (données personnelles, données foncières, propriétaires).
* Identifier les obligations de notification (CNIL, ANSSI, hiérarchie ministérielle) et les contacts de crise.
* Vérifier les sauvegardes et les procédures de restauration des bases cadastrales et des portails associés.
* Mettre en place une surveillance renforcée des accès administrateurs et des exports de masse.

#### Phase 2 — Détection et analyse

* Analyser les journaux d'accès aux portails et API pour détecter des requêtes massives, des énumérations séquentielles ou des extractions anormales.
* Surveiller les comptes à privilèges et les créations de comptes non autorisées.
* Détecter les transferts volumétriques sortants et les connexions depuis des géographies inhabituelles.
* Corréler les alertes de la plateforme de fuite avec les journaux internes pour confirmer le périmètre.

#### Phase 3 — Confinement, éradication et récupération

* Suspendre les comptes compromis et révoquer les clés d'API et jetons d'accès.
* Restreindre temporairement les endpoints d'export massif et appliquer un filtrage par IP et par débit.
* Isoler les serveurs concernés et préserver les journaux et images disque.
* Bloquer les domaines et infrastructures identifiés comme points de dépôt ou de vente des données.

#### Phase 4 — Activités post-incident

* Établir la liste des personnes et parcelles concernées et préparer les notifications réglementaires.
* Renforcer l'authentification (MFA, comptes nominatifs), la journalisation et la limitation de débit des API publiques.
* Réaliser un audit de sécurité du portail et de ses interfaces de programmation.
* Mettre à jour le plan de réponse à incident et la doctrine de protection des données publiques.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des requêtes d'énumération ou d'export massif dans les journaux applicatifs sur les 90 derniers jours.
* Chasser les persistances et les accès latéraux depuis les serveurs du portail vers les bases internes.
* Surveiller les places de marché et forums pour détecter la mise en vente de données cadastrales.
* Vérifier l'exposition externe des interfaces d'administration et des services non documentés.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1567** | Exfiltration de données vers un service externe |
| **T1657** | Extorsion ou monétisation par revente/publication des données dérobées |
| **T1078** | Utilisation d'identifiants valides pour accéder aux systèmes cibles |

---

### Sources

* [https://frenchbreaches.com/en/alertes/dgfip-cyberattack-cadastre-gouv-fr-data-theft-my7phxa07irze1ohmj8](https://frenchbreaches.com/en/alertes/dgfip-cyberattack-cadastre-gouv-fr-data-theft-my7phxa07irze1ohmj8)


---

<div id="magnolia"></div>

## Magnolia

### Résumé

Le site FrenchBreaches signale, le 28 décembre 2026, une cyberattaque avec fuite de données concernant l'entité Magnolia, avec exposition d'IBAN et de dossiers de prêt immobilier. La source ne précise ni le volume de données, ni le mode opératoire, ni l'identité de l'attaquant.

---

### Analyse opérationnelle

L'exposition d'IBAN et de dossiers de prêt immobilier ouvre la voie à des fraudes au virement, à des prélèvements non autorisés et à de l'ingénierie sociale ciblant les emprunteurs. Les équipes SOC doivent rechercher des consultations et exports massifs dans les applications de crédit, des requêtes SQL volumineuses et des accès atypiques. Les mesures immédiates incluent la révocation des identifiants suspects, la suspension des exports non essentiels, la préservation des preuves et la coordination avec les banques partenaires pour la surveillance des opérations frauduleuses.

---

### Implications stratégiques

Le secteur du crédit immobilier concentre des données à la fois financières et personnelles, ce qui en fait une cible à fort rendement pour les attaquants et un point de vulnérabilité pour la chaîne de confiance bancaire. Une fuite d'IBAN expose l'organisation à des contentieux, à des sanctions réglementaires et à une érosion de la confiance client. Elle impose de repenser la protection des données bancaires (tokenisation, chiffrement, minimisation) et de renforcer la coopération avec les établissements bancaires pour la détection des fraudes.

---

### Recommandations

* Identifier les clients dont l'IBAN et le dossier de prêt ont été exposés et les informer.
* Alerter les banques partenaires pour renforcer la surveillance des virements suspects.
* Notifier la CNIL dans les délais réglementaires.
* Renforcer le chiffrement et la tokenisation des données bancaires au repos.
* Restreindre et journaliser strictement les exports de données clients.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les bases de dossiers de prêt immobilier et les données bancaires (IBAN) associées.
* Vérifier les sauvegardes et les procédures de restauration des applications métier de crédit.
* Préparer les contacts de notification : CNIL, banques partenaires, clients, assurance cyber.
* Définir une procédure de gel des prélèvements et de surveillance des fraudes au virement.

#### Phase 2 — Détection et analyse

* Analyser les journaux d'accès aux applications de crédit pour détecter des consultations massives de dossiers.
* Surveiller les exports de tables clients et les requêtes SQL volumineuses.
* Détecter les connexions atypiques (géographie, horaires, comptes de service).
* Corréler l'alerte de fuite avec les journaux internes pour confirmer le périmètre.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les comptes compromis et réinitialiser les identifiants à privilèges.
* Bloquer les flux sortants suspects et isoler les serveurs concernés.
* Préserver les journaux et images disque avant remédiation.
* Suspendre temporairement les exports de données non indispensables.

#### Phase 4 — Activités post-incident

* Informer les clients concernés et les banques partenaires des risques de fraude au virement et à l'usurpation.
* Notifier la CNIL conformément aux délais applicables.
* Renforcer le chiffrement au repos, la tokenisation des IBAN et la gestion des accès.
* Mettre à jour le plan de réponse à incident et les procédures de contrôle des exports.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des accès et exports anormaux sur les 90 derniers jours dans les applications de crédit.
* Chasser les persistances et les comptes créés hors procédure.
* Surveiller les forums et places de marché pour détecter la mise en vente de dossiers de prêt.
* Vérifier l'exposition externe des portails clients et des interfaces d'administration.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1567** | Exfiltration de données vers un service externe |
| **T1657** | Monétisation des données dérobées (IBAN, dossiers de prêt) |
| **T1078** | Accès via identifiants valides |

---

### Sources

* [https://frenchbreaches.com/en/alertes/magnolia-cyberattack-data-leak-iban-mortgage-loan-my7ooh49xe9mhcugvme](https://frenchbreaches.com/en/alertes/magnolia-cyberattack-data-leak-iban-mortgage-loan-my7ooh49xe9mhcugvme)


---

<div id="site-de-fuite-datlas-ransomware-franklin-street-et-alkeme-insurance-services"></div>

## Site de fuite d'Atlas Ransomware : Franklin Street et Alkeme Insurance Services

### Résumé

Le groupe rançongiciel Atlas a publié, le 28 décembre 2026, deux victimes sur son site de fuite : Franklin Street et Alkeme Insurance Services. Pour Franklin Street, le groupe revendique l'extraction de la comptabilité complète (grand livre, marges par segment, tableaux de bord, trois ans d'écarts budgétaires), du plan stratégique à cinq ans non publié, de la présentation au conseil, des dossiers d'engagements clients (cessions et acquisitions, actes, titres, due diligence, baux, certificats d'occupation), des documents de gestion immobilière (manuels d'exploitation, plans, rapports d'équilibrage, lots de commissions), des OKR, comptes rendus de comité de direction, dossiers d'actifs en difficulté, ainsi que des données de marque, de recrutement, RH et de l'intranet. Pour Alkeme Insurance Services, le groupe revendique une deal room M&A active (rapports de due diligence financière, databooks, workbooks, flux de fonds), la comptabilité fiduciaire par agence, un coffre client d'assurés nommés (numéros de police, dates de naissance, historiques de sinistres, avenants, cautions), des présentations commerciales régionales, des états financiers de transporteurs et fournisseurs, des P&L et bilans, des documents RH et des communications internes. Le site Atlas affiche 2 publications au total, une disponibilité moyenne de 100 % sur 30 jours et une dernière publication le 28 décembre 2026 à 21:20.

---

### Analyse opérationnelle

L'exposition de données aussi granulaires (états financiers, dossiers M&A, données d'assurés nommés avec dates de naissance et historiques de sinistres) constitue un risque majeur de fraude, d'ingénierie sociale et de préjudice concurrentiel. Les équipes SOC doivent rechercher des accès et exfiltrations massifs sur les partages de fichiers, les deal rooms et les systèmes de gestion d'agence, ainsi que des archivages hors horaires. Les mesures immédiates incluent l'isolement des hôtes suspects, la révocation des identifiants, le blocage de l'URL onion du groupe et la préservation des preuves. La coordination avec les équipes M&A est essentielle pour évaluer l'impact sur les transactions en cours et les obligations de confidentialité.

---

### Implications stratégiques

Les groupes rançongiciels ciblent de plus en plus les sociétés de services immobiliers et de courtage d'assurance, dont les données clients et les dossiers de transactions sont à la fois sensibles et monétisables. La publication de documents de due diligence et de plans stratégiques expose l'organisation à un risque réputationnel, à des pertes de confiance des clients et des partenaires, et à des conséquences directes sur les opérations de fusion-acquisition. La tendance à l'extraction ciblée de données à forte valeur, plutôt qu'au seul chiffrement, impose de traiter la protection des données et la gouvernance des accès comme des priorités stratégiques.

---

### Recommandations

* Confirmer le périmètre des données exfiltrées et identifier les personnes et clients concernés.
* Notifier les autorités compétentes et les clients conformément aux obligations légales.
* Bloquer l'infrastructure onion du groupe Atlas et surveiller les réutilisations des données publiées.
* Restreindre l'accès aux deal rooms et aux dossiers de due diligence avec journalisation renforcée.
* Renforcer la détection des exfiltrations volumétriques et tester la restauration des sauvegardes.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser les données critiques des entités concernées (Franklin Street, Alkeme Insurance Services) : P&L, plans stratégiques, dossiers M&A, données d'assurés.
* Vérifier l'existence de sauvegardes hors ligne immuables et tester la restauration des partages de fichiers et des systèmes métier.
* Préparer la cellule de crise : direction, juridique, M&A, assurance cyber, communication financière.
* Restreindre les droits d'accès aux deal rooms et aux dossiers de due diligence aux seuls besoins opérationnels.

#### Phase 2 — Détection et analyse

* Surveiller les accès aux partages de fichiers contenant des données financières et des dossiers clients (volumétrie, horaires, comptes de service).
* Détecter les archivages massifs et les transferts sortants vers des services cloud ou de partage de fichiers.
* Analyser les journaux d'authentification pour identifier des accès atypiques et des élévations de privilèges.
* Corréler les publications du site de fuite Atlas avec les alertes internes.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes compromis et révoquer les sessions et jetons actifs.
* Réinitialiser les mots de passe à privilèges et activer le MFA sur tous les accès distants.
* Bloquer l'URL onion et les infrastructures associées au groupe Atlas au niveau proxy/DNS.
* Préserver les preuves et documenter la chronologie de l'incident.

#### Phase 4 — Activités post-incident

* Évaluer l'impact sur les données d'assurés (identité, dates de naissance, historiques de sinistres, coordonnées bancaires) et sur les opérations M&A en cours.
* Notifier les autorités, les clients et les partenaires conformément aux obligations légales et contractuelles.
* Renforcer la segmentation, la gestion des identités à privilèges et la protection des deal rooms.
* Mettre à jour le plan de continuité et la stratégie de sauvegarde/restauration.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les TTP d'Atlas : accès distant exposé, vol d'identifiants, mouvement latéral, exfiltration puis publication.
* Rechercher des persistances (tâches planifiées, services, comptes créés) sur les serveurs de fichiers et les postes.
* Analyser 90 jours de journaux proxy/DNS pour identifier des balises C2 ou des dépôts de données.
* Vérifier l'exposition externe des portails et des interfaces d'administration.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxp://el662ez353zjlys34q4bexmqmflu2j67cpucwh523ghap6am6jwfdxad[.]onion/` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Extorsion financière par publication de victimes sur le site de fuite |
| **T1567** | Exfiltration de données volumineuses (états financiers, dossiers clients, deal rooms) |
| **T1486** | Chiffrement des données pour impact |

---

### Sources

* [https://www.ransomlook.io//group/atlas](https://www.ransomlook.io//group/atlas)


---

<div id=""></div>

## 黑客借供应商的证书进入三星芯片部门云系统，员工联系方式遭泄露

### Résumé

Selon l'article publié par fasheng.ing le 28 décembre 2026, des attaquants ont utilisé le certificat d'un fournisseur pour accéder au système cloud de la division semi-conducteurs de Samsung, entraînant la fuite des coordonnées d'employés. La source ne précise ni l'identité de l'attaquant, ni le volume exact des données exposées, ni la date précise de l'incident.

---

### Analyse opérationnelle

L'abus d'un certificat fournisseur illustre le risque lié aux relations de confiance dans la chaîne d'approvisionnement : un accès tiers légitime peut devenir un vecteur d'intrusion sans exploitation de vulnérabilité. Les équipes SOC doivent surveiller les authentifications par certificat (origine géographique, plage horaire, volume), les exports de répertoires d'employés et les modifications de rôles cloud. Les mesures immédiates incluent la révocation du certificat compromis, la suspension des accès fournisseurs concernés, la préservation des journaux d'audit cloud et le renforcement du moindre privilège pour les tiers.

---

### Implications stratégiques

Le secteur des semi-conducteurs est un enjeu de souveraineté technologique et une cible de choix pour l'espionnage économique et les acteurs étatiques. La compromission d'un accès fournisseur dans un environnement cloud critique révèle la fragilité des modèles de confiance étendus et la nécessité d'une gouvernance stricte des accès tiers. Au-delà de la fuite de contacts, l'événement pose la question de la protection des secrets industriels et de la résilience de la chaîne d'approvisionnement, avec des conséquences réglementaires et géopolitiques pour les acteurs mondiaux du secteur.

---

### Recommandations

* Révoquer le certificat fournisseur compromis et faire tourner l'ensemble des secrets associés.
* Auditer les accès accordés aux fournisseurs et appliquer strictement le moindre privilège.
* Renforcer la surveillance des authentifications par certificat et des exports de données RH.
* Informer les employés concernés et évaluer les risques d'ingénierie sociale.
* Intégrer des exigences de sécurité et de notification d'incident dans les contrats fournisseurs.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les certificats et identités de fournisseurs ayant accès aux environnements cloud et aux systèmes de la division semi-conducteurs.
* Mettre en place une gestion centralisée des secrets et certificats avec rotation et révocation rapides.
* Définir les exigences de sécurité contractuelles imposées aux fournisseurs (MFA, journalisation, notification d'incident).
* Préparer les procédures de notification interne, réglementaire et aux autorités compétentes.

#### Phase 2 — Détection et analyse

* Surveiller les authentifications par certificat et détecter les usages depuis des adresses IP, géographies ou plages horaires inhabituelles.
* Analyser les journaux cloud pour identifier des accès à des répertoires d'employés et des exports de contacts.
* Détecter les créations de comptes, l'attribution de rôles et les modifications de politiques d'accès.
* Corréler les alertes de fuite de données avec les journaux d'accès fournisseurs.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer immédiatement le certificat compromis et tous les secrets associés au fournisseur.
* Suspendre les comptes et sessions liés à l'accès fournisseur et restreindre les permissions accordées.
* Isoler les systèmes concernés et préserver les journaux d'accès et d'audit.
* Bloquer les adresses IP et domaines identifiés comme sources des accès malveillants.

#### Phase 4 — Activités post-incident

* Évaluer le périmètre des données employés exposées (contacts, identifiants internes) et informer les personnes concernées.
* Notifier les autorités compétentes et les partenaires conformément aux obligations légales.
* Renforcer la gouvernance des accès tiers : moindre privilège, rotation des certificats, MFA obligatoire.
* Mettre à jour le plan de réponse à incident et les exigences de sécurité de la chaîne d'approvisionnement.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les usages du certificat fournisseur sur les 90 derniers jours et identifier les accès hors périmètre contractuel.
* Chasser les persistances créées dans l'environnement cloud (comptes, rôles, clés d'API, applications enregistrées).
* Analyser les journaux d'export et de téléchargement de répertoires d'employés.
* Vérifier l'exposition des interfaces d'administration cloud et l'application effective du moindre privilège.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1199** | Accès via une relation de confiance (certificat d'un fournisseur tiers) |
| **T1078** | Utilisation d'identifiants ou de certificats valides pour accéder au cloud |
| **T1567** | Exfiltration de données (contacts des employés) vers l'extérieur |

---

### Sources

* [https://fasheng.ing/post/1427802](https://fasheng.ing/post/1427802)


---

<div id="mistral-vibe-api"></div>

## Mistral 称 Vibe 沙箱遭未授权访问，源代码和 API 密钥可能外泄

### Résumé

Selon le titre relayé par la source, Mistral indique que son environnement sandbox « Vibe » a fait l'objet d'un accès non autorisé et que du code source ainsi que des clés API pourraient avoir fuité. Le corps de l'article n'est pas disponible dans le flux fourni : aucun détail n'est publié sur le vecteur d'entrée, le périmètre exact des données concernées, le nombre de clients touchés ou la chronologie de la détection et de la remédiation.

---

### Analyse opérationnelle

L'exposition potentielle de clés API impose une rotation immédiate et exhaustive des secrets liés aux environnements de développement et d'exécution de code, avec vérification des privilèges associés (accès aux modèles, aux dépôts, aux services cloud sous-jacents). Les équipes SOC doivent rechercher des signaux d'usage frauduleux des clés (appels depuis des IP ou ASN inhabituels, pics de consommation, erreurs d'authentification en rafale) et des accès en lecture massifs aux dépôts de code. La compromission d'un sandbox d'exécution de code constitue une surface d'attaque critique : une évasion d'isolation peut mener à l'exécution de code arbitraire, à la collecte de secrets d'environnement et à un mouvement latéral vers les services internes de l'éditeur ou des clients. La priorité est la préservation des journaux, l'inventaire des secrets exposés et la vérification de l'intégrité du code source.

---

### Implications stratégiques

Cet incident illustre le risque de concentration lié aux plateformes d'IA et d'agents de développement, désormais au cœur de la chaîne de valeur logicielle : une compromission unique peut exposer simultanément la propriété intellectuelle (code source) et les moyens d'accès (clés API) de multiples organisations. Pour les directions générales et RSSI, l'enjeu est double : la confiance accordée aux fournisseurs d'IA (évaluation tierce, clauses de notification, droit d'audit) et la conformité réglementaire (NIS2, Cyber Resilience Act, RGPD) qui exige une traçabilité des accès et une notification rapide. La tendance de fond est la nécessité d'une gouvernance des secrets et d'une isolation stricte des environnements d'exécution de code dans les usages IA, avant que ces incidents ne deviennent un facteur de différenciation concurrentielle.

---

### Recommandations

* Faire tourner immédiatement toutes les clés API et secrets ayant transité par l'environnement Vibe, en commençant par les privilèges les plus élevés
* Auditer les journaux d'accès au sandbox et les journaux d'usage des clés API sur la période d'exposition présumée
* Vérifier l'intégrité des dépôts de code (commits inattendus, branches créées, webhooks ajoutés)
* Restreindre les sorties réseau des environnements d'exécution de code et activer une journalisation exhaustive
* Exiger du fournisseur une notification formelle, un rapport d'incident et une confirmation écrite du périmètre des données consultées

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier toutes les clés API et secrets liés aux environnements Vibe/sandbox et cartographier leur périmètre de privilèges
* Mettre en place une gestion centralisée des secrets (coffre-fort, rotation automatique) et interdire les secrets en clair dans les dépôts
* Définir une procédure de révocation d'urgence des clés API et de gel des environnements d'exécution de code
* Vérifier la journalisation des accès au sandbox (authentification, exécution de code, téléchargements) et sa rétention

#### Phase 2 — Détection et analyse

* Rechercher dans les journaux d'accès au sandbox les authentifications et exécutions anormales (IP inconnues, horaires hors bureau, volumes inhabituels)
* Surveiller l'usage des clés API : pics d'appels, consommation de facturation anormale, appels depuis des ASN ou pays non habituels
* Détecter les accès en lecture massifs aux dépôts de code et les clones/téléchargements d'archives inhabituels
* Mettre en corrélation les alertes de la plateforme avec les journaux d'identité (SSO, MFA) pour identifier les comptes compromis

#### Phase 3 — Confinement, éradication et récupération

* Révoquer et faire tourner l'ensemble des clés API potentiellement exposées, en priorité celles à privilèges élevés
* Suspendre les sessions actives et forcer la réauthentification des comptes liés aux environnements touchés
* Isoler les environnements d'exécution compromis et bloquer les sorties réseau non nécessaires (egress filtering)
* Préserver les journaux et images des environnements avant remédiation à des fins d'investigation

#### Phase 4 — Activités post-incident

* Réaliser une revue post-incident : vecteur d'entrée, durée d'exposition, données et secrets réellement consultés
* Notifier les clients et autorités compétentes selon les obligations contractuelles et réglementaires (RGPD, NIS2)
* Renforcer l'isolation multi-tenant du sandbox et les contrôles d'accès aux espaces clients
* Mettre à jour les procédures de gestion des secrets et intégrer la rotation systématique après tout incident

#### Phase 5 — Threat Hunting (proactif)

* Chasser l'utilisation des anciennes clés API après rotation (tentatives d'appels rejetés, indicateurs de rejeu)
* Rechercher des artefacts de code malveillant ou de backdoor introduits dans les dépôts via l'accès compromis
* Analyser les accès sortants des environnements sandbox vers des services de stockage ou de transfert externes
* Traquer les comptes créés ou modifiés de façon persistante dans les environnements clients

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploitation d'une application exposée (sandbox Vibe) pour obtenir un accès non autorisé |
| **T1552** | Accès à des identifiants non sécurisés : exfiltration potentielle de clés API |
| **T1213** | Collecte de données dans les dépôts d'information : code source des projets hébergés |

---

### Sources

* [https://fasheng.ing/post/1427567](https://fasheng.ing/post/1427567)


---

<div id="bank-of-cyprus-confirme-une-cyberattaque-suspectee-et-suspend-ses-services-en-ligne"></div>

## Bank of Cyprus confirme une cyberattaque suspectée et suspend ses services en ligne

### Résumé

Bank of Cyprus, première banque commerciale de Chypre, a confirmé le 27 décembre 2026 un incident de sécurité informatique après la détection d'une activité suspecte possiblement liée à une cyberattaque. Les équipes de sécurité internes sont intervenues immédiatement et ont contenu l'incident. Les premières investigations n'ont pas révélé de preuve de vol de données personnelles ni de transactions financières non autorisées. Par précaution, la banque a mis hors ligne plusieurs plateformes de banque en ligne et d'assurance : Web Banking, l'application Joey, l'application myGenikes, l'application myEurolife et le portail client web myEurolife. L'application principale de banque mobile reste opérationnelle, de même que les paiements par carte (cartes bancaires standard et cartes Joey). La nature de l'attaque et le nombre de personnes affectées n'ont pas été divulgués. La banque indique que les services suspendus ne seront rétablis qu'après achèvement des vérifications de sécurité, et que ce processus peut prendre du temps.

---

### Analyse opérationnelle

La suspension simultanée de plusieurs portails (banque en ligne, applications d'assurance et de santé) indique une réponse de confinement à large spectre, cohérente avec une compromission touchant une infrastructure partagée ou un fournisseur commun plutôt qu'un service isolé. Pour les équipes SOC, la priorité est double : technique (chasse aux accès persistants, revue des journaux d'authentification et des accès privilégiés, vérification de l'intégrité des systèmes avant réactivation) et défensive (surveillance des campagnes de vishing et de phishing usurpant la banque pendant la fenêtre de perturbation, où les clients sont désorientés et les canaux officiels dégradés). L'absence de preuve de vol de données à ce stade ne constitue pas une conclusion : le périmètre reste à établir. Les équipes doivent également vérifier l'absence de réutilisation des identifiants clients sur d'autres services et surveiller les transactions anormales sur les canaux maintenus ouverts.

---

### Implications stratégiques

En tant que plus grand établissement bancaire de Chypre, la banque constitue une cible de choix et un point de défaillance systémique pour l'économie locale. L'incident souligne la dépendance des services financiers aux portails numériques et la nécessité d'une continuité d'activité testée, notamment pour les canaux critiques maintenus en fonctionnement. Sur le plan réglementaire, l'événement s'inscrit dans le cadre DORA et NIS2, qui imposent des délais de notification et une gestion du risque lié aux tiers. La communication de crise et la transparence sur la chronologie seront déterminantes pour préserver la confiance des clients et limiter le risque de réputation, dans un contexte où les attaques contre les institutions financières européennes se multiplient.

---

### Recommandations

* Ne pas conclure à l'absence de compromission avant la fin des investigations : maintenir une surveillance renforcée des comptes clients
* Diffuser une communication officielle claire sur les canaux légitimes et alerter les clients contre le vishing et le phishing exploitant l'incident
* Vérifier l'intégrité des systèmes et l'absence de persistance avant la réactivation de chaque portail
* Auditer les accès tiers et les fournisseurs partagés entre les services suspendus
* Préparer les notifications réglementaires (DORA, NIS2, autorité de protection des données) selon l'évolution du périmètre

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir un plan de continuité pour la banque en ligne avec procédures de bascule vers canaux de secours (agences, téléphone, application mobile)
* Cartographier les dépendances entre portails (web banking, applications Joey, myGenikes, myEurolife) et les systèmes d'authentification
* Préparer des modèles de communication client et des canaux officiels vérifiables pour éviter l'usurpation pendant l'incident
* Tester régulièrement les procédures de mise hors ligne contrôlée des services exposés

#### Phase 2 — Détection et analyse

* Surveiller les anomalies d'authentification, les pics d'erreurs applicatives et les comportements anormaux sur les portails bancaires
* Détecter les tentatives d'exploitation de vulnérabilités sur les services web exposés (WAF, EDR, journaux reverse proxy)
* Surveiller les indicateurs de compromission des comptes clients (connexions impossibles, changements d'identifiants)
* Mettre en place une veille sur les campagnes de phishing et de vishing usurpant la banque pendant la période de perturbation

#### Phase 3 — Confinement, éradication et récupération

* Mettre hors ligne de manière préventive les services douteux tout en préservant les canaux critiques (paiement par carte, application mobile principale)
* Révoquer les sessions et identifiants potentiellement compromis, renforcer l'authentification sur les portails réactivés
* Isoler les systèmes concernés du réseau et bloquer les accès sortants suspects
* Conserver les journaux et captures forensiques avant toute remise en service

#### Phase 4 — Activités post-incident

* Confirmer ou infirmer le vol de données personnelles et l'existence de transactions frauduleuses, puis notifier les autorités et les clients si nécessaire
* Réaliser un retour d'expérience sur la durée de suspension et l'efficacité des canaux de secours
* Renforcer les contrôles d'accès, la segmentation et la supervision des portails réactivés
* Communiquer de manière transparente sur la chronologie et les mesures prises afin de préserver la confiance

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des accès persistants (comptes créés, clés SSH, tâches planifiées, webshells) sur les systèmes exposés
* Analyser les journaux d'accès web pour identifier des tentatives d'exploitation antérieures à la détection
* Traquer l'utilisation d'identifiants clients sur des infrastructures tierces (credential stuffing, revente sur le dark web)
* Corréler les indicateurs avec les campagnes ciblant le secteur bancaire chypriote et méditerranéen

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Compromission initiale suspectée via un service exposé sur Internet (hypothèse, vecteur non divulgué) |
| **T1562.001** | Dégradation ou désactivation de services en ligne dans le cadre de la réponse à incident (mesure défensive) |

---

### Sources

* [https://beyondmachines.net/event_details/bank-of-cyprus-confirms-suspected-cyberattack-and-suspends-online-services-7-z-h-2-1/gD2P6Ple2L](https://beyondmachines.net/event_details/bank-of-cyprus-confirms-suspected-cyberattack-and-suspends-online-services-7-z-h-2-1/gD2P6Ple2L)
* [https://infosec.exchange/@beyondmachines1/117865477966952771](https://infosec.exchange/@beyondmachines1/117865477966952771)


---

<div id="erie-insurance-cyberattack"></div>

## Erie Insurance Cyberattack

### Résumé

Un post de forum (faible fiabilité, non confirmé par l'entreprise) rapporte qu'Erie Insurance, important assureur américain, aurait subi une cyberattaque ayant rendu son site web indisponible pendant environ une semaine. Selon l'auteur, les clients souhaitant payer doivent appeler, avec des attentes de plus d'une heure, tandis que le serveur vocal interactif les renvoie continuellement vers le site hors service. Le fil ne comporte qu'un seul commentaire, qui conteste le lien de causalité avancé par l'auteur entre l'incident et une priorisation du profit. Aucune information sur la nature de l'attaque ni sur la réponse de l'entreprise n'est disponible dans la source.

---

### Analyse opérationnelle

Une indisponibilité prolongée (environ une semaine) d'un portail client d'assurance est un indicateur fort d'un incident grave, compatible avec un rançongiciel, une attaque destructive ou une compromission nécessitant une reconstruction. La source étant un post social non corroboré, les équipes doivent traiter l'information comme un signal à vérifier plutôt que comme un fait établi : consulter les canaux officiels de l'assureur, les notifications réglementaires et les avis des autorités. Sur le plan défensif, la fenêtre de perturbation crée un terrain favorable au phishing et à l'usurpation de l'assureur (faux portails de paiement, faux support client). Les équipes doivent surveiller l'apparition de domaines et de campagnes imitant la marque, et anticiper une hausse des fraudes à l'assurance et des tentatives de détournement de paiements.

---

### Implications stratégiques

Le secteur de l'assurance est particulièrement exposé : il concentre des données de santé, financières et d'identité, et dépend fortement de portails numériques pour la relation client. Une interruption prolongée affecte directement la perception de fiabilité de l'assureur et peut déclencher des obligations de notification (lois étatiques de notification de violation, réglementations sectorielles). L'événement s'inscrit dans une tendance plus large de ciblage des assureurs par des acteurs cherchant à maximiser la pression opérationnelle et réputationnelle. Pour les dirigeants, l'enjeu est de renforcer la résilience des services clients critiques et de préparer des plans de continuité incluant la cohérence des canaux automatisés.

---

### Recommandations

* Vérifier l'information auprès des canaux officiels de l'assureur avant toute communication interne
* Surveiller l'enregistrement de domaines imitant la marque et les campagnes de phishing exploitant l'indisponibilité du site
* Alerter les équipes métier sur les risques de fraude au paiement et d'usurpation du support client
* Si l'organisation est cliente ou partenaire de l'assureur, évaluer les dépendances et les données partagées
* Documenter l'incident comme signal de veille et suivre les éventuelles confirmations officielles

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Disposer de canaux de paiement et de service de secours documentés (téléphone, agences, courrier) en cas d'indisponibilité prolongée du portail web
* Prévoir un plan de communication client et un message de statut de service mis à jour régulièrement
* Cartographier les dépendances du portail web (CDN, hébergeur, fournisseurs d'authentification) et les procédures de bascule
* Tester la cohérence des serveurs vocaux interactifs avec l'état réel des services en ligne

#### Phase 2 — Détection et analyse

* Surveiller la disponibilité et l'intégrité du portail web (sondes externes, certificats, contenus)
* Détecter les signaux de compromission associés (modifications de fichiers, comptes anormaux, accès privilégiés)
* Surveiller les réseaux sociaux et forums pour détecter les revendications d'attaquant et les signalements clients
* Corréler les alertes de l'infrastructure avec les indicateurs de rançongiciels ou d'attaques destructives

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes affectés et couper les accès distants non indispensables
* Basculer les opérations clients vers des canaux de secours fonctionnels et corriger les renvois automatisés erronés
* Préserver les journaux et les preuves avant toute reconstruction
* Évaluer la nécessité d'une notification réglementaire et d'une communication publique

#### Phase 4 — Activités post-incident

* Reconstruire les systèmes à partir de sauvegardes saines et vérifier l'absence de persistance
* Réaliser un retour d'expérience sur la durée d'indisponibilité et l'expérience client dégradée
* Renforcer la supervision de la disponibilité et les tests de restauration
* Communiquer publiquement sur les causes et les mesures correctives

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des indicateurs de rançongiciel ou d'exfiltration dans les journaux et la télémétrie EDR
* Traquer les accès initiaux probables (VPN, portails exposés, phishing ciblé) sur la période précédant l'incident
* Surveiller le dark web pour la mise en vente de données de l'assureur
* Vérifier l'absence de mouvement latéral vers les systèmes de gestion des sinistres et de paiement

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1499** | Dégradation ou interruption de service (site web indisponible environ une semaine) — hypothèse non confirmée |

---

### Sources

* [https://welley.social/g/hndigest/@ask/posts/pt_01mayypk01emfvzmzf3b37rsx1](https://welley.social/g/hndigest/@ask/posts/pt_01mayypk01emfvzmzf3b37rsx1)


---

<div id=""></div>

## 新西兰警方情报系统圣诞夜遭入侵，部分信息可能被取走

### Résumé

Selon le titre relayé par la source, le système d'information et de renseignement de la police néo-zélandaise a été compromis dans la nuit de Noël (24 décembre 2026) et une partie des informations qu'il contient pourrait avoir été soustraite. Le corps de l'article n'est pas disponible dans le flux fourni : aucun détail n'est publié sur le vecteur d'intrusion, le périmètre des données concernées, l'identification d'un éventuel acteur ou les mesures prises par les autorités.

---

### Analyse opérationnelle

La compromission d'un système de renseignement policier est un incident à impact opérationnel immédiat : les données concernées peuvent inclure des dossiers d'enquête, des identités d'informateurs, des cibles de surveillance et des méthodes d'investigation. Le risque dépasse la cybersécurité et touche à la sécurité physique des agents et des sources. Les équipes doivent prioriser l'évaluation du périmètre, la révocation des accès et la rotation des secrets, la recherche d'accès persistants et la revue des comptes à privilèges. La fenêtre des fêtes de fin d'année, période de réduction des effectifs et de supervision allégée, est classiquement exploitée par les attaquants : les journaux doivent être analysés sur une période élargie précédant la détection.

---

### Implications stratégiques

Cet incident affecte la confiance du public dans les institutions et la capacité de l'État à protéger les données sensibles liées à la sécurité nationale. Il pose la question de la coopération internationale en matière de renseignement (partage d'informations avec les partenaires) et du risque de compromission d'opérations en cours. Pour les décideurs, l'enjeu est de renforcer la résilience des systèmes gouvernementaux sensibles, d'accélérer la détection des intrusions et de préparer des plans de crise incluant la protection des personnes exposées. La tendance de fond est la montée du ciblage des institutions publiques et des forces de l'ordre par des acteurs étatiques ou criminels.

---

### Recommandations

* Évaluer en priorité le périmètre des données potentiellement exfiltrées et l'exposition des informateurs et agents
* Révoquer les accès, faire tourner les secrets et forcer la réauthentification sur les systèmes de renseignement
* Analyser les journaux sur une période élargie incluant les jours fériés et les périodes de faible supervision
* Renforcer la segmentation entre systèmes d'enquête et réseaux administratifs
* Coordonner la communication avec les autorités gouvernementales et les partenaires internationaux concernés

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Segmenter les systèmes de renseignement des réseaux administratifs et appliquer le principe du moindre privilège
* Mettre en place une authentification multifacteur résistante au phishing sur tous les accès aux systèmes d'enquête
* Assurer une journalisation centralisée et inviolable des accès aux dossiers sensibles
* Préparer une procédure de crise spécifique incluant la protection physique des agents et des informateurs en cas de fuite

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases d'enquête (volumes de requêtes, comptes inhabituels, horaires atypiques)
* Détecter les mouvements latéraux et les élévations de privilèges dans les systèmes internes
* Surveiller les indicateurs d'exfiltration (transferts massifs, connexions sortantes vers des services de stockage externes)
* Corréler avec les alertes de compromission d'identifiants et les tentatives d'accès depuis l'étranger

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les sessions et identifiants compromis, forcer la réinitialisation des comptes à privilèges
* Isoler les systèmes touchés et bloquer les accès sortants non nécessaires
* Préserver les preuves et journaux avant toute remédiation
* Évaluer l'impact sur les opérations en cours et la sécurité des personnes sources

#### Phase 4 — Activités post-incident

* Établir le périmètre exact des informations consultées ou exfiltrées et informer les autorités compétentes
* Renforcer la segmentation, la supervision et les contrôles d'accès aux systèmes de renseignement
* Réviser les procédures de protection des informateurs et des agents exposés
* Réaliser un audit de sécurité indépendant des systèmes concernés

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des accès persistants (comptes dormants, tâches planifiées, accès VPN, clés API)
* Analyser les journaux d'accès aux dossiers sensibles sur une période étendue avant la détection
* Surveiller le dark web et les canaux de fuite pour la mise en vente de données policières
* Traquer les indicateurs associés aux acteurs ciblant les institutions gouvernementales

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Accès initial probable via un système exposé (hypothèse, vecteur non divulgué) |
| **T1213** | Collecte de données dans les systèmes d'information sensibles (renseignement) |
| **T1078** | Utilisation possible de comptes valides pour l'accès aux systèmes internes |

---

### Sources

* [https://fasheng.ing/post/1427348](https://fasheng.ing/post/1427348)


---

<div id="des-sites-educatifs-belges-hors-ligne-apres-un-incident-de-cybersecurite"></div>

## Des sites éducatifs belges hors ligne après un incident de cybersécurité

### Résumé

La Fédération Wallonie-Bruxelles a déclaré que les paiements de salaires des enseignants et des fonctionnaires étaient sûrs après un incident de cybersécurité détecté la veille (27 décembre 2026). Cinq sites web, dont deux utilisés par les enseignants pour les informations scolaires et les supports de cours, étaient encore inaccessibles lors d'une vérification effectuée lundi matin par Hacked.com. L'article ne précise pas la nature de l'incident, ni le vecteur d'attaque, ni l'éventuelle exfiltration de données.

---

### Analyse opérationnelle

L'indisponibilité simultanée de cinq sites institutionnels, incluant des services utilisés par les enseignants, indique une compromission touchant une infrastructure mutualisée ou un hébergement commun. Pour les équipes IT et SOC, la priorité est de vérifier l'intégrité des systèmes de paie et de ressources humaines, souvent liés aux mêmes annuaires et infrastructures d'authentification, avant toute reprise complète. Il convient de rechercher des webshells, des comptes créés ou modifiés, des accès prestataires anormaux et des tentatives d'exploitation de CMS ou d'applications exposées. La période des fêtes, avec des effectifs réduits, favorise les intrusions non détectées : l'analyse des journaux doit couvrir une période élargie.

---

### Implications stratégiques

Les entités publiques régionales, et en particulier les administrations de l'éducation, constituent des cibles à fort effet de levier : l'impact touche directement les usagers (enseignants, élèves, parents) et la continuité du service public. L'incident s'inscrit dans le cadre NIS2, qui impose aux entités publiques des obligations de gestion des risques, de notification et de continuité. Pour les décideurs, l'enjeu est de renforcer la résilience des infrastructures numériques mutualisées, la sécurité de la chaîne d'approvisionnement (hébergeurs, prestataires) et la capacité de communication de crise, afin de préserver la confiance des citoyens et la continuité des services essentiels.

---

### Recommandations

* Vérifier l'intégrité des systèmes de paie et de RH avant toute reprise complète des services
* Rechercher les accès persistants et les comptes non autorisés sur les serveurs web et les annuaires
* Auditer les accès des prestataires et des hébergeurs impliqués dans les sites indisponibles
* Appliquer les correctifs sur les CMS et applications exposées et renforcer la supervision
* Préparer les notifications réglementaires au titre de NIS2 et informer les usagers via des canaux officiels

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les sites et services numériques de l'entité publique et identifier les dépendances critiques (RH, paie, scolarité)
* Mettre en place une authentification multifacteur sur les comptes administratifs et les accès des prestataires
* Prévoir des sauvegardes hors ligne testées et un plan de continuité pour la paie et les services aux citoyens
* Préparer des modèles de communication publique en cas d'indisponibilité de services

#### Phase 2 — Détection et analyse

* Surveiller la disponibilité et l'intégrité des sites institutionnels (sondes externes, certificats, contenus)
* Détecter les signaux de compromission sur les serveurs web (webshells, fichiers modifiés, comptes créés)
* Surveiller les journaux d'authentification et les accès distants des prestataires
* Corréler avec les alertes de vulnérabilités exploitées sur les CMS et applications exposées

#### Phase 3 — Confinement, éradication et récupération

* Isoler les serveurs compromis et couper les accès non indispensables
* Suspendre les services affectés et basculer vers des canaux alternatifs d'information
* Révoquer les identifiants potentiellement compromis et renforcer les contrôles d'accès
* Préserver les journaux et preuves avant toute remédiation

#### Phase 4 — Activités post-incident

* Vérifier l'intégrité des systèmes de paie et de ressources humaines avant reprise complète
* Reconstruire les services à partir de sources saines et appliquer les correctifs nécessaires
* Notifier les autorités compétentes et informer les usagers de manière transparente
* Réaliser un retour d'expérience sur la continuité des services éducatifs

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des accès persistants et des comptes non autorisés sur les serveurs web et les systèmes internes
* Analyser les journaux d'accès web pour identifier des tentatives d'exploitation antérieures
* Traquer les indicateurs de compromission associés aux attaques contre les collectivités publiques
* Surveiller le dark web pour la mise en vente de données administratives ou personnelles

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Compromission initiale probable via un service exposé (hypothèse, vecteur non divulgué) |
| **T1499** | Indisponibilité de services en ligne (cinq sites inaccessibles) |

---

### Sources

* [https://hacked.com/news/federation-wallonie-bruxelles-it-services-disrupted/](https://hacked.com/news/federation-wallonie-bruxelles-it-services-disrupted/)
* [https://infosec.exchange/@AAKL/117864845177335153](https://infosec.exchange/@AAKL/117864845177335153)


---

<div id="dataiku-cloud-confirme-une-intrusion-chez-ses-clients"></div>

## Dataiku Cloud confirme une intrusion chez ses clients

### Résumé

Dataiku a officialisé le 24 décembre 2026 une cyberattaque visant son service d'analyse de données et d'intelligence artificielle Dataiku Cloud. L'intrusion, détectée le 18 décembre 2026, a permis à un tiers de pénétrer dans les environnements informatiques de certains clients et de consulter une partie des informations qui y étaient enregistrées. L'éditeur indique avoir neutralisé l'accès frauduleux, suspendu les connexions aux environnements compromis et appliqué un correctif dès la découverte. Les organisations identifiées comme victimes ont été contactées individuellement à partir du 19 décembre. La communication publique, publiée en japonais le 24 décembre, précise que les catégories d'informations concernées et le nombre d'enregistrements varient selon les clients, et renvoie les personnes potentiellement touchées vers les communications de leurs propres fournisseurs de services. Six jours après les faits, la nature exacte des informations consultées, leur volume et les intentions de l'attaquant restent non divulgués.

---

### Analyse opérationnelle

Dataiku Cloud héberge des environnements de travail où les clients regroupent jeux de données, pipelines d'analyse et projets d'IA : la compromission d'un espace peut donc exposer des données stratégiques, des modèles et des secrets techniques. Pour les clients de la plateforme, la priorité est l'analyse des journaux d'accès (connexions, requêtes, exports) sur la période du 18 décembre et au-delà, la rotation des clés d'API et identifiants d'accès aux environnements, et la vérification des contrôles d'isolation entre espaces clients. Il convient également de rechercher des modifications de projets, de règles de partage ou de modèles, ainsi que des transferts de données vers des services externes. La chaîne de responsabilité étant indirecte (un consommateur peut être affecté sans connaître Dataiku), les équipes doivent cartographier les sous-traitants et les données confiées à des tiers pour évaluer leur propre exposition.

---

### Implications stratégiques

Cet incident illustre le risque de concentration et de dépendance aux fournisseurs SaaS de données et d'IA : une faille unique chez un éditeur peut exposer simultanément les données de multiples organisations, sans que celles-ci en soient immédiatement informées. Sur le plan réglementaire, la notification en cascade (RGPD art. 33/34, NIS2) et la répartition des responsabilités contractuelles entre l'éditeur et ses clients deviennent des enjeux majeurs. Pour les décideurs, l'enjeu est de renforcer la gouvernance des risques tiers, d'exiger des garanties d'isolation et de journalisation, et d'intégrer la souveraineté et la localisation des données dans les critères de sélection des plateformes d'IA.

---

### Recommandations

* Analyser les journaux d'accès aux environnements Dataiku Cloud sur la période du 18 décembre 2026 et au-delà
* Faire tourner les clés d'API, jetons et identifiants d'accès aux espaces de travail concernés
* Vérifier l'intégrité des projets, modèles et règles de partage, et rechercher des exports anormaux
* Cartographier les données sensibles confiées à des tiers et évaluer l'obligation de notification RGPD
* Exiger du fournisseur un rapport d'incident détaillé et des garanties renforcées d'isolation multi-tenant

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les données et secrets hébergés sur les plateformes tierces d'analyse et d'IA, et classifier leur sensibilité
* Exiger des fournisseurs une journalisation des accès exportable et des clauses de notification d'incident
* Mettre en place une gestion centralisée des identifiants et des clés d'API utilisés dans les environnements cloud
* Préparer une procédure d'évaluation d'impact sur la vie privée (AIPD) et de notification RGPD en cas de fuite

#### Phase 2 — Détection et analyse

* Analyser les journaux d'accès aux environnements Dataiku Cloud (connexions, requêtes, exports) sur la période d'exposition
* Rechercher des accès inhabituels (IP, pays, horaires, comptes de service) et des téléchargements massifs de jeux de données
* Surveiller les signaux d'exfiltration vers des services externes et les modifications de projets ou de modèles
* Corréler avec les notifications du fournisseur et les communications clients

#### Phase 3 — Confinement, éradication et récupération

* Faire tourner les clés d'API, jetons et identifiants d'accès aux environnements concernés
* Révoquer les sessions actives et restreindre temporairement les accès externes aux espaces de travail
* Isoler les projets sensibles et vérifier les contrôles d'isolation multi-tenant
* Préserver les journaux et éléments de preuve fournis par le fournisseur

#### Phase 4 — Activités post-incident

* Déterminer les catégories et volumes de données consultées, et évaluer l'obligation de notification (RGPD art. 33/34)
* Informer les clients et partenaires concernés selon la chaîne de responsabilité
* Renforcer les contrôles contractuels et techniques sur les données confiées à des tiers
* Réaliser un retour d'expérience sur la détection et la coordination avec le fournisseur

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des accès persistants (comptes créés, clés API ajoutées, règles de partage modifiées) dans les environnements clients
* Analyser les requêtes et exports anormaux sur une période étendue avant la détection
* Surveiller le dark web pour la mise en vente de jeux de données issus de la plateforme
* Traquer les indicateurs associés aux acteurs ciblant les plateformes SaaS de données et d'IA

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploitation d'une faille de la plateforme Dataiku Cloud pour accéder aux environnements clients |
| **T1213** | Consultation de données hébergées dans les espaces de travail des clients |
| **T1078** | Accès possible via des identifiants ou des sessions légitimes dans les environnements compromis |

---

### Sources

* [https://www.datasecuritybreach.fr/dataiku-cloud-confirme-une-intrusion-chez-ses-clients/](https://www.datasecuritybreach.fr/dataiku-cloud-confirme-une-intrusion-chez-ses-clients/)
