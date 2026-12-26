# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [Lazarus utilise une version réécrite de BLINDINGCAN pour voler les clés des navigateurs, selon Gen](#lazarus-utilise-une-version-reecrite-de-blindingcan-pour-voler-les-cles-des-navigateurs-selon-gen)
  * [SentinelOne Singularity Operations Center - Gestion des agents, rapports et la page de paramètres qui fait en réalité cinquante pages](#sentinelone-singularity-operations-center-gestion-des-agents-rapports-et-la-page-de-parametres-qui-fait-en-realite-cinquante-pages)
  * [Correctif de sécurité pour Mise Browser v1.16.0 et v1.16.1](#correctif-de-securite-pour-mise-browser-v1160-et-v1161)
  * [Sasha à l'appareil. Dix jours. Un arbre. Zéro privilège d'administrateur (officiellement).](#sasha-a-lappareil-dix-jours-un-arbre-zero-privilege-dadministrateur-officiellement)
  * [Les invités en lecture seule peuvent faire planter ou détourner votre serveur Grafana](#les-invites-en-lecture-seule-peuvent-faire-planter-ou-detourner-votre-serveur-grafana)
  * [Des agents ARTEX se sont fait passer pour un colonel de l'armée de l'air afin de s'auto-enregistrer sur une plateforme du DoD](#des-agents-artex-se-sont-fait-passer-pour-un-colonel-de-larmee-de-lair-afin-de-sauto-enregistrer-sur-une-plateforme-du-dod)
  * [Du Russian Business Network aux empires modernes de la cybercriminalité](#du-russian-business-network-aux-empires-modernes-de-la-cybercriminalite)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

La journée est dominée par 31 vulnérabilités et 26 violations de données, soit un volume opérationnel élevé qui doit orienter la priorisation CTI vers l’exposition externe et la détection des compromissions. Les 4 acteurs de menace identifiés restent limités en nombre mais servent surtout à contextualiser les vulnérabilités et fuites observées, plutôt qu’à définir seuls la priorité. Les 2 éléments réglementaires doivent être suivis pour leur impact sur la notification et la conformité, sans dominer l’analyse tactique. L’absence de contenu géopolitique (0) ne signifie pas une baisse du risque : elle réduit seulement la visibilité sur les motivations étatiques et les campagnes d’influence. Les 7 articles constituent un socle de veille qualitatif à recouper avec les volumes de vulnérabilités et de fuites pour éviter une lecture purement quantitative. Priorité du jour : cartographier les vulnérabilités exploitables, vérifier les indicateurs de fuite et renforcer la chasse sur les accès valides et les expositions critiques.

---

<div id="syntheses"></div>

# SYNTHÈSES

<div id="synthese-des-acteurs-malveillants"></div>

## Synthèse des acteurs malveillants

| Nom de l'acteur | Secteur(s) ciblé(s) | Mode opératoire | TTP MITRE ATT&CK | Source(s) |
|---|---|---|---|---|
| **ShinyHunters** | chaîne d'approvisionnement, services cloud, secteurs non précisés | Vishing et ingénierie sociale auprès des helpdesks, ajout de méthodes d'authentification (T1098), abus de comptes (T1078), accès et exfiltration de données (T1530). | T1566.004, T1098, T1078, T1530 | [https://theperimetersite.com/report/646](https://theperimetersite.com/report/646) |
| **The Gentlemen** | agroalimentaire, nutrition infantile, technologie | Chiffrement (T1486), accès et collecte de données (T1213, T1074), exfiltration (T1567) et extorsion (T1657). | T1486, T1567, T1657, T1213, T1074 | [https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e](https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e)<br>[https://defcon.social/@darkeye/117849306237931265](https://defcon.social/@darkeye/117849306237931265)<br>[https://www.yazoul.net/intel/claim/2026-12-25-nutricia-mmp-ransomware-claim-by-thegentlemen-dec-2026/?utm_source=mastodon&utm_medium=social](https://www.yazoul.net/intel/claim/2026-12-25-nutricia-mmp-ransomware-claim-by-thegentlemen-dec-2026/?utm_source=mastodon&utm_medium=social) |
| **n0n** | mobilité, transport | Abus d'identifiants (T1078), exfiltration (T1567) et extorsion (T1657). | T1657, T1567, T1078 | [https://www.yazoul.net/intel/claim/2026-12-24-lyft-ransomware-claim-by-n0n-december-2026/?utm_source=mastodon&utm_medium=social](https://www.yazoul.net/intel/claim/2026-12-24-lyft-ransomware-claim-by-n0n-december-2026/?utm_source=mastodon&utm_medium=social) |
| **Lazarus Group** | secteur public, défense, finance, technologie | Backdoor BLINDINGCAN, keylogger, vol d'identifiants navigateur, persistance via services Windows et détournement de DLL. | T1555.003, T1056.001, T1543.003, T1556, T1574.001 | [https://itsalreadywhen.com/wire/2026/12/25/2245-lazarus-uses-rewritten-blindingcan-to-steal-browser-keys-gen/?utm_source=mastodon&utm_medium=social&utm_campaign=wire](https://itsalreadywhen.com/wire/2026/12/25/2245-lazarus-uses-rewritten-blindingcan-to-steal-browser-keys-gen/?utm_source=mastodon&utm_medium=social&utm_campaign=wire) |

---

<div id="synthese-geopolitique"></div>

## Synthèse géopolitique

_Aucun événement géopolitique._

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

| Titre | Auteur/Organisme | Date | Juridiction | Référence | Description | Source(s) |
|---|---|---|---|---|---|---|
| Techmeme 261225/p13 (a261225p13) — NBC News / Reuters / Bloomberg / Noahpinion | Congrès des États-Unis (Chambre et Sénat, vote unanime) et Président Donald Trump (signature annoncée du bill sur les contrôles à l'exportation de puces) ; ministère chinois du Commerce (menaces de « contre-mesures résolues ») | 2026-12-25 | États-Unis — portée extraterritoriale via les chaînes d'approvisionnement semi-conducteurs ; réaction officielle de la Chine | Techmeme 261225/p13 (a261225p13) — NBC News / Reuters / Bloomberg / Noahpinion | Le Congrès américain a adopté à l'unanimité un nouveau paquet de mesures de contrôle des exportations restreignant l'accès de la Chine aux puces et aux équipements de fabrication de semi-conducteurs. Donald Trump a déclaré qu'il signerait le texte sans opposer de veto, tout en reconnaissant qu'il « peut causer beaucoup de problèmes ». Pékin a immédiatement annoncé des « contre-mesures résolues » en cas de signature. L'objectif affiché est de ralentir la montée en puissance industrielle et militaire chinoise (avance technologique, calcul haute performance, IA, applications duales), avec un effet secondaire géopolitique potentiel sur le risque d'invasion de Taïwan. Pour la CTI, ce dossier dépasse la seule dimension commerciale : il redessine la surface d'attaque et de dépendance des acteurs occidentaux. Trois dynamiques sont à surveiller : (1) la riposte chinoise, qui peut prendre la forme de restrictions sur les terres rares et minéraux critiques, de pressions réglementaires sur les entreprises américaines présentes en Chine, ou d'actions cyber ciblant la propriété intellectuelle et les secrets industriels des fondeurs et équipementiers ; (2) l'intensification de l'espionnage économique et des campagnes APT contre les chaînes d'approvisionnement semi-conducteurs (EDA, lithographie, packaging avancé) ; (3) l'explosion de la charge de conformité pour les entreprises européennes et asiatiques intégrant des composants ou équipements soumis à licence, avec un risque de « dé-couplage » partiel et de contournement par des circuits gris (transbordement, sociétés écrans, réexportation). Le levier est à double tranchant : la dépendance mondiale aux chaînes semi-conducteurs expose aussi les États-Unis et leurs alliés à des ruptures d'approvisionnement et à des représailles économiques. Les sources agrégées (NBC News, Reuters, Bloomberg, AFP, WSJ, NYT, Politico, Noahpinion) convergent sur l'imminence de la signature ; les détails techniques du périmètre (nomenclature ECCN, seuils de performance, entités listées) restent à confirmer dans les textes officiels (BIS/Federal Register). | [https://www.techmeme.com/261225/p13#a261225p13](https://www.techmeme.com/261225/p13#a261225p13)<br>[https://mastobot.ping.moi/@Bobe_bot/117849431338862948](https://mastobot.ping.moi/@Bobe_bot/117849431338862948) |
| BlueTeamJobs — Requisition #2063, Information Assurance & Compliance Specialist I, Agile Defense (Maximus) | Agile Defense (entité fusionnée dans Maximus depuis novembre 2026) pour le compte de l'United States Army Reserve Command (USARC) | 2026-12-25 | États-Unis — Fort Bragg (Caroline du Nord), sites USAR en visite (10–25 % de déplacements), habilitation Secret requise | BlueTeamJobs — Requisition #2063, Information Assurance & Compliance Specialist I, Agile Defense (Maximus) | Il s'agit d'une offre d'emploi et non d'un texte réglementaire, mais elle constitue un indicateur utile de la demande de conformité dans le secteur de la défense américaine. Le poste (Information Assurance & Compliance Specialist I, 55–60 k$ par an, niveau débutant, Sec+ obligatoire, habilitation Secret active requise dès le départ) vise à maintenir l'Autorité d'opérer (ATO) de plusieurs systèmes d'information de l'USARC. Les missions décrites couvrent le cycle RMF/A&A, la production de rapports de conformité et d'évaluation des risques, les inspections CCRI, les Site Assistance Visits (SAV), les audits mensuels de service et l'usage d'outils standards du DoD : eMASS, XACTA, ACAS, ESS (Trellix, Tychon), DISA STIGs, Active Directory, ainsi que la connaissance des processus DR, COOP, IRP et BCP. Deux signaux méritent l'attention du CTI : (1) la consolidation du marché, Agile Defense ayant rejoint Maximus en novembre 2026, ce qui modifie la surface fournisseur et les chaînes d'approvisionnement logicielles de la défense ; (2) l'exposition OSINT de la pile technologique et des référentiels employés (NIST, RMF, STIG, eMASS), information directement exploitable pour profiler l'environnement cible et adapter des campagnes de spear-phishing ou de leurre de recrutement. Le salaire modeste pour une habilitation Secret et une certification Sec+ suggère une pression sur les ressources GRC et un recours accru à des profils juniors, facteur de risque opérationnel (erreurs de configuration, dérive documentaire des ATO). | [https://blueteamjobs.com/job/information-assurance-and-compliance-specialist-i-agile-defense-eav1hg/](https://blueteamjobs.com/job/information-assurance-and-compliance-specialist-i-agile-defense-eav1hg/)<br>[https://infosec.exchange/@blueteamjobs/117848989277097152](https://infosec.exchange/@blueteamjobs/117848989277097152) |

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Santé** | NHG Health (National Healthcare Group) / Synapxe – Singapour | Données personnelles de patients et résidents gérées dans le CRM : identité, coordonnées et informations d'interaction administrative. Les dossiers médicaux (systèmes cliniques) ne seraient pas concernés. Aucune exfiltration confirmée à ce stade. | 1100000 | [https://www.bleepingcomputer.com/news/security/singapore-healthcare-data-breach-impacts-11-million-people/](https://www.bleepingcomputer.com/news/security/singapore-healthcare-data-breach-impacts-11-million-people/)<br>[https://securityaffairs.com/206378/data-breach/singapore-healthcare-breach-attackers-accessed-data-of-1-1-million-people.html](https://securityaffairs.com/206378/data-breach/singapore-healthcare-breach-attackers-accessed-data-of-1-1-million-people.html) |
| **Restauration rapide – retail / programme de fidélité** | KFC Japan (Kentucky Fried Chicken Japan) | Numéros de membre, noms, numéros de téléphone, dates de naissance, adresses e-mail, numéros de carte prépayée KFC et PIN associés, identifiants de liaison à d'autres services (Ponta, V-members) ; données employés potentiellement concernées (périmètre en cours d'évaluation). | 17450000 | [https://www.bleepingcomputer.com/news/security/kfc-japan-warns-of-data-breach-affecting-up-to-1745-million-customers/](https://www.bleepingcomputer.com/news/security/kfc-japan-warns-of-data-breach-affecting-up-to-1745-million-customers/)<br>[https://www.heise.de/news/Datenklau-bei-KFC-Japan-Moeglicherweise-bis-zu-17-45-Millionen-Kunden-betroffen-11571775.html?wt_mc=rss.red.ho.ho.atom.beitrag.beitrag](https://www.heise.de/news/Datenklau-bei-KFC-Japan-Moeglicherweise-bis-zu-17-45-Millionen-Kunden-betroffen-11571775.html?wt_mc=rss.red.ho.ho.atom.beitrag.beitrag)<br>[https://toot.cat/@Suran/117848023995214023](https://toot.cat/@Suran/117848023995214023) |
| **Services financiers / Paiement électronique** | Nexi (groupe de paiements italien) | Données de transaction et détails de cartes de paiement ; code de sécurité (CVV) compromis dans un nombre limité de cas ; coordonnées de contact dans un nombre encore plus restreint de cas. Volume total non divulgué. | Inconnu | [https://securityaffairs.com/206405/data-breach/nexi-confirms-data-breach-involving-payment-card-details-and-some-cvvs.html](https://securityaffairs.com/206405/data-breach/nexi-confirms-data-breach-involving-payment-card-details-and-some-cvvs.html) |
| **Logiciel / Open Source – chaîne d'approvisionnement logicielle** | Eclipse Adoptium (projet Eclipse Temurin) | Secrets CI/CD : clé de signature du marketplace Adoptium, identifiants Artifactory, Docker Hub et Jenkins, jetons Slack et Codecov, jetons de trois comptes bots. Aucun fichier de release Temurin modifié identifié ; aucune donnée personnelle concernée. | Inconnu | [https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html](https://thehackernews.com/2026/12/leaked-adoptium-key-used-to-sign.html) |
| **Multi-secteurs / Fournisseurs de services gérés et intégrateurs** | ShinyHunters – campagne d'ingénierie sociale sur les helpdesks (dont Dicker Data et 53 organisations partenaires) | Comptes et identités d'entreprise (mots de passe réinitialisés, méthodes MFA réinscrites), accès aux locataires Microsoft 365 en cascade via un fournisseur de services ; volumes et périmètre exact non confirmés par les victimes. | Inconnu | [https://theperimetersite.com/report/646](https://theperimetersite.com/report/646) |
| **Agroalimentaire / Nutrition infantile** | Nutricia MMP (Danone Multi Nutrition) | Aucune donnée confirmée. Le groupe allègue une exfiltration depuis nutricia-mmp[.]com sans volume, liste de fichiers ni échantillon. Les éléments publiés semblent issus de sources ouvertes. | Inconnu | [https://www.yazoul.net/intel/claim/2026-12-25-nutricia-mmp-ransomware-claim-by-thegentlemen-dec-2026/?utm_source=mastodon&utm_medium=social](https://www.yazoul.net/intel/claim/2026-12-25-nutricia-mmp-ransomware-claim-by-thegentlemen-dec-2026/?utm_source=mastodon&utm_medium=social) |
| **Santé – hôpital universitaire / prestataire de paiement par carte** | Seoul National University Hospital (SNUH) / Korea Payment Network (KPN) – prestataire de paiement par carte | Numéros de patients ; numéros de carte bancaire masqués et chiffrés des patients ayant effectué un paiement entre janvier et mars 2026 et en août 2026. | Inconnu | [https://databreaches.net/2026/12/25/seoul-national-university-hospital-payment-agency-hacked-some-patient-information-leaked/](https://databreaches.net/2026/12/25/seoul-national-university-hospital-payment-agency-hacked-some-patient-information-leaked/) |
| **Secteur public – douanes / administration frontalière** | Korea Customs Service (KCS) – système de déclaration douanière en ligne | Noms, dates de naissance, numéros de passeport partiels (3 premiers chiffres, 6 masqués), enregistrements de déclaration douanière, nombre de membres de la famille accompagnants, statut de membre d'équipage. | 860000 | [https://databreaches.net/2026/12/25/south-korea-says-cyberattack-may-have-exposed-data-of-860000-travelers/](https://databreaches.net/2026/12/25/south-korea-says-cyberattack-may-have-exposed-data-of-860000-travelers/) |
| **Technologie – semi-conducteurs** | Intel (revendiqué par le groupe The Gentlemen) | Revendiqué : documents PDF, présentations PPTX, fichiers CAO, courriels et documents bureautiques. Aucune confirmation officielle du périmètre, du volume ou de la provenance. | Inconnu | [https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e](https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e)<br>[https://defcon.social/@darkeye/117849306237931265](https://defcon.social/@darkeye/117849306237931265) |
| **Santé – groupe hospitalier privé (Émirats arabes unis)** | Medcare (groupe hospitalier privé, Dubaï et Sharjah, Émirats arabes unis) | Revendiqué : noms, e-mails, numéros de mobile, médecins et hôpitaux (418 746 rendez-vous) ; 118 353 formulaires patients dont 16 143 avec Emirates ID, date de naissance et informations d'assurance ; 398 727 soumissions de formulaires web. | 418746 | [https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e](https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e)<br>[https://defcon.social/@darkeye/117849306237931265](https://defcon.social/@darkeye/117849306237931265) |
| **Énergie – coopérative électrique (infrastructure critique)** | Escambia River Electric Cooperative (EREC), Jay, Floride | Revendiqué : numéros de compteur avec coordonnées, informations sur les feeders et poteaux, documents d'identité, données de carte de paiement, numéros de sécurité sociale ; environ 33 Go répartis en huit dossiers. | 13700 | [https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e](https://blog.haveibeenransom.com/post/intel-medcare-erec-pending-to-leaked-dfc88694c58e)<br>[https://defcon.social/@darkeye/117849306237931265](https://defcon.social/@darkeye/117849306237931265) |
| **Multi-secteurs – retail, télécoms, finance, voyage, e-commerce** | Multiples (Woolworths, Bell, Sainsbury's, DoorDash, Yotpo, Caixa, Booking.com, Payco) | Selon les incidents cités : noms, dates de naissance, téléphones, e-mails, adresses physiques, numéros de carte de fidélité, adresses IP, historiques de commande, documents d'identité et images de vérification, numéros d'enregistrement de résidents. | Inconnu | [https://signaljam.me/episode-11-lessons-learned-from-cyberattacks/](https://signaljam.me/episode-11-lessons-learned-from-cyberattacks/)<br>[https://mstdn.social/@signaljam/117848482634117432](https://mstdn.social/@signaljam/117848482634117432) |
| **Services financiers / logiciel – facturation électronique et comptabilité automatisée** | Basware (Finlande) – facturation électronique et comptabilité automatisée | Données fournisseurs (contacts professionnels, références commerciales), données de factures (montants, échéances, références de commande), données de comptes utilisateurs. | Inconnu | [https://beyondmachines.net/event_details/attackers-reportedly-breach-basware-systems-exposing-customer-accounting-data-u-s-h-6-9/gD2P6Ple2L](https://beyondmachines.net/event_details/attackers-reportedly-breach-basware-systems-exposing-customer-accounting-data-u-s-h-6-9/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117848021344764524](https://infosec.exchange/@beyondmachines1/117848021344764524) |
| **Électronique grand public / retail en ligne (Japon, États-Unis, Royaume-Uni)** | Casio (via Yotpo, fournisseur d'avis clients et de marketing) | Noms, adresses e-mail et numéros de téléphone des clients des boutiques en ligne Casio (Japon, États-Unis, Royaume-Uni, dont le site G-Shock UK) ; jusqu'à 1 350 867 enregistrements. | 1350867 | [https://beyondmachines.net/event_details/casio-confirms-data-breach-involving-review-provider-yotpo-o-c-x-8-8/gD2P6Ple2L](https://beyondmachines.net/event_details/casio-confirms-data-breach-involving-review-provider-yotpo-o-c-x-8-8/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117847784015602770](https://infosec.exchange/@beyondmachines1/117847784015602770) |
| **Secteur public — services gouvernementaux et paiement en ligne des contraventions ; contexte connexe : secteur touristique (stations de ski)** | Nexity (France) | 2,7 millions d'enregistrements d'amendes : identité des automobilistes, références de contravention, immatriculations, montants et numéros de cartes bancaires partiels. Volet e-Liberty : données personnelles de skieurs (identité, coordonnées, données de réservation) issues des systèmes du prestataire. | 2700000 | [https://welley.social/g/hndigest/@best/posts/pt_01mapvf80tegyryhbhsg5ywktb](https://welley.social/g/hndigest/@best/posts/pt_01mapvf80tegyryhbhsg5ywktb)<br>[https://infonewscyber.fr/info/les-contamines-montjoie-les-donnees-des-skieurs-menacees-par-une-cyber-32ba51222ff6d45f](https://infonewscyber.fr/info/les-contamines-montjoie-les-donnees-des-skieurs-menacees-par-une-cyber-32ba51222ff6d45f)<br>[https://infonewscyber.fr/info/nexity-les-donnees-des-acheteurs-de-logements-derobees-lors-dune-cyber-b52086bd3e9ba1a4](https://infonewscyber.fr/info/nexity-les-donnees-des-acheteurs-de-logements-derobees-lors-dune-cyber-b52086bd3e9ba1a4)<br>[https://infosec.exchange/@infonewscyber/117848584819357005](https://infosec.exchange/@infonewscyber/117848584819357005) |
| **Mobilité / VTC — services numériques grand public (États-Unis)** | Lyft, Inc. (via un prestataire tiers d'analytique de données) | Revendiqué (non vérifié) : métriques d'usage trimestrielles, lignes de plans de comptes et espaces de travail, correspondances d'identités sur le domaine e-mail de l'entreprise, historiques de requêtes et résultats de plateforme datant de 2019. | 3836 | [https://www.yazoul.net/intel/claim/2026-12-24-lyft-ransomware-claim-by-n0n-december-2026/?utm_source=mastodon&utm_medium=social](https://www.yazoul.net/intel/claim/2026-12-24-lyft-ransomware-claim-by-n0n-december-2026/?utm_source=mastodon&utm_medium=social) |
| **Santé — conformité HIPAA et protection des données de santé (États-Unis)** | HHS Office for Civil Rights — portail de notification des violations HIPAA (statistiques agrégées) | Aucune nouvelle donnée compromise dans cette édition. Données agrégées : 747 violations et ~113,4 millions d'individus affectés en 2026 ; 8 203 violations et 1 134 316 772 individus depuis 2009 ; 690 enquêtes en cours. | 113400000 | [https://ocrstats.com](https://ocrstats.com) |
| **Agroalimentaire / boissons — logistique et ressources humaines (Japon)** | Suntory Holdings (Japon) et 37 sociétés du groupe, partenaires logistiques et ayants droit des salariés | Confirmé : nom, société et numéro de téléphone d'environ 3 000 chauffeurs de partenaires logistiques. Potentiellement exposé : nom, code employé, adresse, téléphone et date de naissance d'environ 31 000 salariés de 37 entités (état septembre 2021) ; nom et date de naissance (et adresse pour certains) d'environ 102 000 membres de familles ; pour environ 900 salariés de Dynac : nom, adresse, téléphone et présences d'août 2022 ; pour 8 d'entre eux : date de naissance et coordonnées bancaires de salaire. Aucune donnée client mentionnée. | 136908 | [https://japancyberwatch.com/articles/suntory-shipping-system-cyberattack-employee-family-data-2026](https://japancyberwatch.com/articles/suntory-shipping-system-cyberattack-employee-family-data-2026) |
| **Santé — imagerie médicale et radiologie (États-Unis)** | RAYUS Radiology (États-Unis) — autres victimes revendiquées : Nordstrom, Vizient et 4 autres organisations | Revendiqué (non vérifié) : 24 Go de fichiers incluant images de scanners, listes de lésions de patients avec noms, numéros de téléphone et adresses e-mail, et données financières de facturation par patient. | Inconnu | [https://defcon.social/@darkeye/117849544671882105](https://defcon.social/@darkeye/117849544671882105) |
| **Santé publique — groupe hospitalier et agence technologique (Singapour)** | NHG Health (Singapour) et l'agence technologique Synapxe | Numéros d'identité nationaux (NRIC), noms, coordonnées, âges et codes administratifs de maladies chroniques d'environ 1 100 000 personnes. Dossiers médicaux, données de cartes bancaires et informations bancaires non accédés (réseaux séparés). | 1100000 | [https://beyondmachines.net/event_details/nhg-health-reports-data-breach-affecting-1-1-million-people-z-9-i-u-7/gD2P6Ple2L](https://beyondmachines.net/event_details/nhg-health-reports-data-breach-affecting-1-1-million-people-z-9-i-u-7/gD2P6Ple2L) |
| **Commerce de détail, grande distribution et sport (Royaume-Uni)** | Au moins 22 marques britanniques (dont Boots, Sainsbury's, Liverpool FC) via des fournisseurs partagés | Non détaillé dans la source : données clients (identifiants, coordonnées, historiques de commande) selon les marques concernées, via des fournisseurs partagés. | Inconnu | [https://therecord.media/british-brands-report-wave-of-christmas-breaches](https://therecord.media/british-brands-report-wave-of-christmas-breaches) |
| **Administration publique / collectivités territoriales — gestion du stationnement sur voirie** | DiviaMobilités (Dijon) et Ville de Lyon — prestataires de gestion du stationnement | Données personnelles d'automobilistes titulaires de droits de stationnement : adresses e-mail confirmées à Lyon ; identité, coordonnées et données de compte de stationnement probables à Dijon. Volume et périmètre exact non communiqués à ce stade. | Inconnu | [https://infonewscyber.fr/info/dijon-diviamobilites-confirme-le-vol-de-donnees-personnelles-des-autom-88951a33624b6b1e](https://infonewscyber.fr/info/dijon-diviamobilites-confirme-le-vol-de-donnees-personnelles-des-autom-88951a33624b6b1e)<br>[https://infosec.exchange/@infonewscyber/117848309138078550](https://infosec.exchange/@infonewscyber/117848309138078550)<br>[https://infonewscyber.fr/info/ville-de-lyon-cyberattaque-chez-le-prestataire-du-stationnement-e4f35c5dbb5f7b48](https://infonewscyber.fr/info/ville-de-lyon-cyberattaque-chez-le-prestataire-du-stationnement-e4f35c5dbb5f7b48)<br>[https://infosec.exchange/@infonewscyber/117848171331831923](https://infosec.exchange/@infonewscyber/117848171331831923)<br>`hxxps://infonewscyber[.]fr/info/dijon-diviamobilites-confirme-le-vol-de-donnees-personnelles-des-autom-88951a33624b6b1e`<br>`hxxps://infonewscyber[.]fr/info/ville-de-lyon-cyberattaque-chez-le-prestataire-du-stationnement-e4f35c5dbb5f7b48` |
| **Santé — groupe hospitalier et cliniques (Singapour)** | NHG Health (groupe de santé, Singapour) | Données personnelles de 1,1 million de personnes : noms, identifiants, coordonnées probables, données cliniques possiblement concernées. Durée d'accès, vecteur initial et volume exact exfiltré non communiqués. | 1100000 | [https://theperimetersite.com/report/645](https://theperimetersite.com/report/645)<br>[https://infosec.exchange/@theperimetersite/117848143880972251](https://infosec.exchange/@theperimetersite/117848143880972251)<br>`hxxps://theperimetersite[.]com/report/645` |
| **Secteur public — recouvrement d'amendes et paiement en ligne (ANTAI / DGFiP, France)** | ANTAI / Amendes.gouv.fr (via un prestataire de paiement en ligne) — DGFiP, France | Références d'amendes (2 731 067 distinctes), montants des amendes, historique et statut de paiement, références de transaction, détails d'avis de contravention, type de carte bancaire, date d'expiration, numéros de carte bancaire partiellement masqués (aucun PAN complet identifié dans les champs inspectés), données de notification. Période couverte : 15/03/2005 au 19/12/2026. | 2731067 | [https://hol.org/blog/france-antai-amendes-fine-payment-suspended](https://hol.org/blog/france-antai-amendes-fine-payment-suspended)<br>[https://pouet.chapril.org/@dallo/117848143223874005](https://pouet.chapril.org/@dallo/117848143223874005) |
| **Commerce de détail — grande distribution / club-entrepôt (Taïwan)** | Costco Wholesale Taiwan, Inc. (Taïwan) | Numéros d'identification nationaux, noms, adresses postales, numéros de téléphone, adresses électroniques, numéros de carte de fidélité. Mots de passe et numéros complets de carte de crédit non exposés. | 870 | [https://beyondmachines.net/event_details/costco-wholesale-taiwan-reports-data-breach-affecting-870-members-a-f-3-v-k/gD2P6Ple2L](https://beyondmachines.net/event_details/costco-wholesale-taiwan-reports-data-breach-affecting-870-members-a-f-3-v-k/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117848729155006557](https://infosec.exchange/@beyondmachines1/117848729155006557) |
| **Transport aérien – compagnie aérienne (Pays-Bas)** | KLM (via un fournisseur du système de commande d'uniformes – Aravel) | Noms, adresses, postes, historiques de commande et tailles de vêtements des employés de KLM. | Inconnu | [https://welley.social/g/hndigest/@best/posts/pt_01maqhsyrcexxrwn1cv22fb82b](https://welley.social/g/hndigest/@best/posts/pt_01maqhsyrcexxrwn1cv22fb82b) |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-157153** | 8.8 | N/A | FALSE | Plugin WordPress LeadConnector (versions antérieures à 4.0.10) | Cross-Site Request Forgery (CSRF) — CWE-352 | Modification non autorisée de la configuration du plugin et des contenus associés, avec un risque de compromission du site WordPress, de dégradation du service ou de détournement des fonctionnalités de lead generation. L'exploitation nécessite l'interaction d'un utilisateur disposant de privilèges élevés. | Theoretical | Mettre à jour LeadConnector vers la version 4.0.10 ou supérieure. En attendant, désactiver le plugin si la mise à jour est impossible, imposer des jetons anti-CSRF sur toutes les requêtes modifiant l'état, valider les en-têtes Origin et Referer, et restreindre l'accès à l'interface d'administration (liste blanche IP, MFA). | [https://cvefeed.io/vuln/detail/CVE-2026-157153](https://cvefeed.io/vuln/detail/CVE-2026-157153)<br>[https://patchstack.com/database/wordpress/plugin/leadconnector/vulnerability/wordpress-leadconnector-plugin-4-0-10-cross-site-request-forgery-csrf-vulnerability?_s_id=cve](https://patchstack.com/database/wordpress/plugin/leadconnector/vulnerability/wordpress-leadconnector-plugin-4-0-10-cross-site-request-forgery-csrf-vulnerability?_s_id=cve) |
| **CVE-2026-152531** | 8.8 | N/A | FALSE | Plugin WordPress Noptin (newsletter-optin-box), versions antérieures à 4.5.2 | Cross-Site Request Forgery (CSRF) — CWE-352 | Altération de la configuration du plugin et des données de la newsletter, avec risque de détournement des formulaires d'inscription, de pollution des listes d'abonnés ou de compromission plus large du site WordPress. | Theoretical | Mettre à jour Noptin vers la version 4.5.2 ou supérieure. À défaut, désactiver le plugin, imposer des jetons anti-CSRF, valider les en-têtes Origin/Referer et restreindre l'accès à l'administration (MFA, filtrage IP). | [https://cvefeed.io/vuln/detail/CVE-2026-152531](https://cvefeed.io/vuln/detail/CVE-2026-152531)<br>[https://patchstack.com/database/wordpress/plugin/newsletter-optin-box/vulnerability/wordpress-noptin-plugin-4-5-2-cross-site-request-forgery-csrf-vulnerability?_s_id=cve](https://patchstack.com/database/wordpress/plugin/newsletter-optin-box/vulnerability/wordpress-noptin-plugin-4-5-2-cross-site-request-forgery-csrf-vulnerability?_s_id=cve) |
| **CVE-2026-152469** | 8.8 | N/A | FALSE | Abandoned Cart Lite for WooCommerce (plugin WordPress) versions antérieures à 7.0.1 | Cross-Site Request Forgery (CSRF) — CWE-352 | Un attaquant distant peut, par ingénierie sociale, faire exécuter des actions arbitraires dans le contexte d'un administrateur ou d'un utilisateur authentifié du back-office WordPress : modification de la configuration du plugin, altération ou suppression des données de panier abandonné, voire manipulation des campagnes de relance. L'impact sur la confidentialité, l'intégrité et la disponibilité est évalué comme élevé par le CNA. | Theoretical | Mettre à jour le plugin vers la version 7.0.1 ou supérieure. En attendant, restreindre l'accès au back-office (filtrage IP, MFA), activer une protection CSRF/nonce au niveau du WAF, surveiller les journaux d'administration et sensibiliser les utilisateurs à ne pas cliquer sur des liens non sollicités depuis une session authentifiée. | [https://cvefeed.io/vuln/detail/CVE-2026-152469](https://cvefeed.io/vuln/detail/CVE-2026-152469)<br>[https://patchstack.com/database/wordpress/plugin/woocommerce-abandoned-cart/vulnerability/wordpress-abandoned-cart-lite-for-woocommerce-plugin-7-0-1-cross-site-request-forgery-csrf-vulnerability?_s_id=cve](https://patchstack.com/database/wordpress/plugin/woocommerce-abandoned-cart/vulnerability/wordpress-abandoned-cart-lite-for-woocommerce-plugin-7-0-1-cross-site-request-forgery-csrf-vulnerability?_s_id=cve)<br>[https://nvd.nist.gov/vuln/detail/CVE-2026-152469](https://nvd.nist.gov/vuln/detail/CVE-2026-152469) |
| **CVE-2026-150905** | 8.8 | N/A | FALSE | Plugin WordPress Thim Elementor Kit, versions antérieures à 1.5.2 | Cross-Site Request Forgery (CSRF) — CWE-352 | Altération de la configuration du plugin et des contenus Elementor, avec risque de défiguration du site, d'injection de contenu malveillant ou de compromission plus large du site WordPress. | Theoretical | Mettre à jour Thim Elementor Kit vers la version 1.5.2 ou supérieure. À défaut, désactiver le plugin, vérifier l'activation de la protection CSRF, imposer des jetons anti-CSRF et valider les en-têtes Origin/Referer. | [https://cvefeed.io/vuln/detail/CVE-2026-150905](https://cvefeed.io/vuln/detail/CVE-2026-150905)<br>[https://patchstack.com/database/wordpress/plugin/thim-elementor-kit/vulnerability/wordpress-thim-elementor-kit-plugin-1-5-2-cross-site-request-forgery-csrf-vulnerability?_s_id=cve](https://patchstack.com/database/wordpress/plugin/thim-elementor-kit/vulnerability/wordpress-thim-elementor-kit-plugin-1-5-2-cross-site-request-forgery-csrf-vulnerability?_s_id=cve) |
| **CVE-2026-159714** | 8.8 | N/A | FALSE | JetBrains Hub, versions antérieures à 2026.3.2121 | Élévation de privilèges par contournement d'autorisation (CWE-639) | Un utilisateur authentifié disposant de faibles privilèges peut obtenir des droits administratifs dans JetBrains Hub, accéder à des projets sensibles, modifier des configurations ou créer des comptes persistants. | Theoretical | Mettre à jour JetBrains Hub vers la version 2026.3.2121 ou supérieure, vérifier la configuration de synchronisation des groupes, restreindre la capacité de création de groupes dans Google Workspace et appliquer le principe du moindre privilège. | [https://cvefeed.io/vuln/detail/CVE-2026-159714](https://cvefeed.io/vuln/detail/CVE-2026-159714)<br>[https://www.jetbrains.com/privacy-security/issues-fixed/](https://www.jetbrains.com/privacy-security/issues-fixed/) |
| **CVE-2026-159702** | 8.8 | N/A | FALSE | TastyIgniter ti-ext-user 4.0.0 avant 4.4.3 et core 4.0.0 avant 4.6.5 | Élévation de privilèges par assignation de masse (CWE-915) | Un compte staff à faibles privilèges peut s'octroyer les droits de super utilisateur, accéder à l'ensemble des fonctions d'administration, modifier les données de l'application et créer de la persistance. | Theoretical | Mettre à jour ti-ext-user vers 4.4.3 ou supérieure et le core vers 4.6.5 ou supérieure. Vérifier les listes blanches de champs assignables, restreindre les permissions staff et surveiller les changements de rôle. | [https://cvefeed.io/vuln/detail/CVE-2026-159702](https://cvefeed.io/vuln/detail/CVE-2026-159702)<br>[https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-c4vg-r59x-h7v3](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-c4vg-r59x-h7v3)<br>[https://www.vulncheck.com/advisories/tastyigniter-ti-ext-user-4.0.0-before-4.4.3-and-core-4.0.0-before-4.6.5-privilege-escalation-via-super-user](https://www.vulncheck.com/advisories/tastyigniter-ti-ext-user-4.0.0-before-4.4.3-and-core-4.0.0-before-4.6.5-privilege-escalation-via-super-user) |
| **CVE-2026-159701** | 8.6 | N/A | FALSE | TastyIgniter ti-ext-api 4.0.0 avant 4.6.6 | Absence d'autorisation via écritures de relations imbriquées (CWE-915) | Prise de contrôle de comptes clients, modification non autorisée de localisations et accès à des données hors périmètre, avec un risque de compromission élargie de la plateforme. | Theoretical | Mettre à jour TastyIgniter ti-ext-api vers la version 4.6.6 ou supérieure, restreindre les permissions staff, contrôler les champs assignables dans les relations imbriquées et surveiller les requêtes API anormales. | [https://cvefeed.io/vuln/detail/CVE-2026-159701](https://cvefeed.io/vuln/detail/CVE-2026-159701)<br>[https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-4p73-x4xp-r9jj](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-4p73-x4xp-r9jj)<br>[https://www.vulncheck.com/advisories/tastyigniter-ti-ext-api-4.0.0-before-4.6.6-missing-authorization-via-nested-relation-writes](https://www.vulncheck.com/advisories/tastyigniter-ti-ext-api-4.0.0-before-4.6.6-missing-authorization-via-nested-relation-writes) |
| **CVE-2026-159700** | 9.3 | N/A | FALSE | TastyIgniter Core 4.0.0 avant 4.6.5 | Cross-Site Scripting stocké (XSS) — CWE-79 | Exécution de code JavaScript dans le navigateur des administrateurs, vol de session, création de comptes super utilisateur et compromission complète de la plateforme. | Theoretical | Mettre à jour TastyIgniter Core vers la version 4.6.5 ou supérieure, assainir toutes les données fournies par les utilisateurs avant rendu HTML, appliquer une validation stricte des entrées et déployer une politique CSP robuste sur l'administration. | [https://cvefeed.io/vuln/detail/CVE-2026-159700](https://cvefeed.io/vuln/detail/CVE-2026-159700)<br>[https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-w28g-2xc8-2wgg](https://github.com/tastyigniter/TastyIgniter/security/advisories/GHSA-w28g-2xc8-2wgg)<br>[https://www.vulncheck.com/advisories/tastyigniter-core-4.0.0-before-4.6.5-stored-xss-via-admin-table-widget](https://www.vulncheck.com/advisories/tastyigniter-core-4.0.0-before-4.6.5-stored-xss-via-admin-table-widget) |
| **CVE-2026-157007** | N/A | N/A | FALSE | Autoship Cloud for WooCommerce (plugin WordPress) versions antérieures à 2.18.4 | Missing Authorization (contrôle d'accès manquant) - CWE-862 | Un attaquant pourrait consulter ou manipuler des données liées aux abonnements et commandes récurrentes de la boutique, avec un risque d'atteinte à la confidentialité des données clients et à l'intégrité des transactions commerciales. | None | Mettre à jour le plugin vers la version 2.18.4 ou supérieure. En attendant, restreindre l'accès aux endpoints du plugin, renforcer l'authentification du back-office (MFA, filtrage IP) et surveiller les journaux d'activité liés aux abonnements. | [https://nvd.nist.gov/vuln/detail/CVE-2026-152469](https://nvd.nist.gov/vuln/detail/CVE-2026-152469) |
| **CVE-2026-160025** | 8.8 | N/A | FALSE | Websoft9 versions antérieures à 2.4.7 (API de contrôle apphub) | Utilisation d'identifiants codés en dur (Hard-coded Credentials) - CWE-798 | Un attaquant peut déployer des applications arbitraires, modifier la configuration de l'hôte, créer des tâches planifiées persistantes et altérer l'exposition réseau des services, ce qui peut conduire à une compromission complète de la plateforme Websoft9 et des applications hébergées. | None | Mettre à jour Websoft9 vers la version 2.4.7 ou supérieure, supprimer la clé codée en dur de la configuration et la remplacer par un secret unique, restreindre l'accès réseau à l'API apphub et surveiller les appels authentifiés avec l'ancienne clé. | [https://cvefeed.io/vuln/detail/CVE-2026-160025](https://cvefeed.io/vuln/detail/CVE-2026-160025)<br>[https://www.vulncheck.com/advisories/websoft9-before-2.4.7-hard-coded-api-key-in-apphub-control-plane-api](https://www.vulncheck.com/advisories/websoft9-before-2.4.7-hard-coded-api-key-in-apphub-control-plane-api)<br>[https://github.com/Websoft9/websoft9/releases/tag/2.4.7](https://github.com/Websoft9/websoft9/releases/tag/2.4.7) |
| **CVE-2026-160024** | 8.8 | N/A | FALSE | Websoft9 versions antérieures à 2.4.7 (API de contrôle apphub) | Authentification manquante pour une fonction critique - CWE-306 | Un attaquant peut obtenir des accès administrateur sur les services d'orchestration et de gestion de la plateforme, exécuter des commandes sur l'hôte via le terminal websocket et contrôler le démon Docker, aboutissant à une compromission totale de l'hôte et des applications hébergées. | None | Mettre à jour Websoft9 vers la version 2.4.7 ou supérieure, restreindre l'accès réseau à l'API de contrôle, révoquer les sessions administrateur des services tiers et surveiller les appels aux routes concernées. | [https://cvefeed.io/vuln/detail/CVE-2026-160024](https://cvefeed.io/vuln/detail/CVE-2026-160024)<br>[https://www.vulncheck.com/advisories/websoft9-before-2.4.7-missing-authentication-via-apphub-api-key-skip-list](https://www.vulncheck.com/advisories/websoft9-before-2.4.7-missing-authentication-via-apphub-api-key-skip-list)<br>[https://github.com/Websoft9/websoft9/releases/tag/2.4.7](https://github.com/Websoft9/websoft9/releases/tag/2.4.7) |
| **CVE-2026-114015** | 8.1 | N/A | FALSE | iOS / iPadOS (libboringssl d'Apple) versions antérieures à 27.3.1 | Défaut de validation de certificat dans la poignée de main TLS (BoringSSL) - contournement d'identité AirDrop | Un attaquant physiquement proche peut usurper l'identité du propriétaire d'un iPhone via AirDrop et faire ouvrir automatiquement un fichier (PDF) sans aucun tap, transformant une attaque nécessitant une interaction en attaque 0-click. Selon Calif, l'ouverture du document constitue le point d'entrée d'une chaîne complète de compromission de l'appareil (lecteur PDF, évasion de sandbox, noyau). | Theoretical | Mettre à jour tous les appareils iOS/iPadOS vers la version 27.3.1 ou supérieure, qui rend l'échec de parsing d'un certificat fatal. En attendant, désactiver AirDrop ou le limiter aux contacts et éviter son usage en environnement public. Surveiller les logs unifiés à la recherche des indicateurs fournis par Calif. | [https://thehackernews.com/2026/12/researchers-exploit-ios-certificate.html](https://thehackernews.com/2026/12/researchers-exploit-ios-certificate.html)<br>[https://calif.io/research/airdrop](https://calif.io/research/airdrop) |
| **CVE-2026-112890** | 9.3 | N/A | FALSE | Veritas InfoScale License Management Service (LMS) 9 versions antérieures à 9.2.0 | Injection de commandes OS (OS Command Injection) - CWE-78 | Un attaquant distant peut exécuter des commandes arbitraires avec les privilèges du service LMS, conduisant à une compromission complète du serveur d'infrastructure, à la manipulation des licences et à un mouvement latéral vers les systèmes gérés par InfoScale. | None | Mettre à jour InfoScale License Management Service vers la version 9.2.0 ou supérieure, restreindre l'accès réseau au service LMS, surveiller les journaux d'exécution et appliquer les correctifs éditeur dès leur publication. | [https://cvefeed.io/vuln/detail/CVE-2026-112890](https://cvefeed.io/vuln/detail/CVE-2026-112890) |
| **CVE-2026-110355** | 9.2 | N/A | FALSE | Imperia CMS versions antérieures à 11.8.0 | Server-Side Template Injection (SSTI) non authentifiée - CWE-94 | Un attaquant non authentifié peut exécuter des commandes arbitraires sur le serveur hébergeant le CMS, compromettre la confidentialité et l'intégrité du site et de ses données, et utiliser le serveur comme point d'appui pour un mouvement latéral. | None | Mettre à jour Imperia CMS vers la version 11.8.0 ou supérieure, supprimer ou désactiver l'endpoint cgi-bin/site_active.pl s'il n'est pas indispensable, restreindre l'accès au back-office et surveiller les requêtes vers les endpoints CGI. | [https://cvefeed.io/vuln/detail/CVE-2026-110355](https://cvefeed.io/vuln/detail/CVE-2026-110355) |
| **CVE-2026-144715** | 8.0 | N/A | FALSE | MIT krb5 (Kerberos 5) versions antérieures à 1.22.4 (KDB) | Corruption mémoire par dépassement d'entier dans KDB - CWE-190 | Un attaquant disposant de privilèges set-key peut provoquer un crash ou une corruption mémoire du KDC ou de kadmind, entraînant un déni de service de l'authentification Kerberos pour l'ensemble du domaine, avec un impact potentiel sur la confidentialité et l'intégrité des données d'authentification. | None | Mettre à jour MIT krb5 vers la version 1.22.4 ou supérieure, éviter l'usage de set-key pour créer des entrées de base de données, supprimer les clés à long terme surdimensionnées existantes et restreindre les privilèges d'administration Kerberos. | [https://cvefeed.io/vuln/detail/CVE-2026-144715](https://cvefeed.io/vuln/detail/CVE-2026-144715)<br>[https://web.mit.edu/kerberos/krb5-1.22/krb5-1.22.4.html](https://web.mit.edu/kerberos/krb5-1.22/krb5-1.22.4.html)<br>[https://github.com/krb5/krb5/commit/ed42e81d88751c73e7ebf02d9c34a43e52f93db2](https://github.com/krb5/krb5/commit/ed42e81d88751c73e7ebf02d9c34a43e52f93db2) |
| **CVE-2026-108172** | 9.6 | N/A | FALSE | Docusnap Server 15 (versions antérieures à 15.0.528.26302) | Désérialisation de données non fiables (CWE-502) et dérivation cryptographique faible (sel statique) | Exécution de commandes arbitraires sur le serveur Docusnap avec les privilèges du service, compromission de l'inventaire de découverte (données sensibles d'infrastructure), mouvement latéral potentiel vers les clients de découverte et perte d'intégrité des sauvegardes/inventaires gérés. | Theoretical | Mettre à jour Docusnap Server vers 15.0.528.26302 ou ultérieur ; faire tourner l'ensemble des identifiants de clients de découverte ; restreindre l'accès réseau à l'API HTTPS Docusnap ; surveiller les snapshots et les processus enfants du service ; vérifier l'absence de snapshots malveillants antérieurs au patch. | [https://cvefeed.io/vuln/detail/CVE-2026-108172](https://cvefeed.io/vuln/detail/CVE-2026-108172) |
| **CVE-2026-124454** | 8.1 | N/A | FALSE | KDE Okular (versions antérieures à 26.08.2) | Use-after-free (corruption mémoire) permettant l'exécution de code JavaScript | Exécution de code arbitraire sur le poste de la victime avec ses privilèges, vol de données locales, installation de logiciels malveillants et mouvement latéral potentiel depuis le poste compromis. | Theoretical | Mettre à jour Okular vers 26.08.2 ou ultérieur ; éviter l'ouverture de PDF non fiables ; désactiver l'exécution JavaScript dans Okular si possible ; filtrer et sandboxer les pièces jointes PDF ; surveiller les crashs et processus enfants anormaux. | [https://cvefeed.io/vuln/detail/CVE-2026-124454](https://cvefeed.io/vuln/detail/CVE-2026-124454) |
| **CVE-2026-132820** | 8.2 | N/A | FALSE | strongSwan / libstrongswan (versions antérieures à 6.2.0) | Contournement d'authentification via analyse incorrecte des OID d'extensions X.509 (CWE-295) | Accès non autorisé aux tunnels VPN IPsec, usurpation d'identité d'un pair ou d'un client, accès aux réseaux internes protégés et perte de confidentialité des communications. | Theoretical | Mettre à jour strongSwan vers 6.2.0 ou ultérieur ; vérifier le correctif d'analyse des OID ; tester l'authentification après mise à jour ; révoquer les certificats suspects ; restreindre l'exposition des points de terminaison IKE. | [https://cvefeed.io/vuln/detail/CVE-2026-132820](https://cvefeed.io/vuln/detail/CVE-2026-132820) |
| **CVE-2026-160039** | 8.8 | N/A | FALSE | Extension HexaCluster pg_dbms_job 2.x pour PostgreSQL (versions antérieures à 2.2) | Élévation de privilèges par exécution de jobs sous une identité non prévue (CWE-271) | Compromission complète de l'instance PostgreSQL : lecture et modification de toutes les données, création de rôles, exécution de commandes via les primitives PostgreSQL, et pivot vers les systèmes hébergeant la base. | Theoretical | Mettre à jour pg_dbms_job vers 2.2 ou ultérieur ; appliquer les mises à jour PostgreSQL nécessaires ; restreindre la création de jobs aux rôles administrateurs ; révoquer les privilèges excessifs ; surveiller les commandes RESET ROLE dans les jobs. | [https://cvefeed.io/vuln/detail/CVE-2026-160039](https://cvefeed.io/vuln/detail/CVE-2026-160039) |
| **CVE-2026-160023** | 8.8 | N/A | FALSE | Magnitude CLI (versions antérieures à 0.1.4), service local ACN | Politique CORS permissive acceptant les origines null et file:// (CWE-942) | Exécution de commandes arbitraires sur le poste de développement, vol de code source et de secrets (clés API, tokens), installation de logiciels malveillants et compromission de la chaîne de build. | Theoretical | Mettre à jour Magnitude CLI vers 0.1.4 ou ultérieur ; restreindre l'accès au service local ACN et à l'endpoint /rpc ; limiter l'exposition de l'instance id ; ne pas laisser le service actif lors de la navigation web. | [https://cvefeed.io/vuln/detail/CVE-2026-160023](https://cvefeed.io/vuln/detail/CVE-2026-160023) |
| **CVE-2026-160021** | 8.7 | N/A | FALSE | Taskosaur (versions antérieures à 0.1.4) | Contournement d'autorisation par clé contrôlée par l'utilisateur (CWE-639) | Fuite de données métier entre locataires (descriptions, commentaires, éventuelles pièces jointes), altération de l'intégrité des tâches et perte de confiance dans le cloisonnement multi-locataire. | Theoretical | Mettre à jour Taskosaur vers 0.1.4 ou ultérieur ; restreindre les connexions Jira aux sites autorisés ; vérifier les synchronisations existantes ; révoquer les jetons Jira exposés ; surveiller les appels /jira-sync. | [https://cvefeed.io/vuln/detail/CVE-2026-160021](https://cvefeed.io/vuln/detail/CVE-2026-160021) |
| **CVE-2026-160020** | N/A | N/A | FALSE | ai-jail (versions 3.8.0 à 3.10.1) | Évasion de bac à sable par contournement de l'option --protect-git-metadata | Accès non autorisé aux métadonnées et secrets du dépôt Git de l'hôte, modification de hooks ou de configuration, compromission de la chaîne d'approvisionnement logicielle et exécution de code hors du bac à sable. | Theoretical | Mettre à jour ai-jail vers 3.10.2 ou ultérieur ; vérifier l'application effective de --protect-git-metadata ; restreindre les montages et secrets accessibles depuis le bac à sable ; contrôler l'intégrité des dépôts Git. | [https://cvefeed.io/vuln/detail/CVE-2026-160020](https://cvefeed.io/vuln/detail/CVE-2026-160020) |
| **CVE-2026-159651** | 7.0 | N/A | FALSE | anacron 2.3-46 à 2.3-53 (Debian), dont 2.3-50ubuntu1 sous Ubuntu 26.10 (Stonking) | Backdoor de la chaîne d'approvisionnement permettant l'exécution de code local en root | Exécution de code arbitraire en root sur des distributions Linux de bureau en production non-LTS, avec un mécanisme de dissimulation dans les journaux. Le backdoor s'exécute par défaut au chargement d'anacron. Le payload final étant inconnu, l'impact complet ne peut être établi. | Theoretical | Mettre à jour anacron vers 2.3-53.1 (Debian) ou 2.3-50ubuntu1.1 (Ubuntu 26.10) ou ultérieur. Vérifier l'absence de fichiers /tmp/anacron-* de 4 Ko et du hash connu. Restreindre l'accès local et l'écriture dans /tmp. Auditer les paquets critiques et les commits de mainteneurs. | [https://thehackernews.com/2026/12/google-uncovers-linux-backdoor-hidden.html](https://thehackernews.com/2026/12/google-uncovers-linux-backdoor-hidden.html) |
| **CVE-2026-142748** | N/A | N/A | FALSE | ASP.NET hébergé sur Microsoft IIS (serveurs exposés sur Internet) | Exécution de code à distance non authentifiée (RCE) | Compromission complète de serveurs IIS exposés, vol de données sensibles (bases de données, données de personnel fédéral), pivot vers des services cloud via les permissions IAM de l'instance. Risque élevé pour les cibles à forte valeur. | Active | Appliquer sans délai le correctif Microsoft du 8 décembre 2026, supprimer ou isoler les systèmes legacy exposés, restreindre l'accès Internet aux services IIS, appliquer le moindre privilège sur les rôles IAM AWS des instances web et surveiller les accès cloud anormaux. | [https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/](https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/)<br>[https://fosstodon.org/@sigint/117849437373566649](https://fosstodon.org/@sigint/117849437373566649) |
| **CVE-2026-90163** | 1.9 | N/A | FALSE | Noyau Linux — module ksmbd (serveur SMB en espace noyau) | Défaut de gestion des ressources sur chemin d'erreur (fuite d'entrées procfs et de compteurs per-CPU) | Très faible : fuite de ressources noyau (entrées procfs, compteurs per-CPU) uniquement en cas d'échec d'initialisation du module ksmbd. Pas d'impact de confidentialité ou d'intégrité démontré. | None | Mettre à jour le noyau vers une version corrigée dès que possible et redémarrer. Désactiver ksmbd s'il n'est pas utilisé. Aucune mesure d'urgence requise compte tenu de la sévérité (CVSS 1.9). | [https://www.valtersit.com/cve/CVE-2026-90163/](https://www.valtersit.com/cve/CVE-2026-90163/)<br>[https://mastodon.social/@hugovalters/117849430684898349](https://mastodon.social/@hugovalters/117849430684898349) |
| **CVE-2026-90159** | 4.7 | N/A | FALSE | Noyau Linux — sous-système BPF (hooks cgroup UNIX getname) | Incohérence de verrouillage (appel de helpers BPF nécessitant le verrou socket depuis des hooks cgroup qui ne l'acquièrent pas) | Impact limité à la disponibilité et à l'intégrité de la pile réseau pour les systèmes exécutant ces hooks BPF, dans un contexte local privilégié. Pas d'exploitation à distance ni de PoC public connu. | None | Mettre à jour le noyau vers une version corrigée et redémarrer. Limiter CAP_BPF/CAP_NET_ADMIN, détacher les programmes BPF cgroup non nécessaires et surveiller les avertissements sock_owned_by_me() dans les journaux noyau. | [https://www.valtersit.com/cve/CVE-2026-90159/](https://www.valtersit.com/cve/CVE-2026-90159/)<br>[https://mastodon.social/@hugovalters/117849037744538864](https://mastodon.social/@hugovalters/117849037744538864) |
| **** | N/A | N/A | FALSE | Sites WordPress et plugins de téléversement de fichiers (Drag and Drop Multiple File Upload for Contact Form 7, Forminator, File Manager, Ninja Forms, Elementor Pro, Hash Form, Poodle Podcast Publisher, Sneeit Framework, Bricksforge, Locate and Filter, Product Input Fields for WooCommerce, WP Event Aggregator) | Exploitation de vulnérabilités de plugins WordPress (téléversement de fichiers non restreint) et dépôt de web shell | Compromission de sites WordPress avec accès persistant via web shell, exécution de code arbitraire sur les serveurs web, vol de données (formulaires, bases de données, données clients), utilisation des sites compromis comme rebond et détournement de l'infrastructure réseau d'une université. | Active | Mettre à jour WordPress et tous les plugins vulnérables vers leurs versions corrigées ; supprimer les plugins non utilisés ou sans correctif ; désactiver l'exécution PHP dans les répertoires d'upload ; bloquer les adresses 103.69.197[.]43 et 103.69.197[.]44 ; rechercher et supprimer les web shells et fichiers .htaccess suspects ; réinitialiser les identifiants et secrets ; surveiller les connexions sortantes vers Telegram. | [https://thehackernews.com/2026/12/attacker-abuses-universitys-firewall-in.html](https://thehackernews.com/2026/12/attacker-abuses-universitys-firewall-in.html) |
| **** | 9.8 | N/A | FALSE | Adminer toutes versions jusqu'à 6.3.3 incluse (dont 5.4.2, 5.0.6 et les images Docker officielles 6.x/5.x embarquant pdo_pgsql) | Exécution de code à distance pré-authentification (contournement de la vérification d'authentification via injection d'octet NUL dans la chaîne de connexion PostgreSQL) | Exécution de code arbitraire avec le compte du serveur web (non root), mais dans l'image Docker ce compte possède le répertoire web : un attaquant peut modifier Adminer lui-même et collecter les identifiants de bases de données saisis par les administrateurs. Aucune évasion vers l'hôte Docker n'a été démontrée. Le mot de passe, même robuste, ne bloque pas l'attaque. | Theoretical | Remplacer le fichier PHP déployé par la version 6.3.4 ou ultérieure et rechercher toute copie ancienne sous un autre nom. Pour Docker, ne pas se fier au tag 'latest' (qui pointait encore sur 6.3.2) : reconstruire l'image depuis les sources corrigées. La branche 5.x reste affectée sans version corrigée publiée. Si pdo_pgsql n'est pas nécessaire, le désinstaller ; sinon restreindre les connexions sortantes, désactiver les engines OpenSSL et empêcher l'exécution dans le répertoire temporaire. Restreindre l'accès réseau à Adminer. | [https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html](https://thehackernews.com/2026/12/adminer-fixes-critical-pre-auth-rce.html) |
| **** | N/A | N/A | FALSE | wolfSSL 3.11.0 à 5.9.4 selon la faille (intégration nginx testée en 1.28.1 avec ssl_verify_client on) | Contournement de l'authentification par certificat client (mTLS) — trois failles distinctes | Un client ne disposant pas d'un certificat valide peut se faire passer pour un client légitime et accéder aux ressources protégées par mTLS, y compris en usurpant l'identité d'un autre utilisateur via la reprise de session TLS 1.3. Impact direct sur la confidentialité et l'intégrité des services exposés et des équipements embarqués. | Theoretical | Identifier les services où wolfSSL vérifie les certificats clients, confirmer la bibliothèque, la version et le mode de build. Migrer vers wolfSSL 5.9.6 ou un build contenant les trois correctifs (5.9.4 seul ne suffit pas). Reconstruire les applications et images liées statiquement puis redémarrer les services pour que les anciens workers disparaissent. Suivre les avis du projet hors CVE. | [https://thehackernews.com/2026/12/researcher-finds-3-wolfssl-client.html](https://thehackernews.com/2026/12/researcher-finds-3-wolfssl-client.html) |
| **** | N/A | N/A | FALSE | Non déterminé (contenu de l'article inaccessible) | Rétrospective annuelle sur les vulnérabilités zero-day | Non évaluable en l'état : l'article n'apporte pas de donnée technique exploitable pour l'évaluation de l'exposition. | None | Récupérer le contenu complet de l'article (contournement de la protection anti-bot via un accès autorisé) avant toute exploitation analytique. En attendant, s'appuyer sur les sources primaires (CVE.org, NVD, CISA KEV, avis éditeurs). | [https://thecyberthrone.in/2026/12/25/thecyberthrone-year-end-chronicles-2026-zero-day-vulnerabilities/](https://thecyberthrone.in/2026/12/25/thecyberthrone-year-end-chronicles-2026-zero-day-vulnerabilities/) |
| **** | N/A | N/A | FALSE | PaperCut NG/MF (versions antérieures à 26.0.8 et 25.0.15) | Chaînes d'exploitation multi-étapes (plusieurs vulnérabilités enchaînées) ciblant les serveurs exposés sur Internet | Compromission potentielle de serveurs PaperCut exposés sur Internet via des chaînes d'exploitation enchaînant plusieurs vulnérabilités, avec risque d'accès aux données d'impression et aux systèmes internes. L'exploitation ciblée est déjà observée. | Active | Déconnecter immédiatement d'Internet les serveurs PaperCut NG/MF, réserver une fenêtre de maintenance pour le 29 décembre 2026 et appliquer les versions 26.0.8 et 25.0.15 dès leur publication. Ne pas considérer la mise à jour du 10 décembre comme suffisante. Restreindre l'accès aux interfaces d'administration. | [https://securityaffairs.com/206388/security/papercut-warns-of-exploit-chains-targeting-internet-exposed-servers.html](https://securityaffairs.com/206388/security/papercut-warns-of-exploit-chains-targeting-internet-exposed-servers.html) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="lazarus-utilise-une-version-reecrite-de-blindingcan-pour-voler-les-cles-des-navigateurs-selon-gen"></div>

## Lazarus utilise une version réécrite de BLINDINGCAN pour voler les clés des navigateurs, selon Gen

### Résumé

Gen Digital rapporte que le groupe Lazarus a déployé, en novembre 2026, une réécriture complète (from-scratch) de son backdoor BLINDINGCAN sur une machine située au Japon. Le vecteur d'accès initial reste inconnu. Les opérateurs ont déployé un keylogger ainsi que des outils extrayant les clés de Chrome et Edge afin de déchiffrer les mots de passe et cookies enregistrés. La même famille de loader a été identifiée sur deux autres machines, l'une au Japon et l'autre aux Philippines. Les artefacts cités incluent des fichiers sspicli.dll, wininet.dll ou WTSAPI32.dll dans %LOCALAPPDATA% et %APPDATA%, des packages LSA inattendus et des services netsvcs tels que WmdmPmSp.

---

### Analyse opérationnelle

L'impact opérationnel est double : persistance au niveau du système d'authentification (packages LSA/SSP, services netsvcs) et vol de secrets stockés dans les navigateurs, permettant un accès ultérieur aux applications SaaS et aux sessions web sans nouvelle authentification. Les équipes SOC doivent prioriser la chasse aux DLL déposées dans les répertoires utilisateur, aux services netsvcs non répertoriés et aux packages LSA hors baseline. La réponse doit inclure l'isolement de l'hôte, la suppression de la persistance, la révocation des sessions et la rotation des mots de passe et cookies exposés. La détection repose fortement sur Sysmon (chargement d'images, création de services, modifications de registre) et sur la corrélation avec les accès aux fichiers de mots de passe des navigateurs.

---

### Implications stratégiques

Cette campagne confirme la capacité de Lazarus à réécrire entièrement ses outils pour contourner les signatures existantes et à cibler des régions spécifiques (Japon, Philippines), cohérent avec les priorités historiques de la RPDC. Le vol de secrets navigateur élargit le risque au-delà du poste compromis : il expose les accès cloud et SaaS de l'organisation et peut alimenter des opérations de fraude ou d'espionnage. Pour les décideurs, cela impose de traiter les navigateurs comme une surface critique, de généraliser la rotation des secrets et de renforcer la détection comportementale plutôt que la seule signature.

---

### Recommandations

* Rechercher sspicli.dll, wininet.dll et WTSAPI32.dll dans %LOCALAPPDATA% et %APPDATA% sur l'ensemble du parc.
* Auditer les services netsvcs (ex. WmdmPmSp) et les packages LSA/SSP par rapport à une baseline validée.
* En cas de compromission avérée : supprimer la persistance, révoquer les sessions et faire tourner tous les mots de passe et cookies utilisés sur la machine.
* Restreindre l'exécution de binaires non signés depuis les répertoires utilisateur (AppLocker/WDAC).
* Déployer Sysmon avec une configuration couvrant le chargement d'images et la création de services, et alerter sur les écarts.
* Décourager l'enregistrement des mots de passe dans les navigateurs et privilégier un gestionnaire de mots de passe d'entreprise.
* Étendre la chasse aux filiales et partenaires au Japon et aux Philippines.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Établir une baseline des services netsvcs et des packages LSA/SSP légitimes par image Windows afin de repérer toute anomalie.
* Déployer Sysmon (Event ID 1, 7, 11, 13) et activer l'audit des événements 4697/7045 (installation de service) sur les postes et serveurs.
* Préparer les procédures de rotation des secrets : mots de passe navigateur, cookies de session, jetons OAuth, sessions VPN/SSO.
* Restreindre l'exécution de binaires non signés depuis %LOCALAPPDATA% et %APPDATA% via AppLocker/WDAC.
* Sensibiliser les utilisateurs à ne pas enregistrer leurs mots de passe dans le navigateur et à vérifier la provenance des fichiers.

#### Phase 2 — Détection et analyse

* Surveiller la création de sspicli.dll, wininet.dll ou WTSAPI32.dll dans des sous-dossiers de %LOCALAPPDATA% et %APPDATA%.
* Détecter les services netsvcs inattendus (ex. WmdmPmSp) et les packages LSA/SSP absents de la baseline.
* Corréler les accès aux fichiers Login Data, Local State et Cookies de Chrome/Edge avec des processus non signés ou récents.
* Rechercher l'activité de keylogger (hooks clavier, SetWindowsHookEx) et les chargements de modules suspects.
* Alerter sur les connexions sortantes inhabituelles depuis les hôtes concernés, en particulier au Japon et aux Philippines.

#### Phase 3 — Confinement, éradication et récupération

* Isoler l'hôte via l'EDR et préserver la mémoire ainsi que les artefacts avant toute remédiation.
* Supprimer la persistance : services netsvcs, packages LSA/SSP, clés Run, tâches planifiées et DLL déposées.
* Révoquer les sessions et jetons actifs, réinitialiser les mots de passe des comptes utilisés sur la machine et forcer la rotation des secrets stockés dans les navigateurs.
* Bloquer les hachages et chemins du loader sur le parc et rechercher les deux autres machines signalées (Japon, Philippines).

#### Phase 4 — Activités post-incident

* Réaliser une analyse forensique du loader et du backdoor BLINDINGCAN réécrit, puis extraire les TTP et mettre à jour les règles de détection.
* Revoir la surface d'entrée initiale (vecteur d'accès inconnu) : journaux VPN, RDP, phishing, chaîne d'approvisionnement.
* Mettre à jour le plan de réponse, les playbooks et les règles de rotation des secrets.
* Vérifier l'absence de mouvement latéral et de persistance résiduelle sur les autres hôtes du périmètre.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les chargements d'images (Sysmon Event ID 7) depuis %LOCALAPPDATA% et %APPDATA%, en particulier sspicli.dll, wininet.dll et WTSAPI32.dll.
* Rechercher les créations de services netsvcs et les modifications des clés LSA (HKLM\SYSTEM\CurrentControlSet\Control\Lsa).
* Chasser les accès massifs ou scriptés aux bases de mots de passe et cookies des navigateurs.
* Rechercher les motifs de keylogger et les exfiltrations vers des domaines inconnus ou récents.
* Étendre la chasse aux entités et partenaires situés au Japon et aux Philippines.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1555.003** | Credentials from Password Stores: Credentials from Web Browsers — extraction des clés Chrome/Edge pour déchiffrer mots de passe et cookies enregistrés |
| **T1056.001** | Input Capture: Keylogging — keylogger déployé par les opérateurs |
| **T1543.003** | Create or Modify System Process: Windows Service — persistance via services netsvcs (ex. WmdmPmSp) |
| **T1556** | Modify Authentication Process — packages LSA/SSP inattendus pour intercepter les authentifications |
| **T1574.001** | Hijack Execution Flow: DLL Search Order Hijacking — chargement de sspicli.dll, wininet.dll, WTSAPI32.dll depuis %LOCALAPPDATA%/%APPDATA% |

---

### Sources

* [https://itsalreadywhen.com/wire/2026/12/25/2245-lazarus-uses-rewritten-blindingcan-to-steal-browser-keys-gen/?utm_source=mastodon&utm_medium=social&utm_campaign=wire](https://itsalreadywhen.com/wire/2026/12/25/2245-lazarus-uses-rewritten-blindingcan-to-steal-browser-keys-gen/?utm_source=mastodon&utm_medium=social&utm_campaign=wire)


---

<div id="sentinelone-singularity-operations-center-gestion-des-agents-rapports-et-la-page-de-parametres-qui-fait-en-realite-cinquante-pages"></div>

## SentinelOne Singularity Operations Center - Gestion des agents, rapports et la page de paramètres qui fait en réalité cinquante pages

### Résumé

L'article passe en revue trois pages de la console SentinelOne Singularity Operations Center : Agent Management, Reports et Policies and settings. Agent Management est désormais découpé en huit sous-pages (Endpoints, Agent tasks, Packages, Upgrade policy, Policy override, Maintenance window, Live security updates, Local upgrade/downgrade authorisation). L'auteur met en avant la fonction Local Upgrade/Downgrade Authorisation, qui fait valider par la console chaque tentative d'upgrade ou de downgrade local d'agent, avec autorisation par Site ou par agent et fenêtre temporelle ; il la présente comme une mesure rarement activée alors qu'elle ferme un chemin d'attaque connu (rétrograder l'agent vers une version vulnérable). Sont également décrits les Live Security Updates (canal de mise à jour des protections distinct des versions d'agent, opt-out, déploiement par étapes, non supporté en self-hosted) et les deux sens du terme « maintenance window ». La page Policies and settings contient environ six nouveautés, dont IOC Management.

---

### Analyse opérationnelle

La rétrogradation locale d'un agent EDR est un chemin d'attaque documenté : un attaquant disposant du passphrase installe une version antérieure présentant une faiblesse connue, puis agit sans détection. L'activation de Local Upgrade/Downgrade Authorisation transforme cette action en événement contrôlé et journalisé. Les Live Security Updates introduisent un risque de gouvernance : des mises à jour de protection peuvent être appliquées sans changement de version d'agent, ce qui peut expliquer des modifications de comportement non tracées dans les processus de changement. Les équipes SecOps doivent donc surveiller les événements d'upgrade/downgrade, les Policy override et les Agent tasks, et aligner les fenêtres de maintenance avec les processus de changement.

---

### Implications stratégiques

La maîtrise de la configuration de l'EDR devient un enjeu de gouvernance et de conformité : un agent non verrouillé peut être neutralisé par un acteur interne ou un attaquant ayant obtenu le passphrase. L'activation de l'autorisation d'upgrade/downgrade et la traçabilité des Live Security Updates renforcent l'auditabilité et la résilience de la défense endpoint. Le déploiement se faisant Site par Site, les organisations multi-Sites doivent planifier l'effort et prioriser les environnements les plus exposés.

---

### Recommandations

* Activer Local Upgrade/Downgrade Authorisation sur tous les Sites et restreindre les fenêtres temporelles autorisées.
* Protéger et faire tourner régulièrement le passphrase d'installation d'agent.
* Documenter l'activation des Live Security Updates dans le processus de changement pour éviter les écarts non tracés.
* Surveiller les Policy override et les Agent tasks non planifiées.
* Aligner les fenêtres de maintenance avec les cycles de changement et vérifier la couverture par Site.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Documenter la baseline des versions d'agent SentinelOne autorisées par OS et par Site.
* Activer Local Upgrade/Downgrade Authorisation (Windows 22.3+, macOS 25.3.1+, Linux 25.2 GA ; plateforme Rio / S-25.2.6 ; self-hosted S-25.3.2) et définir les fenêtres temporelles autorisées.
* Restreindre la connaissance du passphrase d'installation d'agent aux seules équipes IT.
* Cartographier les Sites et groupes pour planifier le déploiement des Live Security Updates et des fenêtres de maintenance.

#### Phase 2 — Détection et analyse

* Surveiller les événements d'upgrade/downgrade locaux d'agent et les tentatives hors fenêtre autorisée.
* Alerter sur toute désinstallation, rétrogradation ou perte de heartbeat d'agent.
* Corréler les changements de version d'agent non planifiés avec les tickets de changement.
* Surveiller les Policy override et les Agent tasks non planifiées.

#### Phase 3 — Confinement, éradication et récupération

* Isoler l'endpoint concerné et bloquer toute nouvelle tentative d'installation locale.
* Restaurer la version d'agent approuvée et réappliquer la politique de groupe.
* Révoquer et régénérer le passphrase d'installation potentiellement compromis.
* Maintenir l'isolement si la rétrogradation a été suivie d'une activité malveillante.

#### Phase 4 — Activités post-incident

* Auditer les journaux de la console et de l'agent pour identifier l'origine de la tentative.
* Mettre à jour les politiques d'autorisation et les fenêtres de maintenance.
* Documenter l'écart de gouvernance et ajuster le processus de changement.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les agents en version antérieure à la baseline sur l'ensemble du parc.
* Rechercher les Policy override et les Agent tasks non planifiées.
* Vérifier l'activation des Live Security Updates par groupe et les mises à jour appliquées hors fenêtre.
* Chasser les exécutions d'installateurs d'agent depuis des chemins non standards.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1562.001** | Impair Defenses: Disable or Modify Tools — rétrogradation locale de l'agent EDR vers une version vulnérable |

---

### Sources

* [https://www.cyberengage.org/post/sentinelone-singularity-operations-center-agent-management-reports-and-the-settings-page-that-is](https://www.cyberengage.org/post/sentinelone-singularity-operations-center-agent-management-reports-and-the-settings-page-that-is)


---

<div id="correctif-de-securite-pour-mise-browser-v1160-et-v1161"></div>

## Correctif de sécurité pour Mise Browser v1.16.0 et v1.16.1

### Résumé

La version v1.16.1 de Mise Browser est un correctif de sécurité qui résout trois alertes CodeQL : la sanitisation des attributs SVG dans le CDR (remplacement de la suppression par regex des gestionnaires d'événements inline par un tokeniseur reconstruisant les balises SVG à partir d'attributs sûrs uniquement), le blocage strict de tous les schémas d'URI data: (en plus de javascript: et vbscript:) dans isDangerousUri et le filtrage des url(...) des balises <style>, et l'échappement Markdown (backslashes, pipes, retours à la ligne) dans le script de triage. Des tests de régression ont été ajoutés. La version v1.16.0 introduit Mise Sentinel v4 : postures de sécurité par espace de travail, dissectors macOS/Windows, protection de chaîne d'approvisionnement DevShield, détection de form-skimmers en direct, sanitisation CDR locale des téléchargements et reçus d'audit expurgés des données personnelles.

---

### Analyse opérationnelle

Les failles corrigées concernent le contournement du sanitiser CDR : une suppression par regex des attributs on* pouvait permettre la réassemblage d'un gestionnaire d'événements, et le filtrage des URI data: ne couvrait que data:text/html et data:image/svg+xml. Ces faiblesses exposent les postes à du contenu web malveillant (SVG piégé, skimming de formulaires). Les équipes doivent pousser v1.16.1, vérifier la version déployée et surveiller les téléchargements SVG et les URI data: dans les journaux du CDR.

---

### Implications stratégiques

Le cas illustre la dépendance des organisations à des outils de sécurité open-source maintenus par des communautés restreintes : la qualité du sanitiser CDR conditionne directement la protection contre le contenu web malveillant. L'usage d'analyses statiques (CodeQL) et de tests de régression montre une maturation des pratiques de développement sécurisé, mais la rapidité d'adoption des correctifs reste le facteur déterminant du risque.

---

### Recommandations

* Déployer v1.16.1 sur l'ensemble des postes utilisant Mise Browser.
* Vérifier que le blocage des URI data:, javascript: et vbscript: est effectif dans la configuration CDR.
* Ajouter des tests de régression couvrant les attributs SVG imbriqués et les URI obfusquées par entités HTML.
* Surveiller les téléchargements SVG et les tentatives de skimming dans les journaux applicatifs.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les postes utilisant Mise Browser et distinguer les versions v1.16.0 et v1.16.1.
* Planifier le déploiement de v1.16.1 via le canal de mise à jour logicielle.
* Vérifier la configuration du sanitiser CDR local et la politique de traitement des SVG et des URI data:.

#### Phase 2 — Détection et analyse

* Détecter les fichiers SVG contenant des attributs on* ou des URI data:, javascript: ou vbscript:.
* Surveiller les téléchargements passés par le sanitiser CDR et les échecs de tokenisation.
* Alerter sur les versions d'application antérieures à v1.16.1.

#### Phase 3 — Confinement, éradication et récupération

* Mettre à jour immédiatement vers v1.16.1 ; désactiver le CDR local sur les postes non patchés.
* Isoler les postes ayant traité des SVG ou des URI data: suspects.
* Bloquer les domaines et URL impliqués dans des tentatives de skimming.

#### Phase 4 — Activités post-incident

* Vérifier l'intégrité des rapports de triage (échappement Markdown) et des journaux d'audit.
* Revoir les règles de détection et ajouter des tests de régression sur le sanitiser.
* Documenter la faille et la corriger en amont dans le processus de développement (CodeQL).

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des SVG comportant des gestionnaires d'événements inline dans les téléchargements récents.
* Rechercher des URI data: dans les ressources web chargées.
* Rechercher des formulaires de skimming et des scripts injectés dans les pages consultées.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1027** | Obfuscated Files or Information — obfuscation d'attributs SVG et d'URI pour contourner le sanitiser CDR |
| **T1189** | Drive-by Compromise — contenu web malveillant (SVG, formulaires de skimming) traité par le navigateur |

---

### Sources

* [https://github.com/Rakosn1cek/Mise-browser/releases](https://github.com/Rakosn1cek/Mise-browser/releases)


---

<div id="sasha-a-lappareil-dix-jours-un-arbre-zero-privilege-dadministrateur-officiellement"></div>

## Sasha à l'appareil. Dix jours. Un arbre. Zéro privilège d'administrateur (officiellement).

### Résumé

Série humoristique en dix jours publiée sur Mastodon (compte « Sasha the Flamingo », #10DaysOfCyber) retraçant la mise en réseau d'un « sapin de Noël connecté » dans une organisation. Faits rapportés jour par jour : actif clignotant non inventorié et sans propriétaire identifié ; demande de privilèges administrateur refusée ; firmware plus ancien que la majorité des lecteurs et n'ayant jamais reçu de correctif ; 14 000 requêtes DNS générées ; 40 Go de journaux par jour produits et non exploités ; mot de passe de l'équipement commité dans un dépôt public ; placement sur un VLAN dédié surnommé « the naughty list » ; déclenchement d'un canari de deception à 02h14 avec alerte, horodatage et adresse IP ; restauration depuis sauvegarde ayant reproduit le même firmware, le même mot de passe et le même chemin d'accès vers le NAS ; mise hors service de l'équipement au dixième jour. Conclusion de l'auteur : connaître ce que l'on possède, limiter ce qu'un actif peut atteindre, journaliser ce qu'il fait, sauvegarder et tester les sauvegardes.

---

### Analyse opérationnelle

Le post est une saynète, mais il énumère une chaîne d'échecs de sécurité parfaitement réaliste et directement exploitable par un SOC : actif non inventorié (shadow IoT), absence de propriétaire, firmware non patché, volume de télémétrie non exploité, secret exposé publiquement, segmentation insuffisante vers le NAS, et surtout une restauration qui réintroduit la vulnérabilité initiale. Points d'attention concrets : (1) la détection d'un équipement inconnu doit reposer sur DHCP/DNS/MAC et non sur l'inventaire déclaratif ; (2) 14 000 requêtes DNS et 40 Go de journaux par jour constituent des signaux de bruit mais aussi des opportunités de détection comportementale ; (3) un mot de passe poussé dans un dépôt public doit déclencher une rotation immédiate et une purge d'historique ; (4) la deception (canari) a fourni la seule preuve exploitable — horodatage, IP, alerte — démontrant sa valeur pour la détection à faible coût ; (5) une restauration « réussie » techniquement peut être un échec de sécurité si elle réinjecte firmware obsolète, mot de passe par défaut et route vers un partage sensible. La leçon opérationnelle est que les contrôles fondamentaux (inventaire, moindre privilège, segmentation, journalisation, sauvegarde testée) restent les seuls mécanismes réellement efficaces.

---

### Implications stratégiques

Le cas illustre le risque organisationnel posé par les équipements connectés non maîtrisés (IoT, objets promotionnels, matériel de test) qui contournent la gouvernance IT et créent des chemins latéraux vers les données critiques. Pour la direction, l'enjeu dépasse la technique : sans propriétaire nommé et sans inventaire fiable, aucune politique de sécurité ne peut être appliquée ni auditée. La restauration qui réintroduit la faiblesse initiale souligne que la résilience affichée (RTO/RPO) ne vaut rien sans vérification de l'état de sécurité restauré — un point de reporting direct pour les comités des risques et les auditeurs. Enfin, la démonstration que la deception a produit la seule preuve exploitable plaide pour un investissement mesuré dans les leurres et la détection comportementale plutôt que dans l'empilement d'outils.

---

### Recommandations

* Imposer un inventaire obligatoire et un propriétaire nommé pour tout équipement obtenant une adresse IP, y compris IoT et matériel non standard.
* Bloquer par défaut les équipements non inventoriés (NAC ou VLAN de quarantaine) et interdire toute route directe vers les NAS et partages de fichiers.
* Mettre en place un scan de secrets en pre-commit et sur les dépôts publics, avec procédure de rotation automatique en cas d'exposition.
* Déployer des canaris et tokens de deception sur les segments sensibles avec alerting 24/7 et procédure d'escalade testée.
* Intégrer un contrôle de sécurité obligatoire dans les procédures de restauration : version de firmware, comptes par défaut, chemins réseau, secrets.
* Réaliser des exercices de restauration périodiques et documenter l'état de sécurité de l'image restaurée, pas seulement le succès technique.
* Exploiter la télémétrie DNS et les journaux d'équipements réseau pour la chasse aux actifs inconnus et aux flux latéraux.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir un inventaire d'actifs à jour incluant les équipements IoT/OT et objets connectés non traditionnels, avec un propriétaire métier nommé pour chacun.
* Appliquer le principe du moindre privilège : aucun équipement ni compte de service ne doit disposer de droits administrateur par défaut.
* Segmenter les équipements non maîtrisés dans un VLAN dédié à filtrage strict, sans route directe vers les partages de fichiers ou les baies de stockage.
* Déployer des secrets scanners (pre-commit et dépôt) et des règles de blocage de push de credentials ; activer la détection de secrets sur les dépôts publics.
* Mettre en place une infrastructure de deception (canaris, tokens, comptes leurres) avec alerting 24/7 et procédure d'escalade documentée.
* Définir une politique de sauvegarde incluant la vérification que la restauration ne réintroduit ni firmware obsolète, ni mot de passe par défaut, ni chemin réseau hérité.

#### Phase 2 — Détection et analyse

* Surveiller les enregistrements DHCP/DNS pour détecter les nouveaux équipements et les volumes de requêtes anormaux (ex. milliers de requêtes DNS par jour depuis un seul hôte).
* Alerter sur les tentatives d'ouverture de session administrateur depuis des équipements non inventoriés ou non catégorisés.
* Corréler les alertes canaris avec l'horodatage, l'adresse IP source et l'identité du compte utilisé pour reconstituer la chaîne d'accès.
* Exploiter les journaux des équipements réseau et des pare-feu pour repérer les flux latéraux entre VLAN invités/IoT et segments serveurs (NAS, partages).
* Détecter les secrets exposés via la surveillance des dépôts publics et des plateformes de partage de code.

#### Phase 3 — Confinement, éradication et récupération

* Isoler immédiatement l'équipement dans un VLAN de quarantaine avec liste blanche de destinations, puis couper les accès vers les partages et le NAS.
* Révoquer et faire tourner tous les secrets exposés (mot de passe de l'équipement, comptes de service associés) et purger l'historique du dépôt public.
* Désactiver les comptes et clés ayant été créés ou utilisés pendant la fenêtre d'exposition.
* Vérifier l'intégrité des données du NAS et des partages accessibles depuis le segment compromis avant toute remise en service.
* Documenter la chronologie (première requête DNS, ouverture du canari, accès latéraux) pour l'analyse d'impact.

#### Phase 4 — Activités post-incident

* Refaire la restauration à partir d'une image durcie (firmware à jour, mot de passe unique, aucun chemin réseau hérité) et non d'une copie de l'état compromis.
* Mettre à jour la fiche d'actif : propriétaire, criticité, niveau de firmware, VLAN, dépendances réseau.
* Revoir la politique de sauvegarde pour intégrer un test de restauration incluant la vérification de la configuration de sécurité restaurée.
* Sensibiliser les équipes sur l'exposition de secrets dans les dépôts publics et sur la gestion des équipements connectés non inventoriés.
* Mettre à jour les règles de détection (DNS, DHCP, canaris) avec les indicateurs comportementaux observés.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux DNS/DHCP des 90 derniers jours les équipements non inventoriés présentant des volumes de requêtes anormaux.
* Rechercher les flux sortants et latéraux entre segments IoT/invités et serveurs de fichiers ou NAS.
* Rechercher dans les dépôts de code et les artefacts CI/CD des secrets en clair (mots de passe, clés API, chaînes de connexion).
* Vérifier l'état des sauvegardes restaurées : identifier les restaurations ayant réintroduit des configurations obsolètes ou des comptes par défaut.
* Contrôler l'efficacité de la deception : canaris non déclenchés, tokens non surveillés, absence d'alerte sur les leurres.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1552.001** | Unsecured Credentials: Credentials In Files — le mot de passe de l'équipement a été commité dans un dépôt public, illustrant l'exposition de secrets dans du code. |
| **T1021** | Remote Services — chemin d'accès persistant entre l'équipement compromis et le NAS, réintroduit tel quel lors de la restauration. |

---

### Sources

* [https://infosec.exchange/@sashatheflamingo/117848906942900179](https://infosec.exchange/@sashatheflamingo/117848906942900179)


---

<div id="les-invites-en-lecture-seule-peuvent-faire-planter-ou-detourner-votre-serveur-grafana"></div>

## Les invités en lecture seule peuvent faire planter ou détourner votre serveur Grafana

### Résumé

Grafana Labs alerte que des comptes en lecture seule de type Viewer — ou des visiteurs anonymes lorsque l'accès anonyme est activé — peuvent provoquer un crash, voire détourner un serveur Grafana exécutant la fonctionnalité SQL Expressions. Cette fonctionnalité est activée par défaut à partir de Grafana 13.1.0. Des correctifs sont disponibles sur six lignes de version. La CISA indique qu'aucune exploitation n'est connue à ce jour.

---

### Analyse opérationnelle

La vulnérabilité abaisse fortement la barrière d'exploitation : un simple compte Viewer, voire un visiteur anonyme, suffit, ce qui signifie que toute instance Grafana exposée avec l'accès anonyme activé est attaquable sans authentification. L'impact va du déni de service (crash du serveur) à une compromission potentielle permettant l'accès aux sources de données configurées et aux secrets associés. Actions prioritaires : recenser les instances et leur version, appliquer les correctifs des six lignes concernées, désactiver l'accès anonyme, restreindre les comptes Viewer, désactiver SQL Expressions si inutilisé, et placer les instances derrière une authentification forte ou un filtrage réseau. La détection repose sur la corrélation entre requêtes SQL Expressions, sessions en lecture seule et redémarrages anormaux du service.

---

### Implications stratégiques

Les plateformes d'observabilité sont devenues des cibles de choix : elles concentrent les métriques internes, les topologies, les identifiants de connexion aux sources de données et une visibilité transverse sur l'infrastructure. L'activation par défaut d'une fonctionnalité puissante (SQL Expressions) élargit la surface d'attaque sans action de l'administrateur, ce qui pose la question de la gouvernance des valeurs par défaut des éditeurs et de la dette de configuration. Pour les organisations, l'enjeu est double : réduire l'exposition des outils internes sur Internet et intégrer les plateformes d'observabilité dans le périmètre de la gestion des vulnérabilités et de la conformité, au même titre que les applications métier.

---

### Recommandations

* Recenser toutes les instances Grafana et identifier celles en version 13.1.0 ou supérieure avec SQL Expressions activé.
* Appliquer les correctifs publiés sur les six lignes de version concernées, en priorisant les instances exposées sur Internet.
* Désactiver l'accès anonyme et supprimer les comptes Viewer non nécessaires.
* Désactiver SQL Expressions lorsqu'il n'est pas utilisé, ou le réserver aux rôles Editor/Admin.
* Restreindre l'accès réseau aux instances Grafana (VPN, liste blanche d'IP, passerelle authentifiée).
* Surveiller les crashs, redémarrages et requêtes SQL Expressions provenant de comptes en lecture seule.
* Faire tourner les secrets des sources de données et les clés d'API en cas de suspicion de compromission.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir un inventaire exhaustif des instances Grafana (auto-hébergées, conteneurisées, SaaS) avec version exacte, exposition réseau et mode d'authentification.
* Identifier les instances en Grafana 13.1.0 et ultérieures où SQL Expressions est activé par défaut, ainsi que celles où l'accès anonyme est autorisé.
* Définir une politique de restriction des comptes Viewer et interdire l'accès anonyme sauf exception documentée et compensée par un contrôle réseau.
* Prévoir un canal de veille sur les avis Grafana Labs et le catalogue KEV de la CISA, avec procédure de patch d'urgence pour les services d'observabilité exposés.
* Sauvegarder les bases Grafana (dashboards, sources de données, utilisateurs) avant toute mise à jour.

#### Phase 2 — Détection et analyse

* Surveiller les redémarrages et crashs inattendus du processus Grafana, en particulier corrélés à des requêtes provenant de comptes Viewer ou anonymes.
* Journaliser et analyser les requêtes vers les endpoints d'API de SQL Expressions, en filtrant les sessions en lecture seule et les accès non authentifiés.
* Détecter les tentatives d'injection SQL ou de manipulation de requêtes dans les paramètres des dashboards et des panneaux.
* Surveiller les créations de comptes, les changements de rôle (Viewer vers Editor/Admin) et les modifications de sources de données.
* Mettre en corrélation les accès anonymes avec des adresses IP externes ou des user-agents inhabituels.

#### Phase 3 — Confinement, éradication et récupération

* Appliquer immédiatement les correctifs sur les six lignes de version concernées, en priorisant les instances exposées sur Internet.
* Désactiver l'accès anonyme et restreindre les comptes Viewer si le patch ne peut être déployé dans l'immédiat.
* Désactiver la fonctionnalité SQL Expressions lorsqu'elle n'est pas utilisée, ou limiter son usage aux rôles Editor/Admin.
* Filtrer l'accès aux instances Grafana au niveau du pare-feu ou du WAF (liste blanche d'IP, VPN, authentification renforcée).
* En cas de compromission suspectée : révoquer les sessions, faire tourner les secrets des sources de données et les clés d'API Grafana, puis isoler l'instance.

#### Phase 4 — Activités post-incident

* Vérifier l'intégrité des dashboards, des sources de données et des alertes après remise en service.
* Auditer les comptes et rôles pour éliminer les comptes Viewer inutiles et les accès anonymes résiduels.
* Documenter les versions corrigées et mettre à jour la politique de gestion des vulnérabilités pour les plateformes d'observabilité.
* Réévaluer l'exposition réseau des outils internes (Grafana, Prometheus, Kibana) et généraliser l'accès via passerelle authentifiée.
* Informer les équipes utilisatrices des changements de configuration et des restrictions d'accès.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux Grafana les requêtes SQL Expressions émises par des comptes Viewer ou anonymes sur les 90 derniers jours.
* Rechercher des indicateurs de crash répétés ou de redémarrages anormaux du service.
* Rechercher des créations de comptes ou des élévations de privilèges non corrélées à un changement légitime.
* Rechercher des accès aux sources de données (bases SQL, entrepôts) depuis les hôtes Grafana avec des requêtes inhabituelles ou volumineuses.
* Vérifier l'absence de persistance : plugins ajoutés, fichiers de configuration modifiés, tâches planifiées ou conteneurs non autorisés.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploit Public-Facing Application — exploitation de la fonctionnalité SQL Expressions de Grafana via un compte Viewer en lecture seule ou un visiteur anonyme. |

---

### Sources

* [https://mastodon.social/@spillscope/117848847239917433](https://mastodon.social/@spillscope/117848847239917433)


---

<div id="des-agents-artex-se-sont-fait-passer-pour-un-colonel-de-larmee-de-lair-afin-de-sauto-enregistrer-sur-une-plateforme-du-dod"></div>

## Des agents ARTEX se sont fait passer pour un colonel de l'armée de l'air afin de s'auto-enregistrer sur une plateforme du DoD

### Résumé

Selon le titre publié par DataBreaches.net le 25 décembre 2026, des agents du groupe ARTEX se sont fait passer pour un colonel de l'US Air Force afin de s'auto-enregistrer sur une plateforme du département de la Défense (DoD). Le corps de l'article n'était pas accessible au moment de la collecte (page de blocage Cloudflare), de sorte que seuls le titre et l'objet du signalement sont exploitables ; aucun détail sur la plateforme visée, la durée d'accès ou les données consultées n'est disponible dans la source.

---

### Analyse opérationnelle

Le mode opératoire décrit — auto-enregistrement sur une plateforme DoD sous une fausse identité de colonel — cible directement le maillon faible de l'enrôlement en libre-service : l'absence de vérification d'affiliation. Pour un SOC ou une équipe IAM, cela impose de considérer toute création de compte revendiquant un grade ou une fonction officielle comme un événement à valider, et non comme une simple inscription. Les contrôles prioritaires sont la suppression de l'auto-enregistrement pour les profils sensibles, l'obligation d'un sponsor interne, la vérification du domaine de messagerie officiel, la détection des inscriptions issues de messageries grand public ou de VPN, et la revue systématique des comptes récemment créés. L'usurpation d'un grade militaire vise à inspirer confiance et à accélérer l'octroi d'accès ; elle doit déclencher une vérification hors bande systématique.

---

### Implications stratégiques

L'incident illustre la porosité croissante entre les plateformes collaboratives de défense et les acteurs de menace étatiques ou affiliés : un simple formulaire d'inscription devient une porte d'entrée vers des informations sensibles et un point d'appui pour du ciblage ultérieur. Pour les organisations du secteur défense et gouvernemental, l'enjeu est de traiter l'identité comme un périmètre de sécurité à part entière (identity proofing, gouvernance des accès externes) et non comme une formalité administrative. La dimension géopolitique est directe : l'usurpation d'une identité militaire officielle constitue à la fois une opération de renseignement et un signal d'escalade dans la compétition informationnelle, justifiant un partage d'information renforcé entre alliés et une révision des procédures d'accès aux plateformes partagées.

---

### Recommandations

* Supprimer l'auto-enregistrement sur les plateformes sensibles et exiger une validation par un sponsor interne identifié.
* Vérifier systématiquement l'affiliation par un canal hors bande (annuaire officiel, chaîne de commandement) avant activation d'un compte.
* Bloquer les inscriptions depuis les domaines de messagerie grand public et les services d'anonymisation pour les profils gouvernementaux ou militaires.
* Alerter sur toute création de compte revendiquant un grade, une fonction officielle ou une unité militaire.
* Auditer les comptes existants à la recherche d'inscriptions frauduleuses non détectées.
* Partager les indicateurs et le mode opératoire avec les CERT gouvernementaux et les partenaires sectoriels.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les plateformes et portails permettant l'auto-enregistrement (communautés, portails partenaires, plateformes d'échange) et identifier celles accessibles depuis Internet.
* Imposer une vérification d'affiliation et d'identité avant activation de tout compte : domaine de messagerie officiel, validation par un sponsor, contrôle du numéro d'identification militaire ou professionnel.
* Supprimer ou restreindre l'auto-enregistrement pour les profils à haute valeur (militaires, gouvernementaux, partenaires de défense).
* Mettre en place une journalisation centralisée des créations de comptes, des modifications de profil et des premières connexions.
* Former les équipes d'administration à la détection des usurpations de grade et de fonction dans les demandes d'accès.

#### Phase 2 — Détection et analyse

* Alerter sur toute création de compte revendiquant un grade militaire, une fonction officielle ou une unité, sans validation par un sponsor identifié.
* Détecter les inscriptions provenant de domaines de messagerie grand public, de VPN/proxys ou de plages d'adresses géographiquement incohérentes avec l'affiliation déclarée.
* Surveiller les incohérences de profil : grade, unité, adresse, historique de connexion, format des informations fournies.
* Corréler les tentatives d'enregistrement multiples ou séquentielles avec des indicateurs d'infrastructure partagée (même IP, même empreinte de navigateur).
* Mettre en place une revue périodique des comptes récemment créés et de leur activité.

#### Phase 3 — Confinement, éradication et récupération

* Suspendre immédiatement les comptes suspects et révoquer leurs sessions et jetons d'accès.
* Geler les capacités d'auto-enregistrement sur la plateforme concernée jusqu'à la mise en place d'un contrôle de validation.
* Préserver les journaux d'inscription, les données de profil fournies et les artefacts d'infrastructure pour l'investigation.
* Notifier l'autorité militaire ou gouvernementale usurpée ainsi que l'équipe de sécurité de la plateforme.
* Rechercher et neutraliser les comptes créés par le même mode opératoire sur les autres plateformes de l'organisation.

#### Phase 4 — Activités post-incident

* Renforcer le processus d'enrôlement : validation par un sponsor, vérification par un canal hors bande, contrôle du domaine de messagerie.
* Mettre à jour les règles de détection avec les attributs d'usurpation observés (grade, unité, format de demande).
* Documenter l'incident et le partager avec les partenaires sectoriels et les CERT gouvernementaux concernés.
* Réaliser un audit des comptes existants pour identifier d'autres inscriptions frauduleuses non détectées.
* Réviser les procédures d'accès aux plateformes sensibles en intégrant la vérification d'identité comme prérequis.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux d'inscription les comptes revendiquant des grades ou fonctions officielles sans sponsor validé.
* Rechercher les inscriptions issues de domaines de messagerie grand public ou d'infrastructures d'anonymisation.
* Rechercher les comptes créés dans une fenêtre temporelle courte avec des attributs de profil similaires.
* Analyser l'activité des comptes suspects : consultation de documents, export de données, contacts avec d'autres utilisateurs.
* Rechercher des indicateurs d'usurpation d'identité dans les demandes d'accès et les tickets de support.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1656** | Impersonation — usurpation de l'identité d'un colonel de l'US Air Force pour obtenir l'accès à une plateforme du département de la Défense. |
| **T1136** | Create Account — auto-enregistrement d'un compte sur une plateforme DoD sans validation préalable d'affiliation. |
| **T1078** | Valid Accounts — utilisation d'un compte créé frauduleusement pour accéder aux ressources de la plateforme. |

---

### Sources

* [https://databreaches.net/2026/12/25/artex-agents-posed-as-an-air-force-colonel-to-self-register-on-a-dod-platform/](https://databreaches.net/2026/12/25/artex-agents-posed-as-an-air-force-colonel-to-self-register-on-a-dod-platform/)


---

<div id="du-russian-business-network-aux-empires-modernes-de-la-cybercriminalite"></div>

## Du Russian Business Network aux empires modernes de la cybercriminalité

### Résumé

Article de synthèse de Pierluigi Paganini (Security Affairs, 25 décembre 2026) retraçant l'histoire du Russian Business Network (RBN) comme l'un des premiers exemples de cybercriminalité organisée en tant qu'industrie. Basé à Saint-Pétersbourg au milieu des années 2000, le RBN opérait une infrastructure d'hébergement utilisée pour l'hameçonnage, la distribution de malwares, le spam et le vol d'identité. Les chercheurs le décrivaient comme un fournisseur de « bulletproof hosting », conçu pour maintenir les sites criminels en ligne malgré les plaintes d'abus et les tentatives de retrait. Un rapport de 2007 du Washington Post, citant des chercheurs en sécurité et un rapport VeriSign, reliait l'infrastructure du réseau à une part importante de l'activité d'hameçonnage ; le groupe Rock Phish aurait utilisé cette infrastructure pour dérober environ 150 millions de dollars sur des comptes bancaires. L'article souligne que le RBN se situe à l'intersection de la cybercriminalité, des réseaux criminels organisés et des intérêts géopolitiques. Le texte fourni est tronqué avant la partie consacrée aux « empires criminels modernes ».

---

### Analyse opérationnelle

Le RBN constitue le modèle historique dont dérivent les écosystèmes criminels actuels : hébergement tolérant, services mutualisés, séparation entre opérateurs d'infrastructure et clients criminels. Pour un SOC, l'enseignement opérationnel est que le filtrage doit s'appuyer sur la réputation des infrastructures (ASN, plages IP, hébergeurs) et pas uniquement sur les indicateurs de campagne, car les mêmes hébergeurs resservent d'une campagne à l'autre. La corrélation entre domaines, certificats, empreintes et historique d'abus permet de détecter des campagnes avant leur pic. Les équipes de fraude doivent également intégrer les schémas de phishing organisé à grande échelle (mutualisation de kits, réutilisation d'infrastructures) dans leurs règles de détection et leurs procédures de takedown.

---

### Implications stratégiques

L'article rappelle que la cybercriminalité s'est structurée très tôt comme une industrie de services, avec des acteurs spécialisés dans l'infrastructure, ce qui explique la résilience et la capacité de rebond des écosystèmes actuels (ransomware-as-a-service, initial access brokers). La dimension géopolitique est centrale : l'existence de juridictions et d'hébergeurs tolérants crée des refuges qui limitent l'action des forces de l'ordre et transforment la lutte contre la cybercriminalité en enjeu de politique étrangère et de coopération internationale. Pour les décideurs, cela implique d'investir dans le renseignement sur les infrastructures et dans les partenariats public-privé plutôt que dans des réponses purement techniques, et de considérer la pression sur les hébergeurs comme un levier stratégique de réduction du risque.

---

### Recommandations

* Intégrer la réputation des ASN et des hébergeurs à risque dans les politiques de filtrage réseau et DNS.
* Corréler les indicateurs de campagne avec l'historique d'abus des infrastructures pour anticiper les réapparitions.
* Formaliser des procédures de takedown et des canaux de contact avec hébergeurs, registrars et CERT.
* Partager les indicateurs d'infrastructure avec les CERT sectoriels et les partenaires public-privé.
* Renforcer les contrôles anti-hameçonnage et la sensibilisation face aux campagnes organisées à grande échelle.
* Suivre l'évolution des services criminels d'infrastructure (bulletproof hosting, accès initiaux) dans la veille stratégique.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Constituer une base de renseignement sur les hébergeurs à risque (bulletproof hosting) : ASN, plages IP, historique d'abus, juridictions d'implantation.
* Intégrer les listes d'hébergeurs et de plages à risque dans les politiques de filtrage réseau et de blocage DNS.
* Établir des relations avec les CERT, les registrars et les équipes d'abus des hébergeurs pour accélérer les demandes de takedown.
* Documenter les procédures de signalement d'abus et de demande de retrait pour les contenus d'hameçonnage hébergés à l'étranger.
* Former les équipes de fraude et de SOC à la reconnaissance des infrastructures criminelles mutualisées.

#### Phase 2 — Détection et analyse

* Surveiller les résolutions DNS et les connexions sortantes vers des ASN et plages IP connus pour héberger des infrastructures criminelles.
* Détecter les campagnes d'hameçonnage hébergées sur des infrastructures mutualisées à faible réputation.
* Corréler les indicateurs de compromission (domaines, certificats, empreintes) avec les infrastructures historiquement liées à des groupes criminels organisés.
* Surveiller les tentatives d'authentification frauduleuses et les fraudes bancaires en ligne présentant les schémas caractéristiques des groupes de phishing organisés.
* Mettre en place une veille sur les places de marché criminelles et les services d'hébergement proposés en tant que service.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer au niveau DNS, pare-feu et proxy les domaines et plages IP identifiés comme hébergés sur des infrastructures bulletproof.
* Isoler les postes ou comptes compromis et révoquer les sessions et identifiants exposés.
* Déposer des demandes de takedown auprès des hébergeurs, registrars et CERT compétents.
* Notifier les clients ou utilisateurs exposés à une campagne de phishing et renforcer les contrôles d'authentification.
* Préserver les preuves (en-têtes de courriel, URL, artefacts) pour l'investigation et le partage avec les forces de l'ordre.

#### Phase 4 — Activités post-incident

* Mettre à jour les listes de blocage et les règles de détection avec les nouvelles infrastructures identifiées.
* Partager les indicateurs avec les CERT sectoriels et les organisations partenaires.
* Renforcer les contrôles anti-hameçonnage (filtrage de courriel, DMARC, sensibilisation ciblée).
* Documenter la chronologie et les leçons apprises pour améliorer la réactivité face aux infrastructures criminelles mutualisées.
* Évaluer l'exposition résiduelle des systèmes bancaires et d'authentification aux campagnes de phishing organisées.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux DNS et proxy des connexions vers des ASN ou plages IP associés à des hébergeurs bulletproof.
* Rechercher des domaines récemment enregistrés présentant des similarités avec les domaines légitimes de l'organisation.
* Rechercher des artefacts de malwares historiquement distribués via des infrastructures criminelles mutualisées.
* Analyser les journaux d'authentification à la recherche de schémas de fraude coordonnée (mêmes empreintes, mêmes plages, cadence régulière).
* Corréler les indicateurs internes avec les renseignements sur les écosystèmes criminels organisés et leurs services d'infrastructure.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1583** | Acquire Infrastructure — recours à un hébergement bulletproof pour maintenir en ligne des infrastructures criminelles malgré les plaintes d'abus. |
| **T1584** | Compromise Infrastructure — utilisation d'infrastructures compromises ou tolérantes pour héberger phishing, malwares et contenus illicites. |

---

### Sources

* [https://securityaffairs.com/206387/cyber-crime/from-the-russian-business-network-to-modern-cybercrime-empires.html](https://securityaffairs.com/206387/cyber-crime/from-the-russian-business-network-to-modern-cybercrime-empires.html)
