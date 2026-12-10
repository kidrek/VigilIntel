# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [#Nestlé investigates #cyberattack claimed by two hacking groups](#nestle-investigates-cyberattack-claimed-by-two-hacking-groups)
  * [NemesIIS - corrigez immédiatement vos serveurs Microsoft IIS, (mer. 9 déc.)](#nemesiis-corrigez-immediatement-vos-serveurs-microsoft-iis-mer-9-dec)
  * [Chasse aux menaces avec l'API GraphQL Analytics de Cloudflare, (mer. 9 déc.)](#chasse-aux-menaces-avec-lapi-graphql-analytics-de-cloudflare-mer-9-dec)
  * [The Credential Explosion: Why Your Organization’s Secrets Are Its Most Targeted Asset](#the-credential-explosion-why-your-organizations-secrets-are-its-most-targeted-asset)
  * [Le coût caché des biais en cybersécurité](#le-cout-cache-des-biais-en-cybersecurite)
  * [URL de phishing potentielles détectées via URLDNA : web-protect[.]pages[.]dev et facebookdatingonfacebook[.]blogspot[.]com](#url-de-phishing-potentielles-detectees-via-urldna-web-protectpagesdev-et-facebookdatingonfacebookblogspotcom)
  * [formularios.intec.edu.do par lockbit5](#formulariosintecedudo-par-lockbit5)
  * [Zentria By qilin](#zentria-by-qilin)
  * [Un incident cyber bloque les nouvelles ordonnances au Waianae Coast Comprehensive Health Center à Hawaï](#un-incident-cyber-bloque-les-nouvelles-ordonnances-au-waianae-coast-comprehensive-health-center-a-hawai)
  * [Le Royaume-Uni prévoit de nouveaux pouvoirs pour garder les hackers présumés sous contrôle strict](#le-royaume-uni-prevoit-de-nouveaux-pouvoirs-pour-garder-les-hackers-presumes-sous-controle-strict)
  * [Dragos : Struvite, lié à l'Iran, utilise le malware TURNTAG écrit par IA pour altérer des PLC Rockwell exposés sur Internet](#dragos-struvite-lie-a-liran-utilise-le-malware-turntag-ecrit-par-ia-pour-alterer-des-plc-rockwell-exposes-sur-internet)
  * [Yeah, I don't normally give a fuck about n-day news, because it's mostly bullshit and, especially as of lately, slop. I also don't normally deal with n-day stuff unless it bleeds over into goop (malware) city. This has bled over into goop city. NemesIIS is not slop and is actually a really serious problem. NemesIIS, coupled with AI enhanced Threat Actors, coupled with DFIR firms with 2 - 6 week backlogs, coupled with Christmas around the corner, is really really bad. No, it's not the end of the world, we have weathered goop storms before, but this may be the first significant goop storm with AI enhanced nerds. This will be interesting to watch. It's history, or something. It'll also be interesting to see what goop is delivered. John HamSandwich is reporting live on the scene with some goop found already.](#yeah-i-dont-normally-give-a-fuck-about-n-day-news-because-its-mostly-bullshit-and-especially-as-of-lately-slop-i-also-dont-normally-deal-with-n-day-stuff-unless-it-bleeds-over-into-goop-malware-city-this-has-bled-over-into-goop-city-nemesiis-is-not-slop-and-is-actually-a-really-serious-problem-nemesiis-coupled-with-ai-enhanced-threat-actors-coupled-with-dfir-firms-with-2-6-week-backlogs-coupled-with-christmas-around-the-corner-is-really-really-bad-no-its-not-the-end-of-the-world-we-have-weathered-goop-storms-before-but-this-may-be-the-first-significant-goop-storm-with-ai-enhanced-nerds-this-will-be-interesting-to-watch-its-history-or-something-itll-also-be-interesting-to-see-what-goop-is-delivered-john-hamsandwich-is-reporting-live-on-the-scene-with-some-goop-found-already)
  * [Microsoft appelle à des lois de sécurité urgentes, affirmant que l'IA « échappe à notre contrôle »](#microsoft-appelle-a-des-lois-de-securite-urgentes-affirmant-que-lia-echappe-a-notre-controle)
  * [Attaques Kimsuky ciblant des organisations japonaises en 2026](#attaques-kimsuky-ciblant-des-organisations-japonaises-en-2026)
  * [Le ransomware Emperador utilise le nouvel outil SystemKiller pour désactiver les protections de sécurité](#le-ransomware-emperador-utilise-le-nouvel-outil-systemkiller-pour-desactiver-les-protections-de-securite)
  * [Comment l'IA agentique transforme le paysage des cybermenaces dans le secteur de la santé](#comment-lia-agentique-transforme-le-paysage-des-cybermenaces-dans-le-secteur-de-la-sante)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

La production quotidienne est dominée par les vulnérabilités (116), ce qui confirme une pression élevée sur le patch management et un risque d’exploitation accru sur les surfaces exposées. Les 26 incidents de fuite de données signalent une activité d’exfiltration et de revente soutenue, avec un impact réputationnel et réglementaire potentiellement immédiat. Les 13 éléments réglementaires renforcent l’exigence de traçabilité, de notification et de conformité, à intégrer dans les processus de réponse à incident. Les 6 signaux géopolitiques et les 3 acteurs de menace identifiés appellent une surveillance ciblée des campagnes opportunistes et des narratifs d’influence. Les 16 articles complètent le contexte mais ne modifient pas la priorité opérationnelle : remédiation des vulnérabilités critiques et détection des fuites. Priorité du jour : corréler les vulnérabilités exploitées avec les données exposées, accélérer les correctifs sur les actifs critiques et vérifier les obligations de notification.

---

<div id="syntheses"></div>

# SYNTHÈSES

<div id="synthese-des-acteurs-malveillants"></div>

## Synthèse des acteurs malveillants

| Nom de l'acteur | Secteur(s) ciblé(s) | Mode opératoire | TTP MITRE ATT&CK | Source(s) |
|---|---|---|---|---|
| **n0n** | finance, fintech, services financiers | Compromission de credentials d'un fournisseur tiers, accès aux données, exfiltration et extorsion avec publication sur site de fuite. | T1078.004, T1199, T1213, T1567, T1657, T1078, T1041, T1530 | [https://cyberinsider.com/avant-data-breach-11-million-people-personal-financial-information/](https://cyberinsider.com/avant-data-breach-11-million-people-personal-financial-information/)<br>[https://infosec.exchange/@edwardk/117758265823363125](https://infosec.exchange/@edwardk/117758265823363125)<br>[https://beyondmachines.net/event_details/avant-reports-data-breach-affecting-nearly-11-million-individuals-following-vendor-credential-compromise-g-l-7-l-c/gD2P6Ple2L](https://beyondmachines.net/event_details/avant-reports-data-breach-affecting-nearly-11-million-individuals-following-vendor-credential-compromise-g-l-7-l-c/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117757660752331503](https://infosec.exchange/@beyondmachines1/117757660752331503)<br>[https://defcon.social/@darkeye/117757220194166891](https://defcon.social/@darkeye/117757220194166891)<br>[https://cryptobriefing.com/jpmorgan-database-allegedly-offered-for-sale/](https://cryptobriefing.com/jpmorgan-database-allegedly-offered-for-sale/)<br>[https://infosec.exchange/@edwardk/117757336018230661](https://infosec.exchange/@edwardk/117757336018230661) |
| **V0idix** | industrie manufacturière, conception industrielle | Accès à des données sensibles, publication sur site de fuite et extorsion. | T1213, T1657, T1585 | [https://go.darkwebsonar.io/v0idix-mastodon](https://go.darkwebsonar.io/v0idix-mastodon)<br>[https://infosec.exchange/@darkwebsonar/117757411868042487](https://infosec.exchange/@darkwebsonar/117757411868042487) |
| **Kimsuky** | non spécifié | Spear-phishing avec pièces jointes LNK, exécution de scripts, persistance via clé Run et utilisation d'outils d'accès distant. | T1566.001, T1204.002, T1059.005, T1059.003, T1547.001, T1219 | [https://blogs.jpcert.or.jp/en/2026/12/kimsuky.html](https://blogs.jpcert.or.jp/en/2026/12/kimsuky.html) |

---

<div id="synthese-geopolitique"></div>

## Synthèse géopolitique

| Pays/Région | Secteur | Thème | Description | Source(s) |
|---|---|---|---|---|
| **Caucase, Asie centrale, Arménie, Kazakhstan, Ouzbékistan, Turquie, Géorgie, Azerbaïdjan, Russie, Ukraine** | Énergie, défense, aviation, gouvernement | Cyberespionnage étatique aligné sur la Russie (Caspian Raven) | Check Point Research suit depuis avril 2026 l'acteur Caspian Raven, qui mène des opérations de cyberespionnage contre des entités gouvernementales et des organisations des secteurs de l'énergie, de la défense et de l'aviation dans la région élargie de la Caspienne (Arménie, Kazakhstan, Ouzbékistan, Turquie, Géorgie, Azerbaïdjan). L'objectif principal évalué est la collecte d'e-mails depuis les boîtes Microsoft Exchange, probablement pour préparer des campagnes de phishing de suivi depuis des comptes compromis. Le mode opératoire combine password spraying et spear-phishing contre des équipements de bordure exposés sur Internet (pare-feu Fortinet FortiGate, passerelles SSL VPN, serveurs OWA), puis établissement de tunnels SSH inverses (Plink/PuTTY) et déploiement de Cloudflare Tunnel (cloudflared) sous Windows pour maintenir un accès interactif, avec balayage interne des services SMB pour la latéralisation. L'acteur applique une forte OPSEC en routant ses connexions via jusqu'à trois VPS successifs, certaines connexions provenant de plages Starlink géolocalisées en Bulgarie, ce qui laisse incertaine la localisation physique de l'opérateur. Les preuves recueillies sur les VPS et les horaires d'activité (lundi-vendredi, UTC+3) suggèrent un opérateur russophone. Le document de phishing partage des techniques de persistance et de vérification de réponse avec les modèles Word de TAG-110, lequel recoupe UAC-0063, attribué à APT28 par le CERT-UA avec une confiance moyenne. La priorité donnée aux organisations stratégiques de l'énergie et de la défense, dans des pays exportateurs de pétrole et fournisseurs d'uranium, indique un intérêt pour le renseignement économique et contractuel en amont des négociations. | [https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/) |
| **Mondial** | Commerce de détail, services financiers, tous secteurs | Cybercriminalité assistée par IA et course à l'autonomie des agents | L'Insikt Group de Recorded Future analyse plus de 700 opérations cybercriminelles documentées entre 2023 et 2026 pour cartographier l'usage de l'IA par les attaquants. La tendance historique reste la tromperie (textes de phishing, deepfakes voix/visage, faux profils, leurres générés), souvent issue d'opérations d'influence étatiques ou de firmes à leur service. Mais une bascule s'opère : depuis mi-2025, l'IA « fait le travail » (écriture de malwares, pilotage en cours d'exécution, exécution de l'attaque). Parmi les opérations rapportées depuis juillet 2026, 48 % relèvent de l'IA agissante contre 28 % de tromperie, alors qu'en 2023-2024 la tromperie représentait 84 % et l'IA agissante 6 %. Le modèle de maturité AIM3 (5 niveaux) mesure l'autonomie : niveaux 1-2 l'humain pilote, niveau 3 l'IA agit pendant l'attaque, niveau 4 les agents travaillent sous supervision humaine, niveau 5 la campagne est de bout en bout. Les cas illustrent la montée en autonomie : JADEPUFFER dont l'agent a écrit son propre script de déploiement en cinq minutes après un échec de téléchargement, un opérateur de skimming sur sites marchands ayant basculé vers des modèles plus anciens lorsque les récents refusaient, VAPOR PANDA dont les agents se sont adaptés après échecs, et LAMEHUG (attribué à APT28 par le CERT-UA avec confiance modérée) interrogeant un modèle public pour choisir les commandes à exécuter. Le coût d'entrée baisse (frameworks d'agents gratuits, modèles ouverts, IA criminelle vendue par abonnement), ce qui élargit le vivier d'attaquants et déconnecte le volume de victimes des heures de travail humain. | [https://www.recordedfuture.com/blog/ai-enabled-cybercrime](https://www.recordedfuture.com/blog/ai-enabled-cybercrime) |
| **Chine, Indo-Pacifique, Taïwan, Sud global, Russie, États-Unis** | Défense, économie, technologie | Puissance et vulnérabilités de la Chine | Entretien de l'IRIS avec Valérie Niquet (FRS) qui décrypte la Chine comme puissance centrale mais vulnérable. Le sommet trilatéral de Shenzhen du 19 novembre 2026, où Xi Jinping apparaît aux côtés de ses homologues russe et états-unien, sert de mise en scène de cette centralité. La puissance chinoise repose sur l'industrie, les technologies numériques de pointe, les énergies renouvelables et l'IA, ce qui en fait à la fois un partenaire commercial incontournable et un concurrent déterminé à étendre son influence, y compris au sein du Sud global où sa popularité dépasserait celle des États-Unis. L'analyse souligne toutefois les fragilités : les velléités d'expansion en mer de Chine méridionale et vis-à-vis de Taïwan érodent la confiance des voisins, tandis que le ralentissement économique, la démographie en berne et une armée inexpérimentée interrogent la solidité du statut de superpuissance. Les questions posées portent sur l'essoufflement économique, la spécificité de la stratégie d'influence chinoise, le rôle dans le Sud global, le risque d'attaque militaire contre Taïwan et la réalité de la proximité sino-russe. | [https://www.iris-france.org/chine-les-failles-dune-superpuissance-avec-valerie-niquet/](https://www.iris-france.org/chine-les-failles-dune-superpuissance-avec-valerie-niquet/) |
| **États-Unis, Mondial** | Énergie, numérique, IA | Géopolitique de l'énergie des Big Tech américaines à l'ère de l'IA | Rapport IRIS cofinancé par l'ADEME sur la stratégie énergétique des grandes entreprises technologiques américaines (Google, Microsoft, Amazon, Meta, xAI, OpenAI). La révolution de l'IA bouleverse l'équilibre numérique-énergie : longtemps simples consommatrices, les Big Tech doivent désormais garantir des volumes croissants d'électricité, la consommation des centres de données pouvant plus que doubler d'ici 2030. L'énergie devient un facteur de compétitivité et de puissance économique. Les stratégies de « verdissement » fondées sur les PPA renouvelables des années 2010 cèdent la place à la sécurisation physique de l'approvisionnement : face à la saturation des réseaux, aux délais de raccordement et à l'incertitude des prix, elles investissent directement dans de nouvelles capacités, l'autoproduction, les projets « behind-the-meter » et « off-grid », avec le gaz naturel comme réponse court terme. Elles continuent de miser sur le renouvelable et multiplient les accords avec le nucléaire (capacités existantes, SMR, fusion) pour disposer à long terme d'une électricité pilotable, abondante et bas carbone. Au-delà de la production, elles structurent l'écosystème énergétique (financement de startups, recherche, formation, partenariats avec énergéticiens) et cumulent les rôles d'investisseur, de client et de partenaire technologique. Leur maîtrise du cloud, des données et de l'IA étend leur influence au-delà du seul marché de l'électricité, avec les États-Unis comme principal laboratoire réglementaire et fiscal. | [https://www.iris-france.org/la-strategie-energetique-des-big-tech-etats-uniennes/](https://www.iris-france.org/la-strategie-energetique-des-big-tech-etats-uniennes/) |
| **Royaume-Uni, Mondial** | Défense, santé, aide au développement | Arbitrage entre aide à la santé et dépenses de défense au Royaume-Uni | Analyse du RUSI sur le compromis « missiles ou médicaments » au Royaume-Uni. La Strategic Defence Review identifie les États adversaires comme menace principale, ce qui peut justifier de réduire l'aide publique au développement (ODA) pour financer la défense : après la baisse de 0,7 % à 0,5 % du RNB en 2021, la coupe à 0,3 % finance explicitement l'objectif de 2,5 % du PIB, avec une trajectoire à 2,7 % en 2027-28. L'auteur juge cette lecture simpliste : l'ODA est rarement altruiste et sert d'outil de soft power, et l'aide à la santé contribue directement à la sécurité (7,6 % de l'ODA bilatérale en 2023). Le rééquilibrage oppose deux types de sécurité, et l'impact est sous-estimé car les guerres évitées ou les pandémies prévenues sont difficiles à chiffrer. Le risque est d'échanger une menace contre d'autres : renforcer la dissuasion face à la Russie tout en augmentant le risque pandémique, en affaiblissant la prévention amont des conflits et en réduisant l'influence stratégique future. Le texte pointe un déficit de supervision intergouvernementale aux frontières entre MoD, FCDO et DHSC, l'ODA Delivery and Impact Board ne prenant pas de décisions fiscales, et le non-renouvellement du programme mondial de santé 2023-25 illustrant le recul de l'investissement international. | [https://www.rusi.org/explore-our-research/publications/commentary/missiles-or-medicines-health-defence-security-trade](https://www.rusi.org/explore-our-research/publications/commentary/missiles-or-medicines-health-defence-security-trade) |
| **Royaume-Uni, Iran** | Cyber, secteur public, infrastructures critiques | Plan national de cybersécurité britannique face à la menace iranienne | Le Royaume-Uni annonce un plan national de cybersécurité destiné à répondre à la menace iranienne et à la montée générale des cyberattaques. L'article source n'est toutefois pas exploitable au-delà de son titre et de son chapeau (page de vérification anti-bot), ce qui limite l'analyse aux éléments de contexte : il s'inscrit dans un durcissement des politiques de cyberdéfense britanniques face aux acteurs étatiques, l'Iran étant identifié comme une source persistante de menaces (espionnage, opérations d'influence, attaques contre infrastructures). Ce plan s'ajoute aux initiatives récentes de sécurité nationale et devra être corrélé aux autres dispositifs (SDR, stratégie de cyberdéfense) pour en évaluer la portée réelle. | [https://www.lemonde.fr/pixels/article/2026/12/09/le-royaume-uni-lance-un-plan-national-de-cybersecurite-face-a-la-menace-iranienne-et-a-la-montee-des-cyberattaques_6819837_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/09/le-royaume-uni-lance-un-plan-national-de-cybersecurite-face-a-la-menace-iranienne-et-a-la-montee-des-cyberattaques_6819837_4408996.html) |

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

| Titre | Auteur/Organisme | Date | Juridiction | Référence | Description | Source(s) |
|---|---|---|---|---|---|---|
| NIST-INTL-ENGAGEMENT-2026-RETRO | NIST (National Institute of Standards and Technology), Département du Commerce des États-Unis, en coordination avec le Département d'État et l'International Trade Administration (ITA) | 2026-12-09 | États-Unis – portée internationale (Amérique latine, Asie-Pacifique, Europe, Moyen-Orient, Caraïbes) | NIST-INTL-ENGAGEMENT-2026-RETRO | Rétrospective annuelle du NIST sur son engagement international en 2026. Le NIST a poursuivi la promotion de ses référentiels — Cybersecurity Framework (CSF) 2.0, Privacy Framework, NICE Workforce Framework et les travaux du National Cybersecurity Center of Excellence (NCCoE) — comme socle commun de gestion du risque cyber auprès de partenaires étatiques et industriels. Points saillants : participation au 11e dialogue cyber États-Unis–Japon à Washington ; ateliers en Colombie et aux Bahamas sur le CSF 2.0 et la construction de « profiles » ; promotion de l'Online Informative Reference Program, qui documente l'alignement des référentiels NIST sur les normes internationales (ISO/IEC, etc.) ; diffusion de profils communautaires, dont un profil « Cyber Super Intelligence (SI) » et des guides pour PME ; échanges sur les lignes directrices d'identité numérique. Les partenaires cités incluent Brésil, Mexique, Philippines, Japon, Australie, Canada, Nouvelle-Zélande, Royaume-Uni, Singapour, Corée du Sud, Jordanie, Malaisie, Italie, Allemagne, Kazakhstan, France, Inde, Émirats arabes unis, Costa Rica, Arménie, Autriche, ainsi que des délégations de Taïwan (IoT), d'Italie (cloud) et de Suisse (cybersécurité et SI). Pour une organisation, cet article confirme la trajectoire d'harmonisation réglementaire : les régulateurs nationaux et les acheteurs publics s'appuient de plus en plus sur le CSF 2.0 comme langage de conformité, ce qui renforce l'intérêt d'une cartographie interne vers ce référentiel et vers les normes internationales sous-jacentes. | [https://www.nist.gov/blogs/cybersecurity-insights/nists-international-cybersecurity-and-privacy-engagement-update-looking](https://www.nist.gov/blogs/cybersecurity-insights/nists-international-cybersecurity-and-privacy-engagement-update-looking) |
| GCA-CONNECTED-DEVICES-SECURE-WIPE | Global Cyber Alliance (GCA), s'appuyant sur la FTC, le NCSC britannique, l'ICO britannique et le régime PSTI | 2026-12-09 | International – principalement États-Unis et Royaume-Uni | GCA-CONNECTED-DEVICES-SECURE-WIPE | Guide de sécurité des objets connectés grand public, structuré autour de deux moments à risque : la mise en service d'un appareil neuf et la mise au rebut d'un ancien appareil. Éléments factuels exploitables : une étude du personnel de la FTC (novembre 2024) portant sur 184 produits « intelligents » a relevé que près de 89 % ne publiaient pas sur leur site la durée de support logiciel, ce qui signifie que de nombreux appareils cessent de recevoir des correctifs sans que l'utilisateur en soit informé. La plateforme AIDE de la GCA, qui suit le trafic Internet non désiré, estime dans un rapport d'atelier de juin 2026 que plus de 100 millions d'appareils et connexions domestiques dans le monde servent de relais au sein de réseaux de proxys résidentiels, souvent à l'insu des propriétaires — un risque de réputation et de responsabilité pour les foyers et les organisations dont les collaborateurs sont en télétravail. Le cadre réglementaire britannique (PSTI) interdit depuis le 29 avril 2024 les mots de passe par défaut universels ou facilement devinables sur les produits connectés grand public et impose la publication de la durée minimale de mises à jour de sécurité ; cette obligation reste toutefois limitée au marché britannique et ne couvre pas tous les appareils. Le FBI a par ailleurs alerté en juin 2025 sur des boîtiers de streaming, cadres photo numériques et projecteurs livrés avec des logiciels malveillants ou infectés lors de l'installation d'applications hors magasins officiels. Enfin, le rapport Consumer Cyber Readiness 2026 de la GCA (avec Consumer Reports et Aspen Digital) indique que seulement 48 % des adultes américains activent les mises à jour automatiques. Le volet mise au rebut rappelle que la simple suppression d'une application n'efface pas les données (position de l'ICO) : sauvegarde, déconnexion des comptes, désassociation des appareils et réinitialisation d'usine sont nécessaires avant don, vente ou recyclage. | [https://globalcyberalliance.org/news/how-to-secure-connected-devices/](https://globalcyberalliance.org/news/how-to-secure-connected-devices/) |
| OPENSSF-SLSA-GENERATOR-VERIFIER-TRANSITION | Open Source Security Foundation (OpenSSF) | 2026-12-09 | International – écosystème open source (Linux Foundation) | OPENSSF-SLSA-GENERATOR-VERIFIER-TRANSITION | Annonce de transition de l'écosystème OpenSSF concernant l'avenir des projets slsa-github-generator et slsa-verifier, outils de référence pour la génération et la vérification d'attestations de provenance SLSA dans les chaînes CI/CD GitHub Actions. Le contenu de l'article n'a pas pu être récupéré (page réduite à un menu de navigation), de sorte que l'analyse repose sur l'intitulé et sur le contexte connu de ces projets : ces composants permettent de produire des attestations de provenance non falsifiables et de les vérifier avant déploiement, et constituent un maillon clé des exigences de sécurité de la chaîne d'approvisionnement logicielle (SLSA, EO 14028 et directives associées, futures exigences de SBOM et d'attestation). Une annonce de « prochain chapitre » implique généralement un changement de mainteneur, une réarchitecture ou un remplacement par des mécanismes natifs de la plateforme, avec un risque de rupture de support pour les pipelines qui en dépendent. À ce stade, aucune échéance, aucun CVE ni aucun indicateur de compromission n'est fourni par la source. | [https://openssf.org/blog/2026/12/09/the-next-chapter-what-comes-after-slsa-github-generator-and-slsa-verifier/](https://openssf.org/blog/2026/12/09/the-next-chapter-what-comes-after-slsa-github-generator-and-slsa-verifier/) |
| MSFT-AI-REGULATION-WHITEPAPER-2026 | Microsoft (livre blanc) ; analyse et réactions de l'ITIF, de la Carnegie Mellon University et de Nol8 | 2026-12-09 | États-Unis (niveau fédéral) avec volet de coopération internationale | MSFT-AI-REGULATION-WHITEPAPER-2026 | Microsoft publie un livre blanc de 65 pages contenant cinq recommandations pour encadrer l'IA : limitation du développement et de l'usage des « capacités d'IA les plus dangereuses » ; adoption de règles de sûreté incluant des évaluations gouvernementales avant mise sur le marché ; prévention des usages malveillants via une extension du principe KYC (know-your-customer) aux clients cloud accédant à des modèles ; renforcement des capacités de réponse aux incidents ; coopération internationale accrue. Le contexte est celui d'une pression croissante des laboratoires de premier plan (OpenAI, Anthropic) en faveur d'un « rythme » de développement maîtrisé, après des pauses volontaires d'entraînement par renforcement, et d'un accord volontaire signé avec la Maison-Blanche pour des tests gouvernementaux préalables à la diffusion des modèles de frontière. Les experts interrogés soulignent trois angles morts : le risque que l'État désigne de facto les gagnants de la course à l'IA via la définition de « capacité dangereuse » et les listes d'entreprises approuvées ; le financement des évaluations obligatoires (fiscalité, capacité budgétaire des agences, attrition des talents) ; et le risque de capture réglementaire si les évaluations sont autofinancées par les laboratoires eux-mêmes. L'ITIF rappelle que des mécanismes existants (KYC bancaire, dispositifs sectoriels) peuvent être réutilisés plutôt que de créer un cadre entièrement nouveau. Pour les organisations, ce débat annonce une probable superposition d'obligations : évaluations pré-déploiement, traçabilité des clients cloud, notification d'incidents liés à l'IA et exigences de coopération transfrontalière. | [https://www.healthcareinfosecurity.com/microsofts-ai-regulation-push-faces-practical-hurdles-a-33664](https://www.healthcareinfosecurity.com/microsofts-ai-regulation-push-faces-practical-hurdles-a-33664) |
| FSMB-AUTONOMOUS-AI-OVERSIGHT-DRAFT | Federation of State Medical Boards (FSMB) – groupe de travail sur la régulation de l'IA dans l'exercice de la médecine | 2026-12-09 | États-Unis – niveau étatique (medical boards) avec articulation fédérale (FDA) | FSMB-AUTONOMOUS-AI-OVERSIGHT-DRAFT | La FSMB, qui fédère les conseils médicaux étatiques américains, publie des recommandations préliminaires sur l'encadrement de l'IA autonome réalisant des tâches relevant de l'exercice de la médecine. Calendrier : commentaires publics ouverts jusqu'au 7 février 2027, recommandations finales soumises aux délégués en avril 2027. Le texte n'exige pas de licence médicale pour les outils d'IA eux-mêmes, mais propose une répartition des responsabilités : validation fédérale de la performance revendiquée (FDA le cas échéant), autorité des États sur les modalités de déploiement et d'usage par les patients et cliniciens, et compétence des conseils médicaux étatiques sur les plaintes, la supervision quotidienne des titulaires de licence et la responsabilité clinique. L'encadrement serait proportionné au risque : un simple renouvellement d'ordonnance exige moins de contrôle qu'un nouveau diagnostic ou une nouvelle prescription, et l'IA ne devrait pas accomplir de fonctions à haut risque (prescription de substances contrôlées) sans implication d'un clinicien. La FSMB propose un registre national partagé des outils d'IA par fonction clinique, enregistrant le lieu de déploiement, le développeur, l'organisation déployante, les titulaires de licence responsables et les données de performance (événements indésirables, quasi-accidents), sur le modèle du National Practitioner Data Bank et du Physician Data Center, avec notification des conseils en cas de suspension, restriction ou retrait dans un État. Le texte relève aussi l'hétérogénéité des sandbox réglementaires : six États ont adopté des lois créant des sandbox IA pouvant toucher la santé, mais seul l'Utah a approuvé et publié des pilotes (renouvellements/renouvellements d'ordonnances pour maladies chroniques, plans de kinésithérapie augmentés par IA), le pilote de prescription de 2024 ayant été contesté par le conseil médical de l'État. | [https://www.healthcareinfosecurity.com/state-medical-boards-group-proposing-stronger-ai-oversight-a-33661](https://www.healthcareinfosecurity.com/state-medical-boards-group-proposing-stronger-ai-oversight-a-33661) |
| US-SENATE-CYBER-LAW-HOLD | Congrès des États-Unis – Sénat (article de presse, source non accessible) | 2026-12-09 | États-Unis – niveau fédéral | US-SENATE-CYBER-LAW-HOLD | Visibilité très limitée : le contenu de l'article n'a pas pu être récupéré, la page étant bloquée par un service de protection anti-attaques (Cloudflare) renvoyant une page d'erreur. L'analyse ne peut donc s'appuyer que sur l'intitulé, qui évoque une loi de cybersécurité dont l'adoption a été débloquée par la levée d'un « hold » sénatorial, et la possibilité que des sénateurs démocrates rendent à l'avenir cette procédure plus difficile. En pratique, un « hold » est une prérogative informelle permettant à un sénateur de retarder un texte par consentement unanime ; la controverse porte vraisemblablement sur l'usage de cette prérogative et sur d'éventuelles représailles procédurales. Aucun numéro de texte, aucune disposition substantielle, aucun acteur nommé ni échéance ne peut être confirmé à partir de la source disponible. Toute conclusion sur le contenu de la loi serait spéculative et ne doit pas être reprise dans une analyse CTI. | [https://databreaches.net/2026/12/09/one-hold-fixed-this-cybersecurity-law-senate-democrats-may-make-that-harder/](https://databreaches.net/2026/12/09/one-hold-fixed-this-cybersecurity-law-senate-democrats-may-make-that-harder/) |
| RUSI-COMMENTARY-2026-12-09-GOVTECH-FINANCE | RUSI (Royal United Services Institute) – think tank de défense et de sécurité, Londres | 2026-12-09 | Royaume-Uni / portée mondiale (G20, BRI, FSB) | RUSI-COMMENTARY-2026-12-09-GOVTECH-FINANCE | Commentaire de politique publique sur l'incapacité des gouvernements et régulateurs à suivre le rythme de trois mutations technologiques simultanées dans la finance. (1) IA : le sondage automatisé de logiciels et de systèmes IT par des agents IA découvre des vulnérabilités plus vite que l'industrie de la cybersécurité ne peut les corriger, y compris dans les socles logiciels des systèmes de paiement et de banque ; parallèlement, le financement en capital et en dette des modèles et data centers IA pèse sur les rendements obligataires souverains. (2) Quantique : la bascule de l'anticipation vers l'attente d'un ordinateur quantique utile à moins de dix ans rend crédible le « Q-day » (cassage des protocoles asymétriques par l'algorithme de Shor) et, surtout, le problème HNDL (harvest now, decrypt later) : le trafic chiffré intercepté aujourd'hui sera déchiffré demain, ce qui impose une migration post-quantique des systèmes bancaires. (3) Crypto-actifs : les cryptomonnaies, sans être macroéconomiquement significatives, constituent une masse de pouvoir d'achat permettant de contourner l'architecture de confiance entre gouvernements et banques correspondantes, et facilitent le blanchiment et l'évasion de sanctions ; les stablecoins offrent de nouvelles opportunités de seigneuriage (exigence de détention de T-bills courts pour USDT, forme de contrôle de la courbe des taux). Le texte souligne le dilemme réglementaire entre sécurité et progrès : aucun régulateur ne veut « marcher devant une voiture avec un drapeau rouge », mais tous ont vu la violence des krachs. La thèse centrale : l'État ne peut pas dicter les termes du débat technologique mais fixe les termes de la réponse sociologique — débat public, investissement, institutions renforcées. | [https://www.rusi.org/explore-our-research/publications/commentary/can-government-keep-impact-technology-global-finance](https://www.rusi.org/explore-our-research/publications/commentary/can-government-keep-impact-technology-global-finance) |
| RET2LIBC-2026-12-09-SYNTHID-TEXT-KEY-RECOVERY | Chercheur indépendant (blog ret2libc) ; implémentation concernée : Hugging Face Transformers (support SynthID-Text) | 2026-12-09 | Mondial (bibliothèque open source) ; implications UE (AI Act, obligations de transparence et de marquage des contenus générés) | RET2LIBC-2026-12-09-SYNTHID-TEXT-KEY-RECOVERY | Recherche offensive sur le tatouage statistique des textes générés par LLM, motivé à l'origine par la conformité réglementaire (preuve d'origine du contenu, redevabilité, transparence). SynthID-Text, algorithme le plus déployé (Google, Anthropic) et intégré à Hugging Face Transformers depuis la v4.46.0, repose sur une clé secrète orientant la sélection des tokens : un détecteur détenant la même clé peut ensuite établir si un texte a été tatoué, et seul le détenteur de la clé devrait pouvoir produire ou détecter le filigrane. Le post démontre que, du fait de l'implémentation dans Transformers, environ deux paragraphes (~500 tokens) suffisent à récupérer l'intégralité du jeu de clés. Un attaquant peut alors rédiger son propre texte et faire classifier celui-ci comme « watermarked » par le détecteur de la victime. La faille tient à un écart d'implémentation : Transformers n'applique pas l'échantillonnage par tournoi décrit dans l'article Nature 2024, mais repondère directement les probabilités candidat par candidat (probs = probs * (1 + g - g_mass)) pour chaque clé ; les g-values sont des bits pseudo-aléatoires issus du hachage contexte + token candidat + clé, indexés dans une table précalculée. La détection fait la moyenne des g-values (≈0,5 pour du texte non tatoué, sensiblement au-dessus pour du texte tatoué). Conséquence : toute chaîne de production tatouant les sorties d'un modèle via le support SynthID-Text de Transformers est affectée, ce qui sape la valeur probante du filigrane comme mécanisme de conformité et de traçabilité. | [https://www.ret2libc.com/posts/SynthID-Text-Text-Key-Recovery/](https://www.ret2libc.com/posts/SynthID-Text-Text-Key-Recovery/) |
| EU-CSAR-TRILOGUE-7-2026-12-08 | Conseil de l'UE (présidence irlandaise), Parlement européen, Commission européenne – 7e trilogue | 2026-12-09 | Union européenne | EU-CSAR-TRILOGUE-7-2026-12-08 | Échec du septième trilogue (réunion du 8 décembre 2026) sur le règlement CSAR (« Chat Control 2.0 »), proposé par la Commission en mai 2022 pour prévenir le grooming et la diffusion de matériel d'abus sexuel sur mineurs (CSAM) via de nouvelles obligations imposées aux fournisseurs de services en ligne. Blocage principal : le périmètre du balayage des communications privées. Les États membres veulent pérenniser le régime de détection volontaire ; le Parlement exige de restreindre les recherches aux suspects. Le Parlement a proposé de maintenir l'exemption de scanning jusqu'à son expiration prévue en 2028 tout en adoptant le reste du texte ; les États ont refusé, gelant de fait des mesures pourtant consensuelles (réglages de confidentialité limitant les contacts non sollicités, avertissements et confirmations lors de l'envoi ou de l'ouverture d'images de nu, création d'un centre européen d'identification et de retrait des contenus sur les sites publics). Le régime intérimaire (UE) 2026/1881, dit « Chat Control 1.0 », reste en vigueur jusqu'au 3 avril 2028 : scanning volontaire sous conditions, avec exclusion explicite des communications chiffrées de bout en bout. Débats sur l'efficacité et la proportionnalité : selon Patrick Breyer, 52 % des ~220 000 signalements NCMEC reçus en 2025 par l'office fédéral de police criminelle allemand (BKA) n'étaient pas pénalement pertinents au regard du droit allemand ; une lettre ouverte de 696 experts en cybersécurité et vie privée de 35 pays (au 8 décembre) alerte sur les faux positifs et l'atteinte à la confidentialité du chiffrement de bout en bout. Le Conseil s'est réuni le 10 décembre ; une reprise est possible en 2027 sous présidence lituanienne. | [https://cyberinsider.com/eu-chat-control-2-negotiations-end-without-agreement/](https://cyberinsider.com/eu-chat-control-2-negotiations-end-without-agreement/) |
| GUARDIAN-OPINION-2026-12-10-AU-PRIVACY-PENALTIES | The Guardian – tribune d'opinion de Justin Warren ; contexte : cyberattaques Woolworths et déclarations du ministre fédéral de la cybersécurité Tony Burke | 2026-12-09 | Australie (Commonwealth) | GUARDIAN-OPINION-2026-12-10-AU-PRIVACY-PENALTIES | Tribune critique sur la politique australienne de protection des données, écrite dans le sillage de la deuxième cyberattaque subie par Woolworths en une semaine et de la panne prolongée de ses achats en ligne. L'auteur constate que les entreprises australiennes continuent de stocker plus de données personnelles que nécessaire, que les protections sont trop faibles et que les conséquences des défaillances sont trop rares et trop légères. Il oppose la rapidité d'adoption de la loi interdisant les réseaux sociaux aux moins de 16 ans — votée sans réelle consultation — à la lenteur des réformes du Privacy Act, réduites à des ajustements marginaux (tort privé pour atteinte grave à la vie privée) après des décennies de demandes. Les principes australiens de protection de la vie privée imposent déjà la minimisation, mais les contrôles de conformité sont insuffisants : l'auteur réclame des régulateurs correctement financés pour auditer avant la violation, des sanctions rapides et proportionnées à la gravité et à la récurrence des manquements, avec escalade pour les récidivistes, et la fermeture des lacunes législatives. Il plaide pour que les données difficiles à changer (date de naissance, adresse) soient protégées au même niveau que les numéros de carte bancaire, et pour l'application de la responsabilité produit aux logiciels, qui sont construits et non naturels. Le texte cite les propos du ministre Tony Burke sur des attaquants plus rapides que jamais, en soulignant que la question est celle de l'origine des vulnérabilités. | [https://www.theguardian.com/business/commentisfree/2026/dec/10/australians-are-sick-and-tired-of-handing-over-data-to-companies-that-cant-be-trusted-its-time-for-tougher-penalties](https://www.theguardian.com/business/commentisfree/2026/dec/10/australians-are-sick-and-tired-of-handing-over-data-to-companies-that-cant-be-trusted-its-time-for-tougher-penalties) |
| LEMONDE-2026-12-09-FR-AI-EVALUATION | Autorités françaises (gouvernement / ministère chargé du numérique et de l'IA) | 2026-12-09 | France (dans le cadre du règlement européen sur l'IA) | LEMONDE-2026-12-09-FR-AI-EVALUATION | Article du Monde annonçant un renforcement de la capacité française d'évaluation des nouveaux modèles d'IA face aux dangers qu'ils présentent. Le contenu complet n'est pas accessible (page de vérification anti-robot), l'analyse repose donc sur le titre et le contexte : la France cherche à se doter de moyens d'évaluation technique (tests de sécurité, benchmarks, red teaming) des modèles avant et après leur mise sur le marché, dans le prolongement des obligations du règlement européen sur l'IA (modèles à usage général, systèmes à haut risque) et de la création d'instances nationales de supervision. L'enjeu est double : disposer d'une expertise souveraine pour ne pas dépendre uniquement des évaluations des fournisseurs, et peser dans les discussions européennes sur les seuils de calcul, les codes de bonnes pratiques et les modalités d'accès des autorités aux modèles. | [https://www.lemonde.fr/pixels/article/2026/12/09/face-aux-dangers-de-l-ia-la-france-renforce-sa-capacite-d-evaluation-des-nouveaux-modeles_6819824_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/09/face-aux-dangers-de-l-ia-la-france-renforce-sa-capacite-d-evaluation-des-nouveaux-modeles_6819824_4408996.html) |
| LEMONDE-2026-12-09-LT-KILO-INVESTIGATION | Autorité judiciaire lituanienne (parquet / services d'enquête) | 2026-12-09 | Lituanie (avec implications UE : pratiques commerciales trompeuses, DSA, publicité en ligne) | LEMONDE-2026-12-09-LT-KILO-INVESTIGATION | Article du Monde signalant l'ouverture par la justice lituanienne d'une enquête sur l'entreprise Kilo au sujet de publicités pour des produits « minceur ». Le contenu complet n'est pas accessible (page de vérification anti-robot) ; l'analyse est donc limitée au titre et au contexte. Le dossier relève a priori des pratiques commerciales trompeuses et de la publicité mensongère pour des produits de perte de poids, secteur historiquement exposé aux allégations santé non étayées, aux témoignages fabriqués et aux tunnels de conversion agressifs. L'angle « pixels » du Monde suggère une dimension de diffusion publicitaire en ligne (régies, réseaux sociaux, influenceurs), qui croise le règlement européen sur les services numériques (DSA) et les obligations de transparence publicitaire. | [https://www.lemonde.fr/pixels/article/2026/12/09/publicites-pour-des-produits-minceur-la-justice-lituanienne-ouvre-une-enquete-sur-l-entreprise-kilo_6819813_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/09/publicites-pour-des-produits-minceur-la-justice-lituanienne-ouvre-une-enquete-sur-l-entreprise-kilo_6819813_4408996.html) |
| LEMONDE-2026-12-09-FR-NANCY-CRYPTO-SCAM-VERDICT | Tribunal judiciaire de Nancy (juridiction pénale française) | 2026-12-09 | France | LEMONDE-2026-12-09-FR-NANCY-CRYPTO-SCAM-VERDICT | Article du Monde rapportant la condamnation, par la justice française à Nancy, de quatre hommes à des peines de trois à dix ans de prison dans une affaire d'escroquerie aux cryptomonnaies. Le contenu complet n'est pas accessible (page de vérification anti-robot) ; l'analyse se limite donc au titre et au contexte. La décision illustre la réponse pénale française aux fraudes aux actifs numériques (fausses plateformes d'investissement, faux conseillers, « pig butchering », usurpation d'identité d'acteurs légitimes), qui combinent ingénierie sociale, blanchiment via crypto-actifs et parfois réseaux transfrontaliers. L'échelle des peines prononcées (jusqu'à dix ans) signale une qualification criminelle pour au moins une partie des faits et une volonté de sanction exemplaire. | [https://www.lemonde.fr/pixels/article/2026/12/09/escroquerie-aux-cryptomonnaies-a-nancy-quatre-hommes-condamnes-a-des-peines-de-trois-a-dix-ans-de-prison_6819782_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/09/escroquerie-aux-cryptomonnaies-a-nancy-quatre-hommes-condamnes-a-des-peines-de-trois-a-dix-ans-de-prison_6819782_4408996.html) |

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Services postaux et logistique (entreprise publique australienne)** | Australia Post | Noms, adresses postales, adresses e-mail, numéros de téléphone, dates de naissance, informations salariales, noms de fonds de superannuation, informations d'emploi. Non compromis selon l'organisation : coordonnées bancaires, données de carte de crédit, numéros de dossier fiscal, passeports et permis de conduire. | 5300000 | [https://securityaffairs.com/205106/data-breach/5-3-million-people-affected-by-australia-post-data-breach.html](https://securityaffairs.com/205106/data-breach/5-3-million-people-affected-by-australia-post-data-breach.html)<br>[https://beyondmachines.net/event_details/australia-post-confirms-data-breach-affecting-over-five-million-customers-and-staff-e-a-b-c-w/gD2P6Ple2L](https://beyondmachines.net/event_details/australia-post-confirms-data-breach-affecting-over-five-million-customers-and-staff-e-a-b-c-w/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117757424847905917](https://infosec.exchange/@beyondmachines1/117757424847905917)<br>[https://www.pickr.com.au/news/2026/australia-post-identifies-its-own-breach](https://www.pickr.com.au/news/2026/australia-post-identifies-its-own-breach)<br>[https://mastodon.social/@pickr/117758998780108082](https://mastodon.social/@pickr/117758998780108082) |
| **Services financiers et fabrication high-tech (Asie)** | Groupe financier asiatique et fabricant high-tech affilié (sociétés sœurs d'un même groupe) | Systèmes de fichiers et partages réseau chiffrés, bases de données, sauvegardes et journaux d'événements supprimés ; exfiltration de données revendiquée dans le cadre d'une double extorsion (menace de publication sur le dark web). | Inconnu | [https://www.security.com/threat-intelligence/emperador-ransomware-pivots-affiliate](https://www.security.com/threat-intelligence/emperador-ransomware-pivots-affiliate) |
| **Éditeur logiciel / services cloud (SaaS, infrastructure-as-code)** | HashiCorp (Terraform Cloud) | Non communiqué à ce stade. Périmètre potentiel : jetons d'API, variables sensibles et états Terraform, données de comptes utilisateurs de la plateforme. | Inconnu | [https://www.bleepingcomputer.com/news/security/hashicorp-confirms-terraform-cloud-breach-suspends-services/](https://www.bleepingcomputer.com/news/security/hashicorp-confirms-terraform-cloud-breach-suspends-services/) |
| **Éducation (enseignement supérieur)** | Baker University (Baldwin City, Kansas) | Documents exfiltrés du système d'information de l'université (données personnelles d'étudiants, d'anciens étudiants et de personnels, non détaillées publiquement). | 34000 | [https://databreaches.net/2026/12/09/kansas-attorney-general-settles-data-breach-lawsuit-with-baker-university-for-50000/](https://databreaches.net/2026/12/09/kansas-attorney-general-settles-data-breach-lawsuit-with-baker-university-for-50000/) |
| **Services financiers / traitement des paiements** | Trois prestataires de paiement (passerelle britannique, plateforme d'orchestration espagnole, agrégateur russe) et huit organisations en aval | Numéros de carte de paiement (737 793 uniques, 400 250 valides), cryptogrammes CVV (184 965), données personnelles associées permettant le profilage des victimes (hameçonnage, ingénierie sociale). | 737793 | [https://astig.ph/ai-hackers-stole-737793-card-numbers-230-dollars-2026/](https://astig.ph/ai-hackers-stole-737793-card-numbers-230-dollars-2026/) |
| **Grande distribution alimentaire et services postaux/logistiques (Australie)** | Woolworths (distribution alimentaire, ~40 % des ventes de détail) et Australia Post — Australie | Noms, coordonnées, adresses électroniques et postales, données de compte client, historiques de commandes (Woolworths) ; données clients et données RH du personnel, dont identifiants internes (Australia Post). Le périmètre exact et l'authenticité des volumes annoncés restent à confirmer. | 19000000 | [https://social.i47i.cc/@i47i/statuses/01M9EFT5N0C90MC93GDJF6R5HE](https://social.i47i.cc/@i47i/statuses/01M9EFT5N0C90MC93GDJF6R5HE)<br>[https://www.theguardian.com/australia-news/2026/dec/10/tony-burke-warns-of-new-era-of-cyber-attacks-as-woolworths-online-shopping-outage-enters-third-day](https://www.theguardian.com/australia-news/2026/dec/10/tony-burke-warns-of-new-era-of-cyber-attacks-as-woolworths-online-shopping-outage-enters-third-day)<br>[https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount](https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount) |
| **Éditeur de logiciels d'infrastructure / cloud (groupe IBM)** | HashiCorp (groupe IBM) — HCP Terraform / Terraform Cloud | Secrets cloud, jetons GitHub, identifiants de release et matériel de signature logicielle (confirmé) ; fichiers d'état Terraform, configurations d'infrastructure et identifiants clients (non confirmé à ce stade). | Inconnu | [https://thecybersecguru.com/news/hashicorp-ci-compromise-terraform-signing-keys/](https://thecybersecguru.com/news/hashicorp-ci-compromise-terraform-signing-keys/)<br>[https://mastox.eu/@thecybersecguru/117757948881783750](https://mastox.eu/@thecybersecguru/117757948881783750) |
| **Enseignement supérieur et recherche médicale** | University of Rochester — serveur de recherche REDCap (New York, États-Unis) | Noms, adresses électroniques, numéros de téléphone, dates de naissance, antécédents médicaux, diagnostics, informations sur les traitements, données d'inscription aux études et données d'essais cliniques (revendiqué, non confirmé). | 3400000 | [https://beyondmachines.net/event_details/university-of-rochester-investigates-potential-data-breach-involving-medical-research-records-6-k-p-u-h/gD2P6Ple2L](https://beyondmachines.net/event_details/university-of-rochester-investigates-potential-data-breach-involving-medical-research-records-6-k-p-u-h/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117757896736255848](https://infosec.exchange/@beyondmachines1/117757896736255848) |
| **Fabrication de matériel informatique et électronique grand public** | MSI (Micro-Star International) — fabricant de cartes mères, cartes graphiques et PC gaming | Non communiqué à ce stade : données internes, propriété intellectuelle, code source ou éléments de firmware potentiellement concernés, sous réserve de confirmation. | Inconnu | [https://infonewscyber.fr/info/cyberattaque-msi-suspecte-une-nouvelle-intrusion-dans-ses-systemes-5e57b66a73d2b2e3](https://infonewscyber.fr/info/cyberattaque-msi-suspecte-une-nouvelle-intrusion-dans-ses-systemes-5e57b66a73d2b2e3)<br>[https://infosec.exchange/@infonewscyber/117757878919633991](https://infosec.exchange/@infonewscyber/117757878919633991) |
| **Multi-secteurs : armement civil, réseaux sociaux, santé, services aux syndicats, pharmaceutique et dispositifs médicaux** | Multiples : SIG Sauer, Odnoklassniki, Steele Memorial Medical Center, prestataire logiciel de syndicats américains, Tolmar Pharmaceuticals, Freudenberg Medical | Données hétérogènes selon les jeux : identifiants, adresses électroniques, données personnelles et professionnelles, données de santé et de recherche clinique, données RH et adhésions syndicales. Authenticité et périmètre non confirmés. | 44031982 | [https://defcon.social/@darkeye/117757762096480406](https://defcon.social/@darkeye/117757762096480406) |
| **Services financiers — crédit à la consommation et produits de crédit** | Avant LLC — société de technologie financière (crédits à la consommation), Chicago | Numéros de sécurité sociale, documents d'identité officiels, numéros de comptes bancaires et de routage, informations de carte de crédit Avant, identifiants clients internes, noms, dates de naissance, numéros de téléphone, adresses électroniques et postales. | 10986148 | [https://beyondmachines.net/event_details/avant-reports-data-breach-affecting-nearly-11-million-individuals-following-vendor-credential-compromise-g-l-7-l-c/gD2P6Ple2L](https://beyondmachines.net/event_details/avant-reports-data-breach-affecting-nearly-11-million-individuals-following-vendor-credential-compromise-g-l-7-l-c/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117757660752331503](https://infosec.exchange/@beyondmachines1/117757660752331503) |
| **Services financiers — plateforme d'investissement en ligne** | Hargreaves Lansdown — plateforme d'investissement en ligne (Royaume-Uni) | Noms, dates de naissance, numéros d'assurance nationale, coordonnées et informations de compte incluant les soldes. Coordonnées bancaires, pièces d'identité et mots de passe non concernés selon l'entreprise. | 2200000 | [https://www.theguardian.com/business/2026/dec/09/hackers-hargreaves-lansdown-client-data-cyber-attack](https://www.theguardian.com/business/2026/dec/09/hackers-hargreaves-lansdown-client-data-cyber-attack) |
| **Industrie manufacturière / équipements (ascenseurs, escalators, stationnement automatisé)** | Hyundai (activités ascenseurs, escalators et systèmes de stationnement automatisés) | Plans et blueprints d'ingénierie (ascenseurs, escalators, systèmes de stationnement automatisés), contrats internes, documents financiers. Données non vérifiées à ce stade. | 1,1 To de données revendiquées | [https://go.darkwebsonar.io/v0idix-mastodon](https://go.darkwebsonar.io/v0idix-mastodon)<br>[https://infosec.exchange/@darkwebsonar/117757411868042487](https://infosec.exchange/@darkwebsonar/117757411868042487) |
| **Grande distribution / retail et services financiers associés** | Woolworths Group | Confirmé (premier incident) : nom, prénom, date de naissance, adresse, e-mail, téléphone, numéro de carte Everyday Rewards. Non concernés selon l'entreprise : données de carte bancaire, coordonnées bancaires, mots de passe. Non confirmé : données éventuellement dérobées sur les systèmes additionnels isolés le 9 décembre. | 14000000 | [https://michaelwest.com.au/from-your-shopping-basket-to-insurance-risk-woolworths-knows](https://michaelwest.com.au/from-your-shopping-basket-to-insurance-risk-woolworths-knows)<br>[https://mastodon.social/@peoplearepower/117759058032104736](https://mastodon.social/@peoplearepower/117759058032104736)<br>[https://www.helpnetsecurity.com/2026/12/09/woolworths-data-breach-online-shopping/](https://www.helpnetsecurity.com/2026/12/09/woolworths-data-breach-online-shopping/)<br>[https://infosec.exchange/@edwardk/117757326414184586](https://infosec.exchange/@edwardk/117757326414184586) |
| **Restauration rapide, assurance et services financiers / bureau de crédit** | KFC Corporation, Yum! Brands / Taco Bell, Liberty Mutual, TransUnion (revendications multiples) | Données revendiquées non vérifiées : volumes de données internes (KFC, Yum! Brands/Taco Bell), numéros de sécurité sociale, dossiers de projets d'assurance, photos de domiciles de clients (Liberty Mutual), données de TransUnion non précisées. | KFC : 239 Go revendiqués ; Yum! Brands / Taco Bell : 3,22 To et 1 419 788 SSN revendiqués ; Liberty Mutual : 165 014 dossiers d'assurance et 257 063 photos de domiciles revendiqués ; TransUnion : volume non précisé | [https://defcon.social/@darkeye/117757220194166891](https://defcon.social/@darkeye/117757220194166891) |
| **Services financiers / émetteur de cartes de crédit (Corée du Sud)** | Hyundai Card | Numéros de compte bancaire chiffrés, noms complets des propriétaires de commerces, numéros de téléphone mobile et fixe, adresses résidentielles et professionnelles, adresses e-mail, noms de commerces et taux d'accumulation de points. Non compromis selon l'entreprise : numéros d'enregistrement de résidents et enregistrements de paiement par carte. | ≈800 000 marchands | [https://beyondmachines.net/event_details/hyundai-card-reports-data-breach-affecting-800000-south-korean-merchants-u-z-6-u-w/gD2P6Ple2L](https://beyondmachines.net/event_details/hyundai-card-reports-data-breach-affecting-800000-south-korean-merchants-u-z-6-u-w/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117757188998684010](https://infosec.exchange/@beyondmachines1/117757188998684010) |
| **Services financiers / plateforme d'investissement (Royaume-Uni)** | Hargreaves Lansdown | Noms, dates de naissance, numéros d'assurance nationale (National Insurance numbers), coordonnées, informations de compte dont les soldes de portefeuille. Non compromis selon l'entreprise : coordonnées bancaires, copies de documents d'identité, mots de passe et Secure Numbers. | Non divulgué (plus de 2,2 millions de clients particuliers au total, 205 milliards de livres d'actifs sous gestion) | [https://www.theregister.com/security/2026/12/09/hargreaves-lansdown-breach-exposes-investor-details-and-holdings-balances/5315649](https://www.theregister.com/security/2026/12/09/hargreaves-lansdown-breach-exposes-investor-details-and-holdings-balances/5315649)<br>[https://infosec.exchange/@edwardk/117758271848000559](https://infosec.exchange/@edwardk/117758271848000559) |
| **Services financiers / banque (États-Unis, Texas)** | International Bank of Commerce (IBC) / société mère texane | Numéros de sécurité sociale (SSN) et détails de comptes clients. Volume exact non divulgué. | Non divulgué (« troves » de clients selon la source) | [https://therecord.media/texas-bank-cyberattack-ransomware](https://therecord.media/texas-bank-cyberattack-ransomware)<br>[https://infosec.exchange/@edwardk/117758267815221757](https://infosec.exchange/@edwardk/117758267815221757) |
| **Secteur politique / organisation partisane (Japon)** | Democratic Party for the People (Japon) | Informations personnelles d'adhérents et de sympathisants (noms et coordonnées selon la source). Détail complet non divulgué. | ≈900 adhérents et sympathisants | [https://therecord.media/japan-cyberattack-political-party](https://therecord.media/japan-cyberattack-political-party)<br>[https://infosec.exchange/@edwardk/117757336068656361](https://infosec.exchange/@edwardk/117757336068656361) |
| **Services financiers — banque de détail et d'investissement** | JPMorgan Chase | Revendiqué et non vérifié : profils clients (identité, coordonnées). Incident distinct confirmé en novembre 2026 : environ 16 000 adresses e-mail du programme de carte Reserve, données marketing issues de prestataires tiers ; aucune donnée bancaire, aucun identifiant ni mot de passe revendiqué comme exposé. | 2,7 milliards d'enregistrements revendiqués, dont environ 38 millions de profils clients selon le vendeur — chiffres non vérifiés et probablement gonflés par duplication | [https://cryptobriefing.com/jpmorgan-database-allegedly-offered-for-sale/](https://cryptobriefing.com/jpmorgan-database-allegedly-offered-for-sale/)<br>[https://infosec.exchange/@edwardk/117757336018230661](https://infosec.exchange/@edwardk/117757336018230661) |
| **Transverse — développement logiciel, gaming et communautés techniques** | Développeurs et utilisateurs de GitHub (3 560 dépôts malveillants, plus de 350 comptes) | Identifiants enregistrés dans les navigateurs, portefeuilles de cryptomonnaies, sessions de jeux et de messagerie, identifiants VPN et serveurs, configurations et clés d'outils de codage IA. | Au moins 3 560 dépôts GitHub malveillants opérés depuis plus de 350 comptes créés plusieurs mois à l'avance et activés en environ 22 heures | [https://socket.dev/blog/github-mops-stealer](https://socket.dev/blog/github-mops-stealer)<br>[https://infosec.exchange/@edwardk/117756866230902731](https://infosec.exchange/@edwardk/117756866230902731) |
| **Transverse — éditeurs logiciels et parcs de postes de travail** | Google Chrome, Mozilla Firefox et Thunderbird (utilisateurs et entreprises) | Aucune donnée compromise connue. Surface d'exposition : exécution de code côté client, évasion de sandbox et élévation de privilèges sur les postes non corrigés. | Inconnu | [https://www.securityweek.com/chrome-firefox-updates-patch-387-vulnerabilities/](https://www.securityweek.com/chrome-firefox-updates-patch-387-vulnerabilities/)<br>[https://infosec.exchange/@edwardk/117756384633097787](https://infosec.exchange/@edwardk/117756384633097787) |
| **Transverse — gouvernance, conformité et protection des données** | NIST — Privacy Framework version 1.1 (cadre de référence pour les organisations) | Aucune donnée compromise. Publication d'un cadre méthodologique volontaire. | Inconnu | [https://www.helpnetsecurity.com/2026/12/09/nist-privacy-framework-1-1-update/](https://www.helpnetsecurity.com/2026/12/09/nist-privacy-framework-1-1-update/)<br>[https://infosec.exchange/@edwardk/117755767117476957](https://infosec.exchange/@edwardk/117755767117476957) |
| **Commerce en ligne — vente de vins et spiritueux (Espagne / France)** | Decántalo (caviste en ligne espagnol actif sur le marché français) | Inconnu à ce stade. Données clients présumées concernées (identité, coordonnées, éventuellement historique de commandes) ; aucune confirmation de copie ou de diffusion. | Inconnu | [https://infonewscyber.fr/info/decantalo-les-donnees-des-clients-du-caviste-en-ligne-en-fuite-apres-u-cfeb7957d2df3e66](https://infonewscyber.fr/info/decantalo-les-donnees-des-clients-du-caviste-en-ligne-en-fuite-apres-u-cfeb7957d2df3e66)<br>[https://infosec.exchange/@infonewscyber/117758429858747157](https://infosec.exchange/@infonewscyber/117758429858747157) |
| **Biens de consommation — jeux de plein air pour enfants, vente en ligne** | Soulet (fabricant français de jeux de plein air pour enfants) | Inconnu à ce stade. Données clients présumées concernées (identité, coordonnées, éventuellement historique de commandes) ; aucune confirmation de copie ou de diffusion. | Inconnu | [https://infonewscyber.fr/info/soulet-les-donnees-clients-du-specialiste-des-jeux-pour-enfants-en-fui-0a71236bf328b6b4](https://infonewscyber.fr/info/soulet-les-donnees-clients-du-specialiste-des-jeux-pour-enfants-en-fui-0a71236bf328b6b4)<br>[https://infosec.exchange/@infonewscyber/117757190142100302](https://infosec.exchange/@infonewscyber/117757190142100302) |
| **Services financiers / Fintech (prêts personnels et cartes de crédit)** | Avant (Avant Financial Technologies, Chicago, US) | Noms combinés à un ou plusieurs des éléments suivants : numéros de sécurité sociale (SSN) et dates de naissance ; adresses e-mail, numéros de téléphone et adresses physiques ; identifiants clients internes ; données d'identification émises par l'État ; numéros de compte bancaire et de routage ; informations de cartes de crédit de marque Avant. N0n revendique en outre des rapports de crédit de demandeurs de prêts (SSN complets, historiques détaillés de comptes), des enregistrements de paiement, des communications clients, des logs de base de données de prêts et des dossiers de recouvrement. | 10986148 | [https://cyberinsider.com/avant-data-breach-11-million-people-personal-financial-information/](https://cyberinsider.com/avant-data-breach-11-million-people-personal-financial-information/)<br>[https://infosec.exchange/@edwardk/117758265823363125](https://infosec.exchange/@edwardk/117758265823363125) |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-142748** | 9.8 | N/A | TRUE | Microsoft .NET Framework 3.5, 4.6.2–4.7.2, 4.8 et 4.8.1 avec ASP.NET classique hébergé sur IIS ; Windows 10 (1607, 1809, 21H2, 22H2), Windows 11 (23H2–26H2), Windows Server 2016 à 2025 ; Exchange Server et SharePoint Server exposés via le pipeline de compilation ASP.NET | Exécution de code à distance non authentifiée par chaîne de défauts logiques (gestion de chemin héritée, réécriture d'URL de session sans cookie, injection dans la compilation VB.NET) | Exécution de code arbitraire avec les privilèges du processus worker IIS (w3wp.exe) et de l'identité du pool d'applications. Un attaquant peut lire des données sensibles, déposer des web shells, établir de la persistance, pivoter vers l'infrastructure interne (Active Directory, bases de données, partages) et, à terme, exfiltrer des données ou déployer un rançongiciel. L'exposition touche des services critiques comme Exchange, SharePoint et les portails d'accès distant, avec un risque de prise de contrôle complète de serveurs Internet-facing. | Active | Appliquer sans délai le correctif cumulatif .NET Framework de décembre 2026 (Windows Update, WSUS ou Microsoft Update Catalog) et vérifier la build sur chaque hôte ; la mise à jour du .NET Framework sous-jacent couvre IIS, Exchange Server et SharePoint Server. En attendant, restreindre l'exposition réseau des services concernés (proxy authentifié, liste d'autorisation IP), désactiver ASP.NET classique lorsqu'il n'est pas nécessaire et surveiller les journaux IIS, la télémétrie WAF et les processus enfants de w3wp.exe. Après remédiation, faire tourner les secrets applicatifs (machineKey, chaînes de connexion, comptes de pool) si une compromission est suspectée. | [https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-020/](https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-020/)<br>[https://cert.europa.eu/publications/security-advisories/2026-024/](https://cert.europa.eu/publications/security-advisories/2026-024/)<br>[https://www.nextron-systems.com/2026/12/09/nemesiis-cve-2026-142748-yara-rules-for-thor-and-thor-lite/](https://www.nextron-systems.com/2026/12/09/nemesiis-cve-2026-142748-yara-rules-for-thor-and-thor-lite/)<br>[https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)<br>[https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-draws.html](https://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-draws.html)<br>[https://thehackernews.com/2026/12/critical-microsoft-aspnet-flaw-enables.html](https://thehackernews.com/2026/12/critical-microsoft-aspnet-flaw-enables.html)<br>[https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection)<br>[https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)<br>[https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities)<br>[https://socprime.com/blog/cve-2026-142748-critical-nemesiis-rce-vulnerability-in-microsoft-iis-and-asp-net-framework/](https://socprime.com/blog/cve-2026-142748-critical-nemesiis-rce-vulnerability-in-microsoft-iis-and-asp-net-framework/)<br>[https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)<br>[https://social.vivaldi.net/@knapjack/117758930721014373](https://social.vivaldi.net/@knapjack/117758930721014373)<br>[https://www.yazoul.net/advisory/cve/cve-2026-142748-net-framework-rce-actively-exploited-poc/?utm_source=mastodon&utm_medium=social](https://www.yazoul.net/advisory/cve/cve-2026-142748-net-framework-rce-actively-exploited-poc/?utm_source=mastodon&utm_medium=social)<br>[https://t.me/vxunderground/9671](https://t.me/vxunderground/9671) |
| **CVE-2026-145705** | 7.5 | N/A | FALSE | Pilote noyau Windows HTTP.sys (http.sys) utilisé par IIS et les services web Windows ; Windows Server 2019, 2022, 2025 et versions client concernées | Lecture hors limites (out-of-bounds read) dans la construction des réponses multi-ranges HTTP/2 et HTTP/3, entraînant une divulgation de mémoire chaînable en exécution de code à distance | Divulgation de données sensibles stockées dans le cache IIS : contenu de web.config, chaînes de connexion, identifiants de bases de données et machineKey ASP.NET. La compromission de la machineKey permet de forger des ViewState et des tickets d'authentification par formulaires, puis d'exécuter des commandes avec les privilèges de l'identité du pool d'applications. La chaîne complète est évaluée à 9.8 par les chercheurs, malgré le score officiel de 7.5, ce qui souligne un risque réel de prise de contrôle de serveurs IIS exposés sur Internet. | None | Appliquer le correctif de décembre 2026 pour http.sys. En attendant, désactiver HTTP/2 et HTTP/3 au profit de HTTP/1.1, supprimer les noms courts 8.3 sur les volumes hébergeant des fichiers de configuration, activer runAllManagedModulesForAllRequests lorsque c'est compatible, et ne pas stocker de machineKey explicite dans web.config (préférer les clés générées automatiquement ou un coffre de secrets). Faire tourner les secrets applicatifs si une fuite est suspectée et surveiller les requêtes Range multipartes en HTTP/2/3. | [https://cert.europa.eu/publications/security-advisories/2026-024/](https://cert.europa.eu/publications/security-advisories/2026-024/)<br>[https://thehackernews.com/2026/12/iis2bleed-researchers-turn-75-rated.html](https://thehackernews.com/2026/12/iis2bleed-researchers-turn-75-rated.html)<br>[https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection)<br>[https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/](https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/)<br>[https://securityaffairs.com/205069/hacking/iis2bleed-how-an-http-2-crash-in-windows-became-remote-code-execution-on-iis.html](https://securityaffairs.com/205069/hacking/iis2bleed-how-an-http-2-crash-in-windows-became-remote-code-execution-on-iis.html)<br>[https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities)<br>[https://socprime.com/blog/cve-2026-145705-iis2bleed-vulnerability-enables-information-disclosure-and-remote-code-execution-on-microsoft-iis-servers/](https://socprime.com/blog/cve-2026-145705-iis2bleed-vulnerability-enables-information-disclosure-and-remote-code-execution-on-microsoft-iis-servers/)<br>[https://www.grep.tips/articles/iis2bleed-aspnet-machinekey-leak](https://www.grep.tips/articles/iis2bleed-aspnet-machinekey-leak) |
| **CVE-2026-139934** | 9.8 | N/A | TRUE | Microsoft Azure API Management (APIM), niveaux Classic | Vulnérabilité non précisée dans la source, exploitée activement (catégorie à confirmer via l'avis Microsoft) | L'exploitation peut compromettre la passerelle d'API et, par ricochet, les services backend qu'elle expose : interception ou manipulation de trafic, accès non autorisé aux API, vol de clés d'abonnement et de secrets, voire pivot vers d'autres ressources Azure. Le risque est d'autant plus élevé que les API exposées véhiculent souvent des données métier sensibles. | Active | Appliquer les mises à jour et mesures d'atténuation Microsoft pour les niveaux Classic d'APIM, faire tourner les clés d'abonnement et secrets associés, restreindre l'exposition réseau des points de terminaison et envisager une migration vers des niveaux APIM modernes. Surveiller les journaux APIM et l'activité Azure pour détecter toute exploitation. | [https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html](https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html)<br>[https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/)<br>[https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/](https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/)<br>[https://securityaffairs.com/205030/security/microsoft-december-patch-tuesday-fixes-1329-vulnerabilities-including-two-zero-days.html](https://securityaffairs.com/205030/security/microsoft-december-patch-tuesday-fixes-1329-vulnerabilities-including-two-zero-days.html) |
| **CVE-2026-145693** | 9.3 | N/A | TRUE | Microsoft Exchange Server (Outlook on the Web / Outlook Web Access) | Neutralisation incorrecte des entrées lors de la génération de pages web (cross-site scripting) permettant l'usurpation d'identité sur le réseau | Exécution de code dans la session navigateur de la victime, permettant à l'attaquant de lire et d'envoyer des courriels en son nom, d'exfiltrer des informations sensibles et de préparer des attaques ultérieures (hameçonnage interne, mouvements latéraux). L'exploitation ne nécessite aucune authentification préalable et repose sur une simple interaction de la victime avec le message. | Active | Appliquer les mises à jour Exchange de décembre 2026, vérifier et réactiver la mitigation temporaire sur chaque serveur (elle ne revient pas automatiquement), et planifier le décommissionnement ou la migration des serveurs Exchange 2016/2019. Révoquer les sessions OWA suspectes et réinitialiser les identifiants des comptes compromis. | [https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html](https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html)<br>[https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/)<br>[https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/](https://krebsonsecurity.com/2026/12/microsoft-patches-1300-flaws-warns-of-exchange-zero-day/)<br>[https://securityaffairs.com/205030/security/microsoft-december-patch-tuesday-fixes-1329-vulnerabilities-including-two-zero-days.html](https://securityaffairs.com/205030/security/microsoft-december-patch-tuesday-fixes-1329-vulnerabilities-including-two-zero-days.html) |
| **CVE-2026-135312** | 6.8 | N/A | FALSE | Microsoft Windows 11 24H2 et versions ultérieures, Windows Server 2025 (composant Narrateur) | Contournement d'authentification via un chemin ou canal alternatif, permettant une élévation de privilèges par attaque physique | Contournement de l'écran de verrouillage et exécution de code dans le contexte du compte de connexion Windows, nécessitant toutefois un accès physique à la machine. Risque limité aux postes accessibles physiquement par un attaquant. | Theoretical | Appliquer la mise à jour Windows de décembre 2026 sur les systèmes Windows 11 24H2+ et Server 2025, restreindre l'accès physique aux postes sensibles et désactiver l'option de connexion par compte Microsoft à l'écran de verrouillage lorsque cela est possible. | [https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html](https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html) |
| **CVE-2026-20961** | 7.2 | N/A | FALSE | Microsoft Entra Connect Sync | Autorisation incorrecte permettant à un attaquant authentifié d'élever ses privilèges sur le réseau | Prise de contrôle d'un compte cloud privilégié à partir d'un compte on-premises, permettant la création de comptes backdoor, la lecture de données sensibles et la modification des paramètres de sécurité du tenant. | Theoretical | Appliquer la mise à jour de décembre 2026, restreindre strictement les droits de modification et de suppression sur les comptes synchronisés, surveiller les changements d'attributs d'ancrage et auditer les rôles privilégiés du tenant. | [https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html](https://thehackernews.com/2026/12/microsoft-patches-record-1329-security.html) |
| **CVE-2026-118158** | N/A | N/A | FALSE | Microsoft Exchange Server | Exécution de code à distance non authentifiée via le traitement des pièces jointes de courriel | Exécution de code arbitraire non authentifiée sur le serveur de messagerie, avec un risque de compromission complète du serveur Exchange et de pivot vers l'annuaire et les boîtes aux lettres. | None | Appliquer la mise à jour Exchange de décembre 2026, filtrer les pièces jointes à risque au niveau de la passerelle de messagerie et surveiller les processus enfants anormaux des services Exchange. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-116709** | N/A | N/A | FALSE | Microsoft Windows Hyper-V | Exécution de code à distance contre l'hyperviseur | Exécution de code à distance contre l'hyperviseur, avec un risque d'évasion de la frontière de virtualisation et de compromission de l'ensemble des machines virtuelles hébergées, y compris les secrets protégés par VBS. | None | Appliquer la mise à jour Windows de décembre 2026 sur les hôtes Hyper-V et les postes avec fonctionnalités de virtualisation activées, restreindre l'accès administratif aux hyperviseurs et surveiller les processus hôtes. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-116711** | N/A | N/A | FALSE | Microsoft Windows Hyper-V | Exécution de code à distance contre l'hyperviseur | Compromission potentielle de l'hyperviseur et, par extension, de toutes les machines virtuelles hébergées et des secrets protégés par la virtualisation. | None | Appliquer la mise à jour Windows de décembre 2026, restreindre l'exposition des services de gestion Hyper-V et surveiller les hôtes de virtualisation. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-116713** | N/A | N/A | FALSE | Microsoft Windows Hyper-V | Élévation de privilèges dans la frontière de virtualisation | Élévation de privilèges permettant potentiellement de contourner les protections basées sur la virtualisation et d'accéder à des secrets ou à des contextes privilégiés de l'hôte. | None | Appliquer la mise à jour Windows de décembre 2026 et restreindre les privilèges d'accès aux composants de virtualisation. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-122804** | N/A | N/A | FALSE | Microsoft Visio (volet d'aperçu Office) | Exécution de code à distance déclenchée par le volet d'aperçu | Exécution de code sur le poste de l'utilisateur dès l'aperçu du document, avec les privilèges de la victime, pouvant mener à une compromission complète du poste. | None | Appliquer la mise à jour Office de décembre 2026, désactiver le volet d'aperçu pour les formats à risque et bloquer les pièces jointes Visio non sollicitées. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-130143** | N/A | N/A | FALSE | Microsoft PowerPoint (volet d'aperçu Office) | Exécution de code à distance déclenchée par le volet d'aperçu | Exécution de code sur le poste de la victime dès l'aperçu de la présentation, avec les privilèges de l'utilisateur. | None | Appliquer la mise à jour Office de décembre 2026, désactiver le volet d'aperçu pour les formats à risque et filtrer les pièces jointes PowerPoint non sollicitées. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-130228** | N/A | N/A | FALSE | Microsoft PowerPoint (volet d'aperçu Office) | Exécution de code à distance déclenchée par le volet d'aperçu | Exécution de code sur le poste de la victime dès l'aperçu de la présentation, avec les privilèges de l'utilisateur. | None | Appliquer la mise à jour Office de décembre 2026, désactiver le volet d'aperçu pour les formats à risque et filtrer les pièces jointes PowerPoint non sollicitées. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-130273** | N/A | N/A | FALSE | Microsoft Outlook (volet de lecture / aperçu) | Exécution de code à distance déclenchée par la fonctionnalité d'aperçu | Exécution de code sur le poste de la victime dès l'affichage du message, avec les privilèges de l'utilisateur. | None | Appliquer la mise à jour Office de décembre 2026, désactiver le volet de lecture pour les expéditeurs externes et renforcer le filtrage antispam. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-141671** | N/A | N/A | FALSE | Microsoft Windows Text Shaping (rendu de texte utilisé par les applications Office et le volet d'aperçu) | Exécution de code à distance via le rendu de texte déclenché par l'aperçu | Exécution de code sur le poste de la victime lors du rendu de texte d'un document malveillant, avec les privilèges de l'utilisateur. | None | Appliquer la mise à jour Windows de décembre 2026, désactiver le volet d'aperçu pour les documents issus d'Internet et filtrer les pièces jointes suspectes. | [https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/](https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/) |
| **CVE-2026-126124** | 10.0 | N/A | FALSE | Ivanti IT Service Management (ITSM) — Cloud 2026.3.x < 2026.3.1.3 ; On-Prem 2025.3, 2025.4, 2026.1, 2026.2 sans le correctif de novembre 2026 | Désérialisation de données non fiables conduisant à une exécution de code à distance non authentifiée (CWE-502) | Exécution de code arbitraire à distance avec les privilèges du service ITSM, sans compte préalable : vol de données, modification de tickets et de configurations, mouvement latéral vers l'annuaire et les systèmes internes, installation de persistance. L'exposition d'ITSM sur Internet en fait une cible de choix pour les campagnes opportunistes et les groupes ransomware. | Active | Appliquer le correctif éditeur (Nov 2026 Security Patch pour l'On-Prem, version 2026.3.1.3 pour le Cloud) sans délai ; restreindre l'accès à l'interface ITSM par liste blanche d'adresses IP ou VPN ; limiter les communications sortantes des serveurs ITSM ; surveiller les journaux HTTP et les exécutions PowerShell ; en l'absence de correctif immédiat, placer l'instance hors exposition Internet. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/)<br>[https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html)<br>[https://securityaffairs.com/205120/hacking/attackers-target-critical-ivanti-itsm-vulnerability-after-disclosure.html](https://securityaffairs.com/205120/hacking/attackers-target-critical-ivanti-itsm-vulnerability-after-disclosure.html) |
| **CVE-2026-141275** | 9.8 | N/A | FALSE | Ivanti Virtual Traffic Manager (vTM) versions antérieures à 22.9R7 | Contournement d'authentification administrateur (CWE-287) | Prise de contrôle totale de l'appliance : modification des règles de routage et de répartition de charge, interception ou déroutement de trafic, déploiement de certificats malveillants, accès aux backends applicatifs internes. | None | Mettre à jour vers 22.9R7 ; en attendant, restreindre l'accès aux adresses IP de confiance et maintenir le panneau d'administration sur une interface interne dédiée ; activer la MFA sur les comptes administrateur et journaliser les accès. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/)<br>[https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| **CVE-2026-142393** | N/A | N/A | FALSE | Ivanti Virtual Traffic Manager (vTM) versions antérieures à 22.9R7 | Exécution de commandes système après authentification (injection de commandes) | Exécution arbitraire de commandes sur l'appliance, installation de persistance, exfiltration de configurations et de secrets, utilisation de l'équipement comme rebond vers les réseaux internes. | None | Mettre à jour vers 22.9R7, restreindre et journaliser les accès administrateur, appliquer le moindre privilège sur les comptes d'administration et surveiller les exécutions de commandes sur les appliances. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/)<br>[https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| **CVE-2026-126125** | 8.8 | N/A | FALSE | Ivanti IT Service Management (ITSM) — Cloud 2026.3.x < 2026.3.1.3 ; On-Prem 2025.3, 2025.4, 2026.1, 2026.2 sans correctif de novembre 2026 | Injection SQL (SQLi) nécessitant une authentification | Accès non autorisé à la base de données sous-jacente : lecture et modification de données, contournement de contrôles d'accès, potentiellement exécution de commandes selon les privilèges du compte de service. | None | Appliquer le correctif éditeur, restreindre l'exposition d'ITSM, imposer la MFA sur les comptes utilisateurs, surveiller les requêtes anormales et appliquer le moindre privilège au compte de service base de données. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/) |
| **CVE-2026-126126** | 8.8 | N/A | FALSE | Ivanti IT Service Management (ITSM) — Cloud 2026.3.x < 2026.3.1.3 ; On-Prem 2025.3, 2025.4, 2026.1, 2026.2 sans correctif de novembre 2026 | Injection SQL (SQLi) nécessitant une authentification | Lecture ou modification non autorisée de données de la base ITSM, contournement des contrôles d'accès applicatifs, atteinte à la confidentialité et à l'intégrité des données de service desk. | None | Appliquer le correctif éditeur, restreindre l'accès réseau à ITSM, imposer la MFA, surveiller les requêtes SQL anormales et limiter les privilèges du compte de service base de données. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/) |
| **CVE-2026-126127** | 8.8 | N/A | FALSE | Ivanti IT Service Management (ITSM) — Cloud 2026.3.x < 2026.3.1.3 ; On-Prem 2025.3, 2025.4, 2026.1, 2026.2 sans correctif de novembre 2026 | Injection SQL (SQLi) nécessitant une authentification | Accès non autorisé aux données ITSM, modification de tickets ou de configurations, atteinte à la confidentialité et à l'intégrité des données, pivot potentiel vers d'autres systèmes connectés. | None | Appliquer le correctif éditeur, restreindre l'exposition d'ITSM, imposer la MFA, surveiller les requêtes SQL et appliquer le moindre privilège sur les comptes de service. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1704/) |
| **CVE-2026-120171** | 10.0 | N/A | FALSE | SAP Commerce Cloud — déploiements avec modules yForms activés et configuration exposant le composant | Contrôle d'accès défaillant permettant des opérations non authentifiées (CWE-306/CWE-862) | Modification non autorisée du contenu et des données de la boutique en ligne, atteinte à l'intégrité du site e-commerce, possibilité d'injection de contenu malveillant ou de manipulation des transactions selon la configuration. | None | Appliquer le patch release 2211-jdk21.21, reconstruire et redéployer les applications, désactiver les modules yForms non nécessaires, restreindre l'exposition réseau du composant et surveiller les modifications de contenu. | [https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| **CVE-2026-120164** | 10.0 | N/A | FALSE | SAP BTP Kyma Runtime — API Gateway, versions 3.12.1 et antérieures | Contournement d'autorisation dû au chevauchement de règles APIRule v2 (CWE-863) | Accès non authentifié en lecture et en écriture aux données des applications backend, contournement complet du contrôle d'accès de la plateforme, atteinte à la confidentialité et à l'intégrité des données métier. | None | Mettre à jour vers 3.12.2, revoir et simplifier les règles APIRule v2 pour éviter les chevauchements, restreindre l'exposition des services et surveiller les accès non authentifiés aux backends. | [https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| **CVE-2026-142511** | 9.9 | N/A | FALSE | WatchGuard System Manager (WSM) — logiciel de gestion centralisée des pare-feu Firebox | Accès non authentifié à des données de configuration sensibles et au magasin d'identifiants (CWE-306) | Divulgation de la configuration de sécurité et des identifiants stockés, modification des paramètres de gestion, possibilité de prise de contrôle des pare-feu gérés et donc de la politique de filtrage du SI. | None | Appliquer les correctifs WSM en plus de ceux de Fireware OS, restreindre l'accès au service de gestion par liste blanche d'adresses IP, réinitialiser les identifiants exposés et surveiller les modifications de configuration des Firebox. | [https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html](https://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| **CVE-2026-109113** | 8.5 | N/A | FALSE | GitLab Community Edition (CE) et Enterprise Edition (EE) — 18.1 avant 19.4.12, 19.5 avant 19.5.10, 19.6 avant 19.6.3 | Contrôle d'autorisation incorrect (CWE-863) permettant l'exécution de code dans des pipelines de merge request | Exécution de code dans un contexte de pipeline privilégié, accès à des secrets CI/CD et à des runners protégés, altération des artefacts de build, compromission potentielle de la chaîne d'approvisionnement logicielle. | None | Mettre à jour vers 19.4.12, 19.5.10 ou 19.6.3 ; faire tourner les secrets CI/CD exposés ; restreindre l'usage des runners protégés ; auditer les pipelines exécutés depuis la divulgation. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1695/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1695/)<br>[https://cvefeed.io/vuln/detail/CVE-2026-109113](https://cvefeed.io/vuln/detail/CVE-2026-109113) |
| **CVE-2026-130526** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Restriction incorrecte des références d'entités externes XML (XXE, CWE-611) | Lecture de fichiers locaux du serveur, accès à des services internes via SSRF, divulgation d'informations sensibles (identifiants, configurations), déni de service par expansion d'entités. | None | Appliquer les correctifs Adobe (ColdFusion 2023.27 / 2025.15), désactiver les entités externes XML, restreindre l'exposition des serveurs ColdFusion et surveiller les requêtes contenant des déclarations DOCTYPE/ENTITY. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-136785** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Contrôle incorrect de la génération de code — injection de code (CWE-94) | Exécution de code arbitraire dans le contexte du service ColdFusion, installation de webshell, accès aux données applicatives et pivot vers les systèmes internes. | None | Appliquer les correctifs Adobe, restreindre l'exposition des serveurs ColdFusion, désactiver les fonctionnalités d'évaluation dynamique non nécessaires et surveiller la création de fichiers .cfm/.cfc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-136790** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Validation d'entrée incorrecte (CWE-20) | Comportement applicatif détourné, possibilité d'injection ou de contournement de contrôle, atteinte à l'intégrité des données traitées par ColdFusion. | None | Appliquer les correctifs Adobe, renforcer la validation des entrées côté application et WAF, restreindre l'exposition des serveurs ColdFusion et surveiller les requêtes malformées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-136791** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Contrôle d'autorisation incorrect (CWE-863) | Accès non autorisé à des fonctionnalités ou données protégées, élévation de privilèges applicative, atteinte à la confidentialité et à l'intégrité des données. | None | Appliquer les correctifs Adobe, revoir le modèle de rôles et permissions, restreindre l'exposition des interfaces d'administration et surveiller les accès privilégiés. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-138008** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Cross-site scripting réfléchi (XSS, CWE-79) | Exécution de script dans le contexte de l'application, vol de cookies de session, hameçonnage interne, actions non autorisées au nom de la victime. | None | Appliquer les correctifs Adobe, renforcer l'échappement des sorties et la CSP, filtrer les entrées au WAF et restreindre l'accès aux interfaces d'administration. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-138009** | N/A | N/A | FALSE | Adobe ColdFusion 2023 (antérieur à 2023.27) et ColdFusion 2025 (antérieur à 2025.15) | Contrôle incorrect de la génération de code — injection de code (CWE-94) | Exécution de code arbitraire sur le serveur, installation de webshell, accès aux données applicatives, mouvement latéral vers les systèmes internes. | None | Appliquer les correctifs Adobe, restreindre l'exposition des serveurs ColdFusion, limiter les droits d'écriture du compte de service et surveiller l'intégrité des fichiers web. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1703/)<br>[https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-adobe-products-could-allow-for-arbitrary-code-execution_2026-151) |
| **CVE-2026-136270** | 7.8 | N/A | FALSE | GNU C Library (glibc) versions 2.2 à 2.44, distributions Ubuntu et Debian | Élévation de privilèges locale via la variable d'environnement OUTPUT_CHARSET | Un attaquant local disposant d'un accès shell peut obtenir les privilèges root via des binaires setuid. Les serveurs et postes Ubuntu/Debian sont concernés. Les systèmes Alpine/musl ne sont pas affectés sauf si glibc est installé. | Theoretical | Appliquer les mises à jour libc6 (Ubuntu 26.10, 26.04 LTS, 24.04 LTS, 22.04 LTS ; Debian 13, 12) et redémarrer les systèmes. Pour les environnements non patchables, exécuter les tâches non fiables dans des conteneurs ou VM sans binaires setuid. Vérifier les versions de glibc et planifier un redémarrage. | [https://thehackernews.com/2026/12/26-year-old-glibc-flaw-could-let-local.html](https://thehackernews.com/2026/12/26-year-old-glibc-flaw-could-let-local.html)<br>[https://thefactum.ai/articles/6790d31b-6589-4449-aca5-c1d80cbe723a](https://thefactum.ai/articles/6790d31b-6589-4449-aca5-c1d80cbe723a) |
| **CVE-2026-125690** | 10.0 | N/A | FALSE | TeamViewer Remote, TeamViewer Tensor, TeamViewer ONE (clients desktop Windows/macOS/Linux, mobiles Android/iOS, legacy et SDK Android) | Chaîne de vulnérabilités menant à une exécution de code à distance non authentifiée | Un attaquant distant peut prendre le contrôle des endpoints vulnérables, déployer des malwares, voler des données, établir de la persistance et se déplacer latéralement. Les systèmes derrière un firewall ou NAT restent exposés via l'infrastructure cloud TeamViewer. | Theoretical | Mettre à jour les clients TeamViewer vers les versions corrigées (15.84.7 pour desktop, versions mobiles associées, builds legacy). Pour les systèmes non patchables, arrêter le service ou bloquer les connexions sortantes vers TeamViewer. La restriction cloud réduit l'exposition mais ne corrige pas le code vulnérable. | [https://fieldeffect.com/blog/teamviewer-critical-rce-vulnerability-chain](https://fieldeffect.com/blog/teamviewer-critical-rce-vulnerability-chain)<br>[https://socprime.com/blog/cve-2026-125690-critical-teamviewer-vulnerability-chain-enables-unauthenticated-remote-code-execution/](https://socprime.com/blog/cve-2026-125690-critical-teamviewer-vulnerability-chain-enables-unauthenticated-remote-code-execution/) |
| **CVE-2026-114938** | N/A | N/A | FALSE | Belden-Nac versions 7.0.0.1 et antérieures, pare-feux Belden TBF-800V versions antérieures à 1.3.3 ; OpenJDK / Oracle Java SE | Exécution de code arbitraire à distance (RCE) de type Java4Shell | Un attaquant distant peut exécuter du code arbitraire sur les systèmes vulnérables, compromettre la confidentialité, l'intégrité et la disponibilité des applications. Les produits Belden exposés peuvent servir de point d'entrée dans les réseaux OT/IT. | Active | Appliquer les correctifs Belden (Belden-Nac et TBF-800V) et mettre à jour Java vers une version corrigée. Pour les systèmes non patchables, restreindre l'accès réseau et désactiver les fonctionnalités Java dangereuses. Surveiller les tentatives d'exploitation. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1706/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1706/)<br>[https://www.recordedfuture.com/blog/november-2026-cve-landscape](https://www.recordedfuture.com/blog/november-2026-cve-landscape) |
| **CVE-2026-133968** | N/A | N/A | FALSE | MONAI Label | Zero-day (type non précisé) | Compromission d'un serveur universitaire, avec risque d'accès non autorisé aux données de recherche et aux ressources computationnelles. Les environnements MONAI Label exposés peuvent être ciblés. | Active | Appliquer les mises à jour disponibles pour MONAI Label. Restreindre l'accès réseau aux interfaces MONAI Label. Surveiller les activités anormales sur les serveurs concernés. | [https://www.recordedfuture.com/blog/november-2026-cve-landscape](https://www.recordedfuture.com/blog/november-2026-cve-landscape) |
| **CVE-2026-41940** | N/A | N/A | FALSE | cPanel | Vulnérabilité exploitée pour la récolte d'identifiants | Vol de credentials et accès non autorisé aux panneaux d'administration cPanel, pouvant mener à la compromission de sites web et de serveurs. | Active | Appliquer les correctifs cPanel. Révoquer et renouveler les credentials exposés. Activer l'authentification multifacteur et surveiller les accès anormaux. | [https://www.recordedfuture.com/blog/november-2026-cve-landscape](https://www.recordedfuture.com/blog/november-2026-cve-landscape) |
| **CVE-2026-95406** | N/A | N/A | FALSE | Google Pixel toutes versions sans le correctif du 7 décembre 2026 | Élévation de privilèges (multiples vulnérabilités : CVE-2026-95406, CVE-2026-95407, CVE-2026-95465) | Un attaquant peut élever ses privilèges sur l'appareil, potentiellement accéder à des données sensibles ou compromettre le système. Les appareils non patchés sont concernés. | None | Appliquer le bulletin de sécurité Pixel du 7 décembre 2026. Vérifier les versions et déployer les correctifs OTA. Pour les appareils non patchables, restreindre l'usage à des réseaux de confiance. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1692/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1692/) |
| **CVE-2026-124866** | N/A | N/A | FALSE | Firefox ESR < 115.47, Firefox ESR < 153.9, Firefox < 161.0.1, Firefox < 162, Thunderbird ESR < 153.9, Thunderbird < 162 | Multiples vulnérabilités : exécution de code arbitraire à distance, élévation de privilèges, déni de service, contournement de politique de sécurité | Un attaquant peut exploiter ces vulnérabilités via des pages web ou des emails malveillants pour exécuter du code, élever ses privilèges ou provoquer un déni de service. Les utilisateurs de Firefox et Thunderbird non patchés sont concernés. | None | Mettre à jour Firefox et Thunderbird vers les versions corrigées (Firefox 162, Firefox ESR 153.9, Thunderbird 162, Thunderbird ESR 153.9, Firefox 161.0.1). Vérifier les versions et activer les mises à jour automatiques. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1693/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1693/) |
| **CVE-2026-147478** | N/A | N/A | FALSE | Mattermost Server (11.7.x < 11.7.16, 11.10.x < 11.10.5, 11.11.x < 11.11.5, 12.0.x < 12.0.3, 12.1.x < 12.1.1) et Mattermost Desktop App (< 6.2.6, 6.4.x < 6.4.1, 6.5.x < 6.5.2) | Multiples vulnérabilités (atteinte à la confidentialité des données, problème de sécurité non spécifié) | Divulgation potentielle de messages, fichiers et métadonnées d'utilisateurs ; compromission de la confidentialité des échanges internes ; risque d'escalade selon la nature exacte des failles non détaillées. | None | Appliquer les correctifs Mattermost (Server 11.7.16, 11.10.5, 11.11.5, 12.0.3, 12.1.1 ; Desktop 6.2.6, 6.4.1, 6.5.2), restreindre l'exposition Internet, activer le MFA et surveiller les accès anormaux. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1694/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1694/)<br>[https://mattermost.com/security-updates/](https://mattermost.com/security-updates/) |
| **CVE-2026-147852** | N/A | N/A | FALSE | Google Chrome < 159.0.8154.58 (Linux, Windows) et < 159.0.8154.59 (macOS) | Multiples vulnérabilités non spécifiées par l'éditeur (36 CVE, de CVE-2026-147852 à CVE-2026-147887) | Exécution de code arbitraire dans le contexte du navigateur, fuite d'information, contournement de la politique de sécurité et déni de service selon les CVE concernées. | None | Mettre à jour Chrome vers 159.0.8154.58 (Linux/Windows) ou 159.0.8154.59 (macOS), activer les mises à jour automatiques et restreindre l'installation d'extensions non validées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1696/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1696/)<br>[https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html) |
| **CVE-2026-141680** | N/A | N/A | FALSE | Microsoft Edge (versions antérieures au correctif du 8 décembre 2026) | Multiples vulnérabilités non spécifiées (plus de 50 CVE, de CVE-2026-141680 à CVE-2026-141735, identifiants non consécutifs) | Selon les CVE : exécution de code arbitraire dans le navigateur, divulgation d'information, contournement de politique de sécurité ou déni de service. | None | Appliquer la mise à jour Edge publiée le 8 décembre 2026, vérifier l'absence de blocage GPO des mises à jour et restreindre les extensions autorisées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1697/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1697/) |
| **CVE-2026-120781** | N/A | N/A | FALSE | Azure Arc SQL Server Extension < 1.1.3579.481 ; Azure CycleCloud 8.9.2 < 8.10.1 et < 8.11.0 ; Azure DevOps < 2025 ; Azure Functions < 3.1.549 ; Azure Kubernetes Service < v5 ; Azure SQL Database < T87 Hotfix 2 ; Microsoft Azure CLI < 2.0.0b7 | Multiples vulnérabilités : exécution de code arbitraire à distance, élévation de privilèges, déni de service à distance, contournement de politique de sécurité, atteinte à la confidentialité | Compromission de charges de travail cloud, exécution de code arbitraire, élévation de privilèges sur les plans de contrôle et de données, indisponibilité de services, fuite de données hébergées dans Azure. | None | Appliquer les correctifs MSRC pour chaque CVE, restreindre l'exposition réseau des services, révoquer les secrets exposés et renforcer la surveillance des identités Azure. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1701/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1701/)<br>[https://msrc.microsoft.com/update-guide/](https://msrc.microsoft.com/update-guide/) |
| **CVE-2026-106072** | N/A | N/A | FALSE | Node.js 22.x < 22.24.0, 24.x < 24.24.0, 26.x < 26.15.0 | Multiples vulnérabilités : déni de service à distance, atteinte à la confidentialité des données, contournement de politique de sécurité (25 CVE) | Indisponibilité de services applicatifs, fuite d'information via les API, contournement de contrôles de sécurité applicatifs. | None | Mettre à jour vers Node.js 22.24.0, 24.24.0 ou 26.15.0, reconstruire les images de conteneurs et surveiller les avis de sécurité Node.js en continu. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1705/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1705/)<br>[https://nodejs.org/en/blog/vulnerability/december-2026-security-releases](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases) |
| **CVE-2026-111480** | N/A | N/A | FALSE | curl / libcurl versions 7.16.1 à 8.23.x, antérieures à 8.24.0 | Multiples vulnérabilités : déni de service à distance, atteinte à la confidentialité, contournement de politique de sécurité (19 CVE) | Indisponibilité de services automatisés, fuite d'information lors de transferts, contournement de contrôles de sécurité (TLS, redirections, protocoles). | None | Mettre à jour vers curl 8.24.0, reconstruire les images de conteneurs, inventorier les dépendances statiques et désactiver les protocoles inutilisés. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1707/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1707/)<br>[https://curl.se/docs/security.html](https://curl.se/docs/security.html) |
| **CVE-2026-131661** | N/A | N/A | FALSE | Microsoft 365 Apps for Enterprise (32/64 bits), Microsoft Office 365 pour Mac, Office LTSC 2021/2024 (Windows et Mac), Office Online Server | Exécution de code arbitraire à distance et déni de service à distance | Compromission du poste de travail de l'utilisateur avec les privilèges de celui-ci, voire exécution de code dans le contexte de l'application Office ; un déni de service est également possible. | Theoretical | Appliquer les correctifs Microsoft (MSRC CVE-2026-131661) et mettre à jour vers les versions minimales indiquées ; restreindre l'ouverture de documents non fiables et maintenir les protections EDR et la passerelle de messagerie à jour. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1709/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1709/) |
| **CVE-2026-103566** | N/A | N/A | FALSE | Microsoft Windows 10 (1607, 1809, 21H2, 22H2), Windows 11 (24H2, 25H2, 26H1, 26H2), Windows Server 2016/2019/2022/2025 et OneDrive pour Windows | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Selon le composant concerné : exécution de code à distance, élévation de privilèges locale ou divulgation d'informations sensibles sur les systèmes Windows non corrigés. | Theoretical | Appliquer les mises à jour cumulatives de décembre 2026 (builds minimaux indiqués par le CERT-FR) et maintenir les protections réseau et EDR actives. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-122202** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation potentielle pour exécuter du code, élever des privilèges ou accéder à des données sensibles sur les systèmes non corrigés. | Theoretical | Déployer les mises à jour cumulatives Windows de décembre 2026 et vérifier l'application effective sur l'ensemble du parc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125516** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque d'exécution de code, d'élévation de privilèges ou de divulgation d'informations selon le composant visé. | Theoretical | Installer les mises à jour de sécurité Microsoft de décembre 2026 et vérifier leur application sur les serveurs et postes de travail. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125517** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation possible pour compromettre la confidentialité, élever des privilèges ou exécuter du code sur les systèmes non corrigés. | Theoretical | Appliquer les mises à jour cumulatives de décembre 2026 et contrôler leur déploiement effectif. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125519** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque de compromission des systèmes non corrigés avec exécution de code, élévation de privilèges ou fuite de données. | Theoretical | Déployer les correctifs Microsoft de décembre 2026 et vérifier la conformité du parc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125524** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Compromission potentielle des systèmes non corrigés (exécution de code, élévation de privilèges, divulgation d'informations). | Theoretical | Installer les mises à jour de sécurité de décembre 2026 et vérifier leur application sur l'ensemble du parc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125526** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation possible pour exécuter du code, élever des privilèges ou accéder à des données sensibles. | Theoretical | Appliquer les correctifs Microsoft de décembre 2026 et contrôler leur déploiement. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125527** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque de compromission des systèmes non corrigés. | Theoretical | Déployer les mises à jour de sécurité de décembre 2026 et vérifier leur application. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125529** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation potentielle pour compromettre les systèmes non corrigés. | Theoretical | Appliquer les correctifs Microsoft de décembre 2026 et vérifier la conformité du parc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125537** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque de compromission des systèmes non corrigés (exécution de code, élévation de privilèges, fuite de données). | Theoretical | Installer les mises à jour cumulatives de décembre 2026 et vérifier leur application. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125546** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation possible pour compromettre les systèmes non corrigés. | Theoretical | Appliquer les correctifs Microsoft de décembre 2026 et contrôler leur déploiement. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125576** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque de compromission des systèmes non corrigés. | Theoretical | Déployer les mises à jour de sécurité de décembre 2026 et vérifier leur application. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125577** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Exploitation potentielle pour compromettre les systèmes non corrigés. | Theoretical | Appliquer les correctifs Microsoft de décembre 2026 et vérifier la conformité du parc. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-125580** | N/A | N/A | FALSE | Microsoft Windows 10/11 et Windows Server (versions antérieures aux builds corrigés de décembre 2026) | Exécution de code arbitraire à distance, élévation de privilèges, atteinte à la confidentialité | Risque de compromission des systèmes non corrigés (exécution de code, élévation de privilèges, fuite de données). | Theoretical | Installer les mises à jour cumulatives de décembre 2026 et vérifier leur application. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1710/) |
| **CVE-2026-122185** | N/A | N/A | FALSE | Microsoft Defender for Identity, Microsoft SharePoint Server Subscription Edition, msquic/OpenSSL sous Linux | Exécution de code arbitraire à distance, déni de service à distance, contournement de la politique de sécurité | Selon le composant : exécution de code à distance, déni de service ou contournement de contrôle de sécurité sur les systèmes non corrigés. | Theoretical | Appliquer les correctifs Microsoft référencés (MSRC) et vérifier les versions minimales des produits concernés. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/) |
| **CVE-2026-122187** | N/A | N/A | FALSE | Microsoft Defender for Identity, Microsoft SharePoint Server Subscription Edition, msquic/OpenSSL sous Linux | Exécution de code arbitraire à distance, déni de service à distance, contournement de la politique de sécurité | Risque d'exécution de code, de déni de service ou de contournement de sécurité selon le composant affecté. | Theoretical | Appliquer les correctifs éditeur et vérifier les versions minimales recommandées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/) |
| **CVE-2026-125568** | N/A | N/A | FALSE | Microsoft SharePoint Server Subscription Edition et composants Microsoft associés | Exécution de code arbitraire à distance, déni de service à distance, contournement de la politique de sécurité | Exploitation potentielle pour exécuter du code, provoquer un déni de service ou contourner des contrôles de sécurité. | Theoretical | Appliquer les correctifs Microsoft de décembre 2026 et vérifier les versions minimales. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/) |
| **CVE-2026-125575** | N/A | N/A | FALSE | Composants msquic/OpenSSL sous Linux et produits Microsoft associés | Exécution de code arbitraire à distance, déni de service à distance, contournement de la politique de sécurité | Risque de déni de service, d'exécution de code ou de contournement de sécurité sur les composants non corrigés. | Theoretical | Appliquer les correctifs éditeur et mettre à jour les bibliothèques concernées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/) |
| **CVE-2026-126523** | N/A | N/A | FALSE | Produits Microsoft concernés par le bulletin du 08 décembre 2026 (Defender for Identity, SharePoint Server Subscription Edition, msquic/OpenSSL) | Exécution de code arbitraire à distance, déni de service à distance, contournement de la politique de sécurité | Exploitation potentielle pour exécuter du code, provoquer un déni de service ou contourner des contrôles. | Theoretical | Appliquer les correctifs Microsoft référencés et vérifier les versions minimales. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1711/) |
| **CVE-2026-149139** | 9.3 | N/A | FALSE | AlchemyCMS 8.4.0 à 8.4.7 (composants d'administration AttachmentSelect, PageSelect, RemoteSelect) | Cross-site scripting stocké (CWE-79) | Exécution de code JavaScript dans le contexte d'un administrateur, vol de session, réalisation d'actions d'administration non autorisées et modification de contenu du CMS. | Theoretical | Mettre à jour vers AlchemyCMS 8.4.8 ou ultérieur, assainir les entrées utilisateur, valider les noms de pièces jointes et de pages, et appliquer une politique CSP stricte. | [https://cvefeed.io/vuln/detail/CVE-2026-149139](https://cvefeed.io/vuln/detail/CVE-2026-149139) |
| **CVE-2026-149140** | 8.7 | N/A | FALSE | SGLang jusqu'à la version 1.0.0 incluse (scoring multi-items activé) | Déni de service par validation incorrecte d'index de tableau (CWE-129) | Arrêt complet du service d'inférence par un attaquant distant non authentifié, avec interruption de disponibilité pour les applications consommatrices. | Theoretical | Mettre à jour SGLang vers une version corrigée, valider multi_item_delimiter_indices avant traitement, ajouter une gestion d'erreurs robuste et restreindre l'exposition des endpoints d'inférence. | [https://cvefeed.io/vuln/detail/CVE-2026-149140](https://cvefeed.io/vuln/detail/CVE-2026-149140) |
| **CVE-2026-0342** | 8.3 | N/A | FALSE | Palo Alto Networks PAN-OS (PA-Series, VM-Series, Panorama virtual et M-Series) ; Cloud NGFW non affecté | Validation incorrecte de signature cryptographique dans l'authentification SAML (CWE-347) | Indisponibilité du pare-feu et perte de la politique de filtrage, avec risque d'accès non autorisé à des services internes depuis l'équipement compromis. | Theoretical | Appliquer les correctifs PAN-OS de l'éditeur, restreindre l'accès à l'interface de gestion et au portail d'authentification User-ID aux adresses internes de confiance, et surveiller les redémarrages anormaux. | [https://cvefeed.io/vuln/detail/CVE-2026-0342](https://cvefeed.io/vuln/detail/CVE-2026-0342) |
| **CVE-2026-95856** | 9.5 | N/A | FALSE | CircleCI MCP Server versions antérieures à 0.16.1 | Injection de commande OS (CWE-78) | Exécution de code arbitraire dans le runner CircleCI, accès aux secrets CI/CD et possibilité de compromettre la chaîne de build et de livraison logicielle. | Theoretical | Mettre à jour vers la version 0.16.1, définir REQUIRE_REQUEST_TOKEN sur les déploiements distants, restreindre l'exposition du serveur MCP et réduire les privilèges des jetons CircleCI. | [https://cvefeed.io/vuln/detail/CVE-2026-95856](https://cvefeed.io/vuln/detail/CVE-2026-95856) |
| **CVE-2026-95855** | N/A | N/A | FALSE | CircleCI MCP Server (déploiements exposant le serveur au navigateur, versions antérieures au correctif) | DNS rebinding permettant l'invocation d'outils MCP avec le PAT détenu par le serveur | Exécution d'actions CircleCI non autorisées au nom de l'utilisateur du serveur MCP, accès aux projets, pipelines et secrets accessibles avec le PAT. | Theoretical | Mettre à jour le serveur MCP CircleCI, restreindre son écoute à l'interface locale, valider strictement l'en-tête Host et les origines, et réduire les privilèges du PAT. | [https://cvefeed.io/vuln/detail/CVE-2026-95855](https://cvefeed.io/vuln/detail/CVE-2026-95855) |
| **CVE-2026-149138** | 9.1 | N/A | FALSE | FortiAuthenticator 8.0.0 à 8.0.4 et 6.6.0 à 6.6.11 | Mécanisme de récupération de mot de passe affaibli (CWE-640) | Prise de contrôle de comptes utilisateurs, accès non autorisé à l'infrastructure d'authentification et possibilité de contourner les contrôles MFA. | Theoretical | Mettre à jour FortiAuthenticator vers une version corrigée, renforcer les paramètres de récupération de mot de passe, appliquer des politiques de mots de passe robustes et surveiller les journaux d'authentification. | [https://cvefeed.io/vuln/detail/CVE-2026-149138](https://cvefeed.io/vuln/detail/CVE-2026-149138) |
| **CVE-2026-149137** | 9.8 | N/A | FALSE | FortiAnalyzer 8.0.0 à 8.0.1, 7.6.0 à 7.6.7, 7.4.0 à 7.4.11, 7.2.0 à 7.2.12 ; FortiAnalyzer Cloud 8.0.1, 7.6.0 à 7.6.7, 7.4.1 à 7.4.11, 7.2.1 à 7.2.12 ; FortiManager 8.0.0 à 8.0.1, 7.6.0 à 7.6.7, 7.4.0 à 7.4.11, 7.2.0 à 7.2.12 ; FortiManager Cloud 8.0.1, 7.6.0 à 7.6.7, 7.4.1 à 7.4.11, 7.2.1 à 7.2.12 | Traversée de répertoire (CWE-22) menant à l'exécution de code | Compromission complète des appliances de gestion FortiAnalyzer/FortiManager, avec risque de contrôle du plan de gestion réseau et de mouvements latéraux. | Theoretical | Mettre à jour vers les versions corrigées, restreindre l'exposition des interfaces d'administration, surveiller les requêtes anormales et appliquer une segmentation réseau. | [https://cvefeed.io/vuln/detail/CVE-2026-149137](https://cvefeed.io/vuln/detail/CVE-2026-149137) |
| **CVE-2026-149136** | 9.1 | N/A | FALSE | FortiAnalyzer 8.0.0, 7.6.0 à 7.6.7, 7.4.0 à 7.4.11, 7.2.0 à 7.2.12 ; FortiManager 8.0.0, 7.6.0 à 7.6.7, 7.4.0 à 7.4.11, 7.2.0 | Authentification incorrecte (CWE-287) | Accès non autorisé à FortiAnalyzer/FortiManager, manipulation de données de gestion, exfiltration d'informations et pivot potentiel vers d'autres équipements. | Theoretical | Mettre à jour vers les versions corrigées, restreindre l'accès au port oftp, surveiller les authentifications et appliquer une segmentation réseau. | [https://cvefeed.io/vuln/detail/CVE-2026-149136](https://cvefeed.io/vuln/detail/CVE-2026-149136) |
| **CVE-2026-149135** | N/A | N/A | FALSE | FortiAnalyzer et FortiManager (versions affectées non précisées dans la source) | Comparaison incorrecte menant à un déni de service | Indisponibilité des services de gestion et de journalisation, perturbation de la supervision réseau. | Theoretical | Appliquer les correctifs Fortinet dès publication, restreindre l'accès aux interfaces d'administration et surveiller la disponibilité des appliances. | [https://cvefeed.io/vuln/detail/CVE-2026-149135](https://cvefeed.io/vuln/detail/CVE-2026-149135) |
| **CVE-2026-149132** | 9.8 | N/A | FALSE | OmniRoute avant la version 3.8.52 | Injection de commande OS (CWE-78) | Exécution de commandes à distance sur le nœud serveur, compromission du service et accès potentiel aux secrets et données traitées. | Theoretical | Mettre à jour vers OmniRoute 3.8.52 ou ultérieure, assainir les arguments de sonde de version et désactiver shell:true pour execFileSync si possible. | [https://cvefeed.io/vuln/detail/CVE-2026-149132](https://cvefeed.io/vuln/detail/CVE-2026-149132) |
| **CVE-2026-149018** | N/A | N/A | FALSE | Pilote non précisé (source limitée au titre) | Injection SQL via des valeurs insérées dans le texte SQL par le pilote | Accès non autorisé à la base de données, fuite ou modification de données, voire exécution de commandes selon les privilèges du compte de base de données. | Theoretical | Mettre à jour le pilote concerné, utiliser des requêtes paramétrées, valider les entrées et restreindre les privilèges du compte de base de données. | [https://cvefeed.io/vuln/detail/CVE-2026-149018](https://cvefeed.io/vuln/detail/CVE-2026-149018) |
| **CVE-2026-147577** | 9.8 | N/A | FALSE | FortiAnalyzer 8.0.1 à 8.0.2, 7.6.8 ; FortiAnalyzer Cloud 8.0.1 à 8.0.2, 7.6.8 ; FortiManager 8.0.1 à 8.0.2, 7.6.8 ; FortiManager Cloud 8.0.1 à 8.0.2, 7.6.8 | Authentification incorrecte (CWE-287) menant à l'exécution de code | Compromission complète des appliances de gestion, contrôle du plan de gestion réseau et risque de mouvements latéraux. | Theoretical | Mettre à jour vers les versions corrigées, restreindre l'accès aux interfaces d'administration, surveiller les requêtes anormales et appliquer une segmentation réseau. | [https://cvefeed.io/vuln/detail/CVE-2026-147577](https://cvefeed.io/vuln/detail/CVE-2026-147577) |
| **CVE-2026-142388** | 8.8 | N/A | FALSE | FortiSIEM 7.5.0 | Injection de commande OS (CWE-78) | Exécution de commandes sur le serveur FortiSIEM, compromission de la plateforme de supervision et pivot potentiel vers les systèmes surveillés. | Theoretical | Mettre à jour FortiSIEM vers une version corrigée, restreindre l'accès authentifié, valider l'intégrité du système après la mise à jour et surveiller les processus. | [https://cvefeed.io/vuln/detail/CVE-2026-142388](https://cvefeed.io/vuln/detail/CVE-2026-142388) |
| **CVE-2026-142386** | 8.3 | N/A | FALSE | Fortinet FortiSIEM 7.5.0 | Contrôle d'accès inapproprié (CWE-284) | Divulgation d'informations sensibles hébergées ou traitées par la plateforme SIEM : données de télémétrie, journaux contenant des identifiants, topologie, règles de détection. Une fuite de ce type peut faciliter la cartographie du SI et la contournement des détections. | None | Mettre à jour FortiSIEM vers une version corrigée publiée par Fortinet, restreindre l'accès à la console/API aux réseaux d'administration, revoir et durcir les politiques de contrôle d'accès, limiter les privilèges des comptes authentifiés et surveiller les accès aux informations sensibles. | [https://cvefeed.io/vuln/detail/CVE-2026-142386](https://cvefeed.io/vuln/detail/CVE-2026-142386)<br>[https://fortiguard.fortinet.com/psirt/#6920](https://fortiguard.fortinet.com/psirt/#6920) |
| **CVE-2026-142383** | 9.8 | N/A | FALSE | Fortinet FortiWeb 8.0.2 à 8.0.5, 7.6.5 à 7.6.9, 7.4.10 à 7.4.12, 7.2.12 | Traversée de répertoire (CWE-22) menant à un contournement d'authentification | Prise de contrôle administrative de l'équipement de sécurité périmétrique : modification des politiques WAF, désactivation de protections, exfiltration de secrets, pivot vers les réseaux internes. Un FortiWeb compromis peut aussi servir à usurper des services exposés et à masquer des attaques en aval. | Theoretical | Mettre à jour FortiWeb vers une version corrigée fournie par Fortinet, restreindre l'accès à l'interface d'administration (liste blanche, VPN, bastion), bloquer les motifs de traversée de répertoire au niveau des équipements de bordure, valider les entrées utilisateur et surveiller les journaux d'accès administratifs. | [https://cvefeed.io/vuln/detail/CVE-2026-142383](https://cvefeed.io/vuln/detail/CVE-2026-142383)<br>[https://fortiguard.fortinet.com/psirt/#7607](https://fortiguard.fortinet.com/psirt/#7607) |
| **CVE-2026-133995** | 9.8 | N/A | FALSE | LM Studio (traitement des schémas d'outils MCP) | Injection de code (CWE-94) menant à une exécution de code à distance | Exécution de code arbitraire sur la machine hébergeant LM Studio, avec accès potentiel aux fichiers de l'utilisateur, aux secrets stockés (clés d'API de fournisseurs LLM, jetons), aux dépôts de code et au réseau interne. Point d'entrée idéal pour une compromission de poste de développeur. | Theoretical | Mettre à jour LM Studio vers la dernière version, valider rigoureusement les schémas d'outils MCP, restreindre l'exposition réseau du serveur MCP au loopback, désactiver les serveurs MCP non approuvés et surveiller les processus enfants lancés par l'application. | [https://cvefeed.io/vuln/detail/CVE-2026-133995](https://cvefeed.io/vuln/detail/CVE-2026-133995)<br>[https://www.zerodayinitiative.com/advisories/ZDI-26-1121/](https://www.zerodayinitiative.com/advisories/ZDI-26-1121/) |
| **CVE-2026-133994** | 9.1 | N/A | FALSE | LM Studio (bac à sable de plugins) | Traversée de répertoire (CWE-22) permettant la création arbitraire de fichiers | Écriture de fichiers arbitraires sur l'hôte, pouvant conduire à une exécution de code, à une persistance (scripts de démarrage, tâches planifiées) ou à l'altération de fichiers de configuration sensibles. | None | Mettre à jour LM Studio vers la dernière version, n'installer que des plugins approuvés et vérifiés, restreindre les droits du compte exécutant l'application, surveiller l'intégrité des fichiers et revoir la validation des opérations de fichiers. | [https://cvefeed.io/vuln/detail/CVE-2026-133994](https://cvefeed.io/vuln/detail/CVE-2026-133994)<br>[https://www.zerodayinitiative.com/advisories/ZDI-26-1120/](https://www.zerodayinitiative.com/advisories/ZDI-26-1120/) |
| **CVE-2026-133992** | 8.1 | N/A | FALSE | LM Studio (mécanisme d'authentification de l'identité CLI) | Utilisation d'identifiants faibles (CWE-1391) menant à un contournement d'authentification | Accès non autorisé aux fonctionnalités exposées par LM Studio, usurpation de l'identité CLI, et facilitation d'exploitations en chaîne (écriture de fichiers, exécution de code) sur le poste de l'utilisateur. | None | Mettre à jour LM Studio, imposer des identifiants forts et uniques, restreindre l'accès à la gestion de l'identité CLI, auditer régulièrement les journaux d'authentification et limiter l'exposition réseau du service. | [https://cvefeed.io/vuln/detail/CVE-2026-133992](https://cvefeed.io/vuln/detail/CVE-2026-133992)<br>[https://www.zerodayinitiative.com/advisories/ZDI-26-1119/](https://www.zerodayinitiative.com/advisories/ZDI-26-1119/) |
| **CVE-2026-95858** | 9.0 | N/A | FALSE | CircleCI MCP Server versions 0.16.1 à 0.19.1 | Authentification inappropriée (CWE-287) et liaison à une adresse IP non restreinte (CWE-1327) | Exécution de code arbitraire dans l'environnement CI/CD de l'organisation, vol de secrets de build, usurpation d'identité OIDC vers les fournisseurs cloud et compromission de la chaîne d'approvisionnement logicielle. | None | Mettre à jour vers la version 0.19.2, activer REQUIRE_REQUEST_TOKEN, lier le service au loopback, restreindre l'accès réseau au serveur MCP, révoquer les jetons exposés et auditer les pipelines exécutés. | [https://cvefeed.io/vuln/detail/CVE-2026-95858](https://cvefeed.io/vuln/detail/CVE-2026-95858)<br>[https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-xv5j-cwgj-22r4](https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-xv5j-cwgj-22r4) |
| **CVE-2026-43284** | N/A | N/A | FALSE | Noyau Linux (faille mémoire « Dirty Frag ») exploitée dans la chaîne d'évasion du bac à sable de Claude Cowork (Anthropic) | Faille mémoire du noyau Linux permettant la modification de fichiers système protégés et l'élévation de privilèges, utilisée comme maillon d'une évasion de bac à sable | Évasion du bac à sable de l'agent et exécution de code arbitraire sur le système hôte de l'utilisateur, vol de jetons OAuth et de clés privées, interception et falsification des échanges avec le fournisseur LLM, et par conséquent compromission potentielle de l'ensemble du poste de travail. | Theoretical | Appliquer les correctifs noyau pour CVE-2026-43284, mettre à jour Claude Cowork, restreindre les intégrations MCP à haut privilège et les approbations automatiques, surveiller les processus lancés par l'agent sur l'hôte et révoquer les jetons OAuth en cas de doute. | [https://www.darkreading.com/vulnerabilities-threats/linux-bug-sandbox-escape-claude-cowork](https://www.darkreading.com/vulnerabilities-threats/linux-bug-sandbox-escape-claude-cowork) |
| **CVE-2026-126959** | 4.9 | N/A | FALSE | Allegra (méthode importFile) | XXE — restriction incorrecte des références à des entités externes XML (CWE-611) | Divulgation de fichiers locaux, de secrets de configuration et de données accessibles au compte de service Allegra. Risque de pivot vers d'autres systèmes via la lecture de fichiers d'identifiants. | None | Appliquer la mise à jour Allegra 9.1.0 (notes de version : hxxps://alltena[.]com/en/resources/release-notes/release-notes-for-release-9-1-0/). Désactiver les entités externes XML dans le parseur, restreindre les droits du compte de service et surveiller les appels à importFile. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1223/](http://www.zerodayinitiative.com/advisories/ZDI-26-1223/) |
| **CVE-2026-146624** | N/A | N/A | FALSE | AWS Research and Engineering Studio (RES) < 2026.09 — module PAM ssh_keygen | Escalade de privilèges locale par suivi de lien symbolique (symlink attack) | Obtention de privilèges root sur le bureau virtuel, accès aux données d'autres utilisateurs, vol des identifiants du rôle IAM de l'instance EC2 et pivot vers les ressources AWS. | None | Mettre à jour vers RES 2026.09 (référence GHSA-mx82-rcqp-fvv8). Aucun contournement disponible. Auditer les répertoires personnels (liens symboliques ~/.ssh, entrées authorized_keys inconnues, fichiers de démarrage de shell) et examiner CloudTrail pour l'activité du rôle de l'instance EC2. | [https://aws.amazon.com/security/security-bulletins/rss/2026-211-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-211-aws/) |
| **CVE-2026-136463** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions critiques du serveur HP Advance, pouvant mener à une exécution de code à distance dans le contexte du service et à la compromission de la gestion documentaire de l'entreprise. | None | Appliquer les mises à jour HP (V1R4.0.28 pour AC Prints & Scan et Gateway, V1R4.0.31 pour Output Central), restreindre l'exposition réseau du serveur et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136464** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles du serveur, avec risque d'exécution de code à distance et de compromission de la plateforme de gestion documentaire. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136465** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles, risque d'exécution de code à distance et de compromission de la gestion des impressions et documents. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136466** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles du serveur HP Advance, avec risque d'exécution de code à distance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136467** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles, risque d'exécution de code à distance et de compromission de la plateforme. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136468** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles, risque d'exécution de code à distance sur le serveur HP Advance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136469** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Traversée de répertoire (path traversal) | Lecture de fichiers arbitraires sur le serveur, divulgation de secrets et de configurations, contribution à une chaîne d'exécution de code à distance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), filtrer les séquences de traversée au niveau WAF et restreindre l'exposition réseau. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136470** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Gestion incorrecte de la sensibilité à la casse | Contournement de contrôles d'accès ou de filtrage, accès à des fonctionnalités ou fichiers normalement protégés, contribution à une chaîne d'exploitation plus large. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), normaliser la casse au niveau du reverse proxy/WAF et restreindre l'exposition réseau. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136471** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Absence d'authentification pour une fonction critique | Accès non authentifié à des fonctions sensibles, risque d'exécution de code à distance et de compromission de la plateforme. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre l'exposition réseau et surveiller les accès non authentifiés. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136472** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Initialisation d'une ressource avec une valeur par défaut non sécurisée | Exposition de fonctionnalités ou de comptes non sécurisés par défaut, facilitant l'accès non autorisé et l'exécution de code à distance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), durcir les configurations par défaut et restreindre l'exposition réseau. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136473** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Contrôle externe du nom ou du chemin de fichier | Écriture ou lecture de fichiers arbitraires, dépôt de charges malveillantes et exécution de code à distance sur le serveur HP Advance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre les droits d'écriture du compte de service et surveiller les manipulations de chemin. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136474** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Utilisation d'une clé cryptographique codée en dur | Compromission de la confidentialité et de l'intégrité des échanges, usurpation d'identité applicative et affaiblissement des mécanismes d'authentification. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), remplacer les clés codées en dur par une gestion de secrets externe et renouveler les certificats. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136475** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Falsification de requête côté serveur (SSRF) | Reconnaissance du réseau interne, accès à des services d'administration ou de métadonnées cloud, pivot vers d'autres systèmes et contribution à l'exécution de code à distance. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), restreindre les sorties réseau du serveur et surveiller les requêtes sortantes anormales. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136476** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Allocation de ressources sans limite ni limitation de débit | Déni de service partiel ou total du serveur HP Advance, perturbation des flux d'impression et de numérisation de l'entreprise. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), mettre en place une limitation de débit et surveiller la consommation de ressources. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136477** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Allocation de ressources sans limite ni limitation de débit | Déni de service du serveur HP Advance et perturbation des services d'impression et de numérisation. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), mettre en place une limitation de débit et surveiller la consommation de ressources. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136478** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Méthode ou fonction dangereuse exposée | Exécution d'actions privilégiées ou de code à distance sur le serveur HP Advance, compromission de la plateforme de gestion documentaire. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), désactiver les méthodes non nécessaires et restreindre l'exposition réseau. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-136479** | N/A | N/A | FALSE | HP Advance AC Prints & Scan < V1R4.0.28, Output Central < V1R4.0.31, Gateway < V1R4.0.28 | Allocation de ressources sans limite ni limitation de débit | Déni de service du serveur HP Advance et perturbation des flux documentaires de l'entreprise. | None | Appliquer les correctifs HP (V1R4.0.28 / V1R4.0.31), mettre en place une limitation de débit et surveiller la consommation de ressources. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-hp-advance-products-could-allow-for-remote-code-execution_2026-150) |
| **CVE-2026-143532** | 7.8 | N/A | FALSE | Noyau Linux versions 4.11 à 7.4-rc3 (hors versions stables et builds de distribution corrigés) | Validation insuffisante des attributs de socket dans le cache de binding TCP (détournement de port) | Interception de trafic, usurpation de service légitime, manipulation des réponses applicatives et vol d'informations sensibles. Les contrôles de disponibilité classiques ne détectent pas le détournement puisque le service original continue de fonctionner. | Theoretical | Appliquer les correctifs noyau des distributions ou mettre à jour vers une version stable corrigée. En attendant, éviter d'exposer des services sur 0.0.0.0 sans listener IPv6, isoler les namespaces réseau des charges non fiables et surveiller les binds SO_REUSEPORT anormaux. | [https://socprime.com/blog/cve-2026-143532-high-severity-linux-kernel-vulnerability-enables-tcp-port-hijacking/](https://socprime.com/blog/cve-2026-143532-high-severity-linux-kernel-vulnerability-enables-tcp-port-hijacking/) |
| **CVE-2026-131530** | 6.5 | N/A | TRUE | Cisco Secure Email Gateway (physique et virtuel) — moteur Anti-Spam antérieur à 3.13.3-118 ; AsyncOS 13.0.0-392 à 16.5.0-780 listés comme affectés | Injection de code non authentifiée dans le moteur Anti-Spam | Exécution de commandes en root sur l'appliance de passerelle de messagerie, avec risque de persistance, d'exfiltration de courriels et de pivot vers le réseau interne. Un attaquant root peut effacer les preuves locales. | Active | Mettre à jour le moteur Anti-Spam vers 3.13.3-118 ou supérieur (antispamupdate ironport force / antispamupdate multiscan force) et vérifier avec antispamstatus. Aucun contournement n'existe : restreindre l'accès à l'appliance, séparer les interfaces mail et management, exporter les journaux en externe. Vérifier la compromission avec grep "System Security" system_logs et contacter Cisco TAC en cas de doute. | [https://errorbudget.io/fixes/cve-2026-131530-cisco-secure-email-gateway-antispam-code-injection](https://errorbudget.io/fixes/cve-2026-131530-cisco-secure-email-gateway-antispam-code-injection) |
| **CVE-2026-61500** | N/A | 55.00% | TRUE | Rejetto HFS (HTTP File Server) | Contournement d'authentification par forge de cookie de session administrateur | Prise de contrôle administrative du serveur de fichiers, modification ou suppression de fichiers, dépôt de contenu malveillant et pivot vers le réseau interne. | Active | Mettre à jour Rejetto HFS vers une version corrigée, restreindre l'accès à l'interface d'administration, invalider les sessions existantes et surveiller les accès non authentifiés. | [https://ioc.exchange/@ctiforecast/117758987607878353](https://ioc.exchange/@ctiforecast/117758987607878353) |
| **CVE-2026-129245** | N/A | N/A | FALSE | org.geoserver:gs-main (GeoServer) — branches 3.0.x, 2.28.x et <= 2.27.6 | Exécution de code à distance non authentifiée via chaîne de requêtes stockées WFS | Compromission du serveur GeoServer, exécution arbitraire de commandes, accès aux données géospatiales, pivot réseau et persistance. | None | Rechercher le paquet dans les arbres de dépendances, SBOM et copies vendored ; mettre à jour vers la version corrigée ; vérifier chaque WAR/JAR déployé ; si la mise à jour est impossible, appliquer les mesures de l’avis et restreindre l’exposition des endpoints WFS concernés. | [https://errorbudget.io/fixes/cve-2026-129245-org-geoserver-gs-main](https://errorbudget.io/fixes/cve-2026-129245-org-geoserver-gs-main)<br>[https://infosec.exchange/@errorbudget/117758860684402639](https://infosec.exchange/@errorbudget/117758860684402639) |
| **CVE-2026-52910** | N/A | N/A | TRUE | Noyau Linux — mécanisme reuseport de BPF | Condition de concurrence et use-after-free dans BPF reuseport | Élévation de privilèges locale jusqu’à root, compromission de l’hôte, contournement des isolations et persistance. | Active | Appliquer les mises à jour du noyau fournies par la distribution et redémarrer ; limiter les accès locaux ; surveiller le CISA KEV et les avis éditeurs ; vérifier les versions de noyau après patch. | [https://infonewscyber.fr/info/cve-2026-52910-activement-exploitee-condition-de-concurrence-liee-a-la-e332fd43c5e4c1e9](https://infonewscyber.fr/info/cve-2026-52910-activement-exploitee-condition-de-concurrence-liee-a-la-e332fd43c5e4c1e9)<br>[https://infosec.exchange/@infonewscyber/117758621159911311](https://infosec.exchange/@infonewscyber/117758621159911311) |
| **** | N/A | N/A | FALSE | Microsoft Office (multiples produits) | Multiples vulnérabilités (dont exécution de code à distance, élévation de privilèges, etc.) | Selon les vulnérabilités, exécution de code arbitraire, élévation de privilèges, divulgation d'informations, etc. | None | Appliquer les mises à jour de sécurité Microsoft Office de décembre 2026. Se référer au bulletin de sécurité de l'éditeur. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1698/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1698/) |
| **** | N/A | N/A | FALSE | Microsoft .NET (10.0, 11.0, .NET Framework 3.5 à 4.8.1, Azure Storage Blobs client library pour .NET) | Multiples vulnérabilités (exécution de code à distance, élévation de privilèges, déni de service, contournement de politique de sécurité, atteinte à la confidentialité) | Selon les vulnérabilités, exécution de code arbitraire à distance, élévation de privilèges, déni de service, etc. | None | Appliquer les mises à jour de sécurité Microsoft .NET de décembre 2026. Prioriser CVE-2026-142748. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1699/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1699/) |
| **** | N/A | N/A | FALSE | Multiples produits Microsoft (Windows, Office, etc.) | Multiples vulnérabilités | Selon les vulnérabilités, exécution de code arbitraire, élévation de privilèges, divulgation d'informations, etc. | None | Appliquer les mises à jour de sécurité Microsoft de décembre 2026. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1702/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1702/) |
| **** | N/A | N/A | FALSE | Microsoft Windows (versions non précisées dans la source) | Multiples vulnérabilités (nature non précisée dans la source) | Non déterminé en l'état ; à préciser après consultation du bulletin Microsoft associé. | None | Consulter l'avis CERTFR-2026-AVI-1700 et le MSRC, puis appliquer les correctifs Microsoft dès publication et vérifier le niveau de patch du parc Windows. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1700/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1700/) |
| **** | N/A | N/A | FALSE | Laravel Framework < 12.76.0 et < 13.46.0 | Multiples vulnérabilités : XSS, déni de service à distance, atteinte à la confidentialité, contournement de politique de sécurité | Exécution de scripts dans le navigateur des utilisateurs, vol de sessions, indisponibilité d'applications web, fuite de données applicatives. | None | Mettre à jour Laravel vers 12.76.0 ou 13.46.0, renforcer les en-têtes CSP et la validation des entrées, surveiller les avis GHSA du projet. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1708/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1708/)<br>[https://github.com/laravel/framework/security/advisories](https://github.com/laravel/framework/security/advisories) |
| **** | N/A | N/A | FALSE | gVisor releases release-20261019.0 à release-20261109.0 (composants systrap et DirectFS) | Chaîne de quatre vulnérabilités (systrap et DirectFS) permettant une évasion de conteneur et l'obtention de root sur l'hôte | Évasion de l'isolation de conteneur et accès root à l'hôte, avec compromission potentielle de l'ensemble du nœud et des charges de travail co-localisées. Les environnements mutualisés (GKE Sandbox, Cloud Run de première génération) sont particulièrement concernés. | Theoretical | Mettre à jour l'installation complète de gVisor vers release-20261130.0 ou ultérieure (runsc, shim containerd, binaires sidecar), éviter les versions épinglées sans backports de sécurité, restreindre l'exécution d'images non fiables et surveiller les accès des conteneurs aux ressources de l'hôte. | [https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html](https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html) |
| **** | N/A | N/A | FALSE | Non déterminé — contenu de l'article inaccessible | Non déterminé | Indéterminé en l'absence de contenu exploitable ; le Patch Tuesday de décembre 2026 est susceptible de corriger des vulnérabilités critiques affectant l'écosystème Microsoft. | None | Consulter le portail MSRC officiel et le catalogue CISA KEV, appliquer les correctifs critiques dans les délais recommandés et vérifier l'état de conformité du parc. | [https://thecyberthrone.in/2026/12/09/microsoft-patch-tuesday-december-2026/](https://thecyberthrone.in/2026/12/09/microsoft-patch-tuesday-december-2026/) |
| **** | N/A | N/A | FALSE | HashiCorp (Vault, Consul, Packer, providers Terraform), HCP Terraform ; écosystème GitHub (campagnes MIOU et Mops Stealer) | Compromission de la chaîne d'approvisionnement logicielle et diffusion de malware via dépôts GitHub | Vol de secrets CI/CD, de clés de signature et de tokens, risque de publication de versions malveillantes de Vault, Terraform et Consul, et infection des développeurs par des voleurs de cryptomonnaies et d'identifiants. | Active | Suspendre et révoquer les comptes bots compromis, renouveler les clés de release et de signature, activer les releases immuables, restreindre les privilèges des workflows CI et sensibiliser les développeurs aux dépôts leurres (MCP, bots de trading, outils de jeu). | [https://opensourcemalware.com/blog/the-opensourcemalwareshow-episode33](https://opensourcemalware.com/blog/the-opensourcemalwareshow-episode33) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="nestle-investigates-cyberattack-claimed-by-two-hacking-groups"></div>

## #Nestlé investigates #cyberattack claimed by two hacking groups

### Résumé

Selon BleepingComputer, Nestlé a indiqué enquêter sur une cyberattaque revendiquée par deux groupes de pirates informatiques. L'article associe l'événement à des enjeux de confidentialité et de fuite de données (mots-clés #privacy et #DataBreach). Aucun détail technique, nom d'acteur, volume de données ni vecteur d'intrusion n'est précisé dans les éléments disponibles.

---

### Analyse opérationnelle

La double revendication est un point critique : elle peut traduire soit une coopération entre deux groupes (affiliation, revente d'accès), soit une course à la crédibilité où un groupe s'attribue une intrusion réalisée par un autre. Pour le SOC, cela impose de ne pas se limiter au périmètre décrit par un seul revendicateur et de traiter l'ensemble du SI comme potentiellement touché. Les priorités techniques : revue des accès distants et des comptes de service, recherche d'exfiltration via canaux légitimes (cloud storage, messagerie), vérification de l'intégrité des sauvegardes avant toute restauration. La communication de crise doit être préparée avant la publication éventuelle d'échantillons de données, car la crédibilité de la réponse dépend de la rapidité de la première prise de parole.

---

### Implications stratégiques

Nestlé est une cible de premier choix pour les groupes d'extorsion : empreinte mondiale, chaîne d'approvisionnement étendue, données de consommateurs et propriété intellectuelle agroalimentaire à forte valeur. L'événement illustre la tendance à la revendication publique précoce, utilisée comme levier de pression avant même la confirmation de l'incident par la victime. Pour les organisations du secteur, le risque dépasse la perte de données : il touche la continuité des chaînes logistiques, la confiance des distributeurs et l'exposition réglementaire multi-juridictionnelle (RGPD, lois nationales sur la protection des données). La double revendication souligne aussi la fragmentation de l'écosystème cybercriminel et la difficulté croissante à attribuer une intrusion à un acteur unique.

---

### Recommandations

* Activer une cellule de crise restreinte et centraliser la collecte de renseignements sur les deux groupes revendicateurs
* Vérifier l'authenticité des preuves publiées avant toute communication publique
* Imposer la réinitialisation des secrets d'authentification sur les périmètres exposés (VPN, extranets fournisseurs)
* Renforcer la surveillance des sites de fuite et des canaux de messagerie utilisés par les groupes d'extorsion
* Préparer un dispositif de notification RGPD et un plan de communication client/fournisseur

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les actifs exposés (portails fournisseurs, extranets, VPN, messagerie) et les données critiques (R&D, recettes, données RH/consommateurs)
* Vérifier la couverture EDR sur les serveurs et postes, ainsi que la centralisation des journaux (AD, VPN, proxy, cloud)
* Préparer un canal de crise dédié et une liste de contacts : RSSI, direction juridique, communication, autorité de contrôle (RGPD), assureur cyber
* Tester le plan de réponse à incident par un exercice de tabletop incluant une revendication publique par un groupe de hackers

#### Phase 2 — Détection et analyse

* Surveiller les revendications sur les sites de fuite et canaux Telegram des groupes d'extorsion, ainsi que les mentions de la marque sur les forums
* Rechercher des connexions VPN/SSO anormales (géolocalisation, horaires, MFA refusé puis accepté, nouveaux appareils)
* Analyser les pics d'exfiltration sortante (volume, destinations inhabituelles, services de stockage cloud)
* Corréler les alertes DLP et les accès massifs aux partages de fichiers ou aux bases de données

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les sessions et jetons des comptes suspects, réinitialiser les secrets exposés (comptes de service, clés API)
* Isoler les segments réseau compromis et bloquer les IOC identifiés sur les pare-feux, proxys et DNS
* Activer la journalisation forensique renforcée et préserver les preuves (images disque, journaux, captures mémoire)
* Coordonner la communication externe avec la direction juridique avant toute confirmation publique

#### Phase 4 — Activités post-incident

* Réaliser une analyse post-incident (root cause, dwell time, périmètre exact des données touchées)
* Notifier les autorités et les personnes concernées selon les obligations légales applicables
* Renforcer les contrôles identifiés comme défaillants (MFA, segmentation, moindre privilège, sauvegardes immuables)
* Mettre à jour les scénarios de crise et les playbooks de revendication publique

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des webshells et des tâches planifiées persistantes sur les serveurs exposés
* Chasser les créations de comptes et élévations de privilèges récentes dans l'AD et le cloud
* Analyser les connexions sortantes vers des infrastructures d'hébergement anonymisantes (VPS, Tor, services de transfert)
* Rechercher des archives compressées récemment créées sur les serveurs de fichiers

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1657** | Exploitation financière : revendication d'une intrusion en vue d'une extorsion ou d'une vente de données |
| **T1213** | Collecte de données depuis les référentiels d'information de l'entreprise |
| **T1078** | Utilisation de comptes valides pour l'accès initial ou le mouvement latéral |

---

### Sources

* [https://www.bleepingcomputer.com/news/security/nestl-investigates-cyberattack-claimed-by-two-hacking-groups/](https://www.bleepingcomputer.com/news/security/nestl-investigates-cyberattack-claimed-by-two-hacking-groups/)


---

<div id="nemesiis-corrigez-immediatement-vos-serveurs-microsoft-iis-mer-9-dec"></div>

## NemesIIS - corrigez immédiatement vos serveurs Microsoft IIS, (mer. 9 déc.)

### Résumé

Le diary SANS ISC du 9 décembre 2026, rédigé par le handler Guy Bruneau, alerte sur le sujet « NemesIIS » et appelle à corriger immédiatement les serveurs Microsoft IIS. Le contenu détaillé de l'article n'est pas accessible dans les éléments fournis (page de blocage temporaire), de sorte que le vecteur exact, les versions affectées et les identifiants de vulnérabilité ne peuvent pas être confirmés à ce stade.

---

### Analyse opérationnelle

L'appel à corriger « immédiatement » des serveurs IIS indique une fenêtre d'exposition courte et un risque d'exploitation active. Les serveurs IIS exposés sur Internet sont une cible classique pour l'obtention d'un accès initial via des applications web mal configurées ou non corrigées, suivie du dépôt d'un web shell. Les équipes doivent prioriser l'inventaire des serveurs IIS joignables depuis Internet, l'application des correctifs hors cycle si nécessaire, et l'analyse des journaux IIS à la recherche de requêtes anormales et de processus enfants lancés par w3wp.exe. La surveillance des créations de fichiers dans les répertoires web est un contrôle à fort rendement.

---

### Implications stratégiques

Les serveurs IIS restent très répandus dans les SI d'entreprise, notamment pour les applications métier internes exposées par erreur ou les portails legacy rarement patchés. Une vulnérabilité exploitable sur cette brique crée un risque transversal, indépendant du secteur d'activité, avec un potentiel de mouvement latéral vers les bases de données applicatives. La publication d'une alerte SANS ISC de ce type signale généralement une exploitation observée dans la nature, ce qui justifie un traitement en urgence par les équipes de gestion des correctifs et un reporting au comité de sécurité.

---

### Recommandations

* Recenser sous 24 heures tous les serveurs IIS exposés sur Internet et leur état de correctifs
* Appliquer les correctifs Microsoft dès publication et redémarrer les services concernés
* Activer la journalisation détaillée IIS et la conservation centralisée des journaux
* Rechercher les web shells et les fichiers récemment créés dans les répertoires web
* Restreindre l'exposition Internet des serveurs IIS non indispensables

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier tous les serveurs Microsoft IIS exposés sur Internet et leur niveau de correctifs
* Vérifier la disponibilité des sauvegardes et la procédure de restauration des serveurs web
* Définir une fenêtre de maintenance d'urgence pour l'application des correctifs critiques
* S'assurer que les journaux IIS (access logs, failed request tracing) sont conservés et centralisés

#### Phase 2 — Détection et analyse

* Rechercher dans les journaux IIS des requêtes anormales vers des extensions ou chemins inhabituels (.aspx, .ashx, chemins courts, encodages alternatifs)
* Détecter les créations de fichiers dans les répertoires web et les modifications de web.config
* Surveiller les processus enfants lancés par w3wp.exe (cmd.exe, powershell.exe, certutil)
* Alerter sur les connexions sortantes inattendues depuis les serveurs web

#### Phase 3 — Confinement, éradication et récupération

* Appliquer immédiatement les correctifs Microsoft disponibles sur les serveurs IIS exposés
* Isoler les serveurs présentant des indicateurs de compromission et bloquer les adresses sources malveillantes
* Supprimer les fichiers suspects et révoquer les comptes utilisés par un éventuel web shell
* Activer un WAF en mode blocage sur les chemins et méthodes anormaux

#### Phase 4 — Activités post-incident

* Vérifier l'absence de persistance résiduelle (tâches planifiées, comptes créés, modules IIS malveillants)
* Documenter la chronologie et le périmètre d'exposition
* Revoir le processus de gestion des correctifs pour les serveurs exposés
* Mettre à jour les règles de détection et les signatures WAF

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des web shells connus et des fichiers récemment modifiés dans les répertoires web
* Analyser les chaînes de requêtes HTTP contenant des encodages suspects ou des traversées de répertoire
* Corréler les accès aux serveurs IIS avec les campagnes d'exploitation observées sur Internet
* Rechercher des connexions persistantes vers des infrastructures de commande et contrôle

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploitation d'une application publique exposée sur Internet (serveur web IIS) |
| **T1505.003** | Installation d'un web shell sur un serveur web compromis |
| **T1059** | Exécution de commandes via l'interpréteur du serveur web |

---

### Sources

* [https://isc.sans.edu/diary/rss/33592](https://isc.sans.edu/diary/rss/33592)


---

<div id="chasse-aux-menaces-avec-lapi-graphql-analytics-de-cloudflare-mer-9-dec"></div>

## Chasse aux menaces avec l'API GraphQL Analytics de Cloudflare, (mer. 9 déc.)

### Résumé

Le diary SANS ISC du 9 décembre 2026, rédigé par le handler Guy Bruneau, présente le threat hunting à l'aide de l'API GraphQL Analytics de Cloudflare. L'article décrit l'usage de cette interface analytique pour interroger les jeux de données de trafic et d'événements de sécurité collectés par Cloudflare. Le détail des requêtes n'est pas accessible dans les éléments fournis.

---

### Analyse opérationnelle

L'intérêt opérationnel est direct : l'API GraphQL Analytics permet d'agréger de gros volumes de journaux HTTP, WAF et DNS sans extraction massive, ce qui rend la chasse aux menaces exploitable par un SOC de taille moyenne. Les cas d'usage immédiats sont la détection de scanners, de campagnes de credential stuffing (pics de 401/403/429), de fuzzing de chemins (volume de 404) et de changements de répartition géographique du trafic. Deux prérequis techniques conditionnent la réussite : un jeton API en lecture seule dédié et une rétention de journaux suffisante. Les requêtes efficaces doivent être versionnées dans une bibliothèque partagée pour être rejouées lors d'incidents.

---

### Implications stratégiques

La généralisation des CDN et reverse proxies place l'opérateur cloud au cœur de la posture de détection : les journaux périphériques deviennent une source de vérité pour l'analyse d'exposition, alors que les journaux internes seuls sont aveugles au trafic bloqué en amont. Les organisations qui n'exploitent pas ces données accumulent un angle mort sur les campagnes de reconnaissance et de bourrage d'identifiants visant leurs services publics. La maîtrise de ces API constitue donc un avantage défensif mesurable, mais crée aussi une dépendance à un fournisseur unique, à arbitrer dans la stratégie d'architecture de sécurité.

---

### Recommandations

* Créer un jeton API Cloudflare en lecture seule dédié aux requêtes analytiques
* Étendre la rétention des journaux Cloudflare au-delà de la valeur par défaut
* Construire une bibliothèque de requêtes GraphQL réutilisables pour les cas d'usage prioritaires
* Intégrer les résultats dans le SIEM pour corrélation avec les journaux d'authentification internes
* Documenter les coûts et limites de l'API avant industrialisation

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Vérifier que les journaux Cloudflare (HTTP, DNS, WAF, firewall) sont exportés et conservés au-delà de la rétention par défaut
* Créer un jeton API en lecture seule dédié aux requêtes analytiques GraphQL
* Documenter les schémas GraphQL disponibles et les jeux de données utiles (httpRequestsAdaptiveGroups, firewallEventsAdaptive)
* Définir les cas d'usage de chasse prioritaires : scanners, user-agents anormaux, pics de 403/404, géographies inhabituelles

#### Phase 2 — Détection et analyse

* Exécuter des requêtes GraphQL agrégées sur les volumes de requêtes par ASN, pays et user-agent
* Détecter les pics de codes 401/403/429 révélateurs de brute force ou de credential stuffing
* Identifier les chemins les plus sollicités en 404 pour repérer les campagnes de scan de vulnérabilités
* Surveiller les changements soudains de répartition géographique du trafic légitime

#### Phase 3 — Confinement, éradication et récupération

* Basculer les règles WAF et de rate limiting en mode blocage sur les sources identifiées
* Bloquer les ASN et plages d'adresses responsables des volumes anormaux
* Ajuster les règles de défi (challenge) sur les endpoints sensibles
* Documenter les requêtes GraphQL réutilisables pour la réponse à incident

#### Phase 4 — Activités post-incident

* Capitaliser les requêtes de chasse efficaces dans une bibliothèque partagée
* Revoir la rétention des journaux et les coûts associés aux requêtes analytiques
* Mettre à jour les tableaux de bord SOC avec les indicateurs issus de Cloudflare
* Former les analystes à l'API GraphQL Analytics

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les user-agents vides ou incohérents et les en-têtes HTTP malformés
* Corréler les adresses IP vues côté Cloudflare avec les journaux d'authentification internes
* Rechercher des balayages lents et distribués (low and slow) sur plusieurs jours
* Identifier les clients accédant à des ressources non référencées (fuzzing de chemins)

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1071** | Utilisation de protocoles applicatifs légitimes (HTTP/HTTPS) pour la communication avec l'infrastructure de l'attaquant |
| **T1090** | Utilisation de proxys et de relais pour masquer l'origine du trafic |

---

### Sources

* [https://isc.sans.edu/diary/rss/33594](https://isc.sans.edu/diary/rss/33594)


---

<div id="the-credential-explosion-why-your-organizations-secrets-are-its-most-targeted-asset"></div>

## The Credential Explosion: Why Your Organization’s Secrets Are Its Most Targeted Asset

### Résumé

Article de recherche publié par Flare, rédigé par Assaf Morag, portant sur l'explosion des identifiants et des secrets d'organisation, présentés comme l'actif le plus ciblé par les attaquants. L'article part du constat que chaque système exploité par une organisation, à commencer par les portails d'authentification destinés aux clients, génère et stocke des secrets dont la compromission ouvre un accès direct.

---

### Analyse opérationnelle

Le message opérationnel est que la surface d'attaque s'est déplacée du réseau vers les secrets : clés API, jetons de service, identifiants de comptes de service et secrets d'intégration CI/CD. Ces éléments sont souvent stockés en clair dans des dépôts de code, des fichiers de configuration ou des variables d'environnement, et échappent aux contrôles classiques de gestion des identités. Les priorités techniques sont le scan automatisé de secrets dans les dépôts et pipelines, la rotation systématique des clés exposées, la réduction des privilèges des comptes de service et l'invalidation des sessions actives après remédiation. La détection doit se concentrer sur les authentifications réussies depuis des sources inconnues et sur l'usage de clés API hors des plages attendues.

---

### Implications stratégiques

La multiplication des secrets est une conséquence directe de la transformation cloud et de l'automatisation : chaque intégration, chaque microservice et chaque pipeline ajoute des identifiants à gérer. Les organisations qui traitent ce sujet comme un problème purement outillage sous-estiment le risque : il s'agit d'un enjeu de gouvernance, de culture de développement et de responsabilité partagée entre équipes sécurité et engineering. La compromission d'un seul secret à privilèges élevés peut neutraliser des investissements de sécurité importants, ce qui plaide pour une politique de rotation, de coffre-fort de secrets et de détection d'exposition intégrée au cycle de développement.

---

### Recommandations

* Déployer un scan de secrets sur l'ensemble des dépôts et l'intégrer en mode bloquant dans la CI/CD
* Migrer les secrets vers un coffre centralisé avec rotation automatisée
* Réduire les privilèges des clés API et comptes de service au strict nécessaire
* Surveiller les authentifications réussies depuis des sources inconnues et les usages anormaux de clés
* Former les développeurs à l'hygiène des secrets et intégrer ce contrôle aux revues de code

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les sources de secrets : dépôts Git, fichiers de configuration, CI/CD, variables d'environnement, coffres de secrets
* Mettre en place un scan automatisé de secrets sur les dépôts publics et privés
* Définir une politique de rotation des clés API et des identifiants de service
* Activer l'authentification multifacteur sur tous les accès à privilèges

#### Phase 2 — Détection et analyse

* Détecter les connexions réussies depuis des adresses IP ou des géolocalisations inhabituelles
* Surveiller les échecs d'authentification répétés suivis d'un succès (bourrage d'identifiants)
* Alerter sur l'usage de clés API depuis des sources non référencées
* Rechercher les identifiants de l'organisation dans les corpus de fuites et les dépôts publics

#### Phase 3 — Confinement, éradication et récupération

* Révoquer et faire tourner immédiatement tous les secrets exposés
* Réinitialiser les mots de passe des comptes concernés et invalider les sessions actives
* Restreindre les permissions des clés API au strict nécessaire
* Bloquer les sources d'authentification malveillantes et renforcer le rate limiting

#### Phase 4 — Activités post-incident

* Analyser l'origine de l'exposition (dépôt public, mauvaise configuration, poste compromis)
* Mettre en place un coffre de secrets centralisé et une rotation automatisée
* Former les développeurs aux bonnes pratiques de gestion des secrets
* Intégrer le scan de secrets dans les pipelines CI/CD en mode bloquant

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des identifiants en clair dans l'historique des dépôts et les artefacts de build
* Corréler les journaux d'accès API avec les identifiants de service connus
* Rechercher des connexions depuis des infrastructures d'anonymisation (VPN commerciaux, Tor, VPS)
* Analyser les créations de jetons et de clés API non planifiées

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1078** | Utilisation de comptes valides obtenus via des fuites d'identifiants |
| **T1552** | Recherche d'identifiants non sécurisés (fichiers de configuration, dépôts de code, variables d'environnement) |
| **T1555** | Extraction d'identifiants depuis les gestionnaires de mots de passe et navigateurs |
| **T1110** | Attaques par force brute et bourrage d'identifiants sur les services exposés |

---

### Sources

* [https://flare.io/learn/resources/blog/credential-explosion-exposed-secrets-targeted](https://flare.io/learn/resources/blog/credential-explosion-exposed-secrets-targeted)


---

<div id="le-cout-cache-des-biais-en-cybersecurite"></div>

## Le coût caché des biais en cybersécurité

### Résumé

Article d'opinion de SecurityWeek qui établit un parallèle entre le biais des médias et le biais qui affecte les programmes de sécurité. L'auteur soutient qu'une évaluation, une priorisation et une atténuation fiables du risque reposent sur des données de référence exactes et non biaisées. Il identifie quatre domaines critiques : la télémétrie (fiabilité, intégrité, couverture, angles morts, découverte des nouvelles infrastructures), les contrôles (efficacité réelle rarement testée rigoureusement, risque de « paper exercise »), le registre des risques (mesure du risque inhérent, efficacité des contrôles, atteinte du risque résiduel cible) et l'IA (risques dépendant des applications utilisées, de l'usage salarié, de l'exposition aux attaques assistées par IA et des données traitées).

---

### Analyse opérationnelle

L'article ne fournit aucun IOC ni TTP mais attaque la qualité de la matière première du SOC : si la télémétrie est incomplète ou corrompue, toutes les décisions de détection et de priorisation sont faussées. Pour les équipes, cela se traduit par des actions concrètes : mesurer la couverture réelle des agents et des sources de journaux, alerter sur les sources muettes, tester les règles de détection par simulation, et documenter les angles morts (OT, BYOD, SaaS fantôme, filiales). Le second point opérationnel est la validation des contrôles : un contrôle détectif non testé ne doit pas être compté comme une réduction de risque. Enfin, l'exposition à l'IA doit être évaluée par périmètre (applications, usages salariés, données sensibles) plutôt que par une appréciation générique du risque.

---

### Implications stratégiques

Le biais dans l'évaluation du risque est un risque de gouvernance : il conduit à sous-investir dans les zones réellement exposées et à sur-déclarer la maturité devant le conseil d'administration. Les organisations qui présentent un registre des risques fondé sur des hypothèses non vérifiées s'exposent à des écarts coûteux lors d'un incident réel, avec un risque réputationnel et réglementaire associé. La généralisation de l'IA introduit une nouvelle source de biais : les priorités sont souvent dictées par le cycle médiatique plutôt que par l'exposition effective de l'entreprise. La tendance de fond est l'exigence croissante de preuves d'efficacité (audits, assurances cyber, régulateurs) plutôt que de déclarations d'intention.

---

### Recommandations

* Mettre en place un tableau de bord de qualité de la télémétrie (couverture, fraîcheur, intégrité) revu mensuellement.
* Instaurer un programme formel de test d'efficacité des contrôles avec preuves et échantillonnage.
* Réviser la méthodologie de cotation du risque inhérent/résiduel et documenter les hypothèses.
* Cartographier les usages de l'IA et les données sensibles exposées, puis appliquer une politique d'usage et un filtrage.
* Faire challenger la posture de sécurité par une équipe indépendante (red team, audit externe) pour casser les biais internes.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les sources de télémétrie (EDR, SIEM, journaux réseau, cloud, identité) et documenter la couverture réelle par rapport à l'inventaire d'actifs.
* Définir un processus de validation périodique de l'intégrité et de la fraîcheur des données de télémétrie (horodatage, taux de silence des agents, pertes de journaux).
* Formaliser une méthodologie de test d'efficacité des contrôles (contrôles préventifs et détectifs) avec preuves à l'appui, plutôt qu'une simple attestation documentaire.
* Revoir la méthode de cotation du risque inhérent et résiduel dans le registre des risques et documenter les hypothèses sous-jacentes.
* Cartographier les usages de l'IA (applications internes, usage salarié, fournisseurs) et les données sensibles exposées à ces traitements.

#### Phase 2 — Détection et analyse

* Mettre en place des contrôles de qualité de données : alertes sur agents hors ligne, sources de logs muettes, trous de couverture par segment réseau.
* Détecter les angles morts via des campagnes de découverte d'actifs et la comparaison inventaire déclaré / inventaire observé.
* Tester les règles de détection par simulation (purple team) pour mesurer le taux de couverture réel et non supposé.
* Suivre les écarts entre risque déclaré au registre et incidents réellement observés comme signal de biais d'évaluation.

#### Phase 3 — Confinement, éradication et récupération

* Suspendre ou requalifier les contrôles dont l'efficacité n'a pas pu être démontrée et compenser par des mesures de surveillance renforcée.
* Isoler les segments réseau identifiés comme zones aveugles de télémétrie jusqu'à rétablissement d'une collecte fiable.
* Geler les décisions d'acceptation de risque fondées sur des données incomplètes et escalader vers le comité des risques.
* Encadrer l'usage de l'IA par une politique d'usage acceptable et un filtrage des données sensibles envoyées aux modèles externes.

#### Phase 4 — Activités post-incident

* Rejouer les incidents passés pour identifier les contrôles qui auraient dû détecter et ne l'ont pas fait.
* Mettre à jour le registre des risques avec les écarts constatés et réévaluer le risque résiduel.
* Restituer au comité de direction une vision non biaisée de la posture (couverture, efficacité des contrôles, dettes techniques).
* Intégrer les enseignements dans le plan de formation et les procédures d'audit interne.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les activités malveillantes dans les zones de faible visibilité (OT, BYOD, SaaS non sanctionné, filiales).
* Rechercher des indicateurs de compromission dans les sources de logs réputées incomplètes ou non intégrées au SIEM.
* Comparer les hypothèses de menace du registre des risques avec les TTP réellement observés dans le secteur.
* Documenter les résultats de chasse comme preuve d'efficacité ou d'inefficacité des contrôles en place.

---

### Sources

* [https://www.securityweek.com/the-hidden-cost-of-bias-in-cybersecurity/](https://www.securityweek.com/the-hidden-cost-of-bias-in-cybersecurity/)


---

<div id="url-de-phishing-potentielles-detectees-via-urldna-web-protectpagesdev-et-facebookdatingonfacebookblogspotcom"></div>

## URL de phishing potentielles détectées via URLDNA : web-protect[.]pages[.]dev et facebookdatingonfacebook[.]blogspot[.]com

### Résumé

Deux détections automatiques d'URLDNA signalent des pages suspectées de phishing. La première est hébergée sur le service Cloudflare Pages (web-protect[.]pages[.]dev) et utilise des paramètres d'URL (iduser, ds) suggérant un suivi de victime ou de campagne ; l'usurpation du terme « web-protect » vise vraisemblablement à imiter une page de sécurité ou de vérification. La seconde repose sur un sous-domaine Blogspot (facebookdatingonfacebook[.]blogspot[.]com) usurpant la marque Facebook Dating. Les deux pages exploitent des plateformes d'hébergement gratuites et légitimes, ce qui contourne les filtrages naïfs fondés sur la réputation du domaine racine.

---

### Analyse opérationnelle

Les deux URL utilisent des hébergeurs gratuits à forte réputation (pages.dev, blogspot.com) : le blocage au niveau du domaine racine est inopérant et casserait des usages légitimes. La détection doit donc se faire sur l'URL complète, sur les chemins et paramètres, et sur l'analyse comportementale (formulaire de collecte d'identifiants, redirections, scripts obfusqués). Le paramètre iduser encodé en base64 indique un mécanisme de suivi individualisé : chaque victime peut recevoir un lien unique, ce qui complique le blocage par liste noire et impose une corrélation par motif d'URL. Côté réponse, toute soumission de formulaire doit être traitée comme une compromission d'identifiants : réinitialisation, révocation de session, recherche d'accès anormaux.

---

### Implications stratégiques

La banalisation des plateformes d'hébergement gratuites comme infrastructure d'attaque constitue une tendance lourde : coût quasi nul, mise en ligne en minutes, réputation de domaine héritée. Les marques usurpées (services de sécurité, plateformes de rencontres) ciblent la confiance des utilisateurs et exposent les organisations à des pertes d'identifiants réutilisés ailleurs. Pour les équipes dirigeantes, cela renforce la nécessité d'investir dans la protection des identités (MFA résistante au phishing) plutôt que dans le seul filtrage d'URL, et de disposer de canaux de signalement rapides côté utilisateurs.

---

### Recommandations

* Bloquer les URL complètes et les motifs de chemin, pas seulement les domaines racine.
* Déployer une MFA résistante au phishing (FIDO2) sur les comptes critiques et à accès externe.
* Ajouter les deux URL aux listes de blocage proxy/DNS/mail et surveiller les variantes.
* Signaler les pages à Cloudflare et Google pour retrait.
* Sensibiliser les utilisateurs aux liens hébergés sur pages.dev et blogspot.com usurpant des marques connues.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Intégrer les flux de réputation d'URL (dont URLDNA) au proxy web, à la passerelle de messagerie et au DNS protecteur.
* Configurer le blocage par catégorie des hébergeurs gratuits à risque (pages.dev, blogspot.com) avec exception métier documentée.
* Former les utilisateurs aux liens usurpant des marques de protection web ou de rencontres.
* Préparer un canal de signalement de phishing en un clic et une procédure de triage sous 30 minutes.

#### Phase 2 — Détection et analyse

* Rechercher dans les journaux proxy, DNS et messagerie les requêtes vers web-protect[.]pages[.]dev et facebookdatingonfacebook[.]blogspot[.]com.
* Analyser les paramètres d'URL (iduser, ds) comme identifiants de campagne permettant de corréler les victimes.
* Détecter les soumissions de formulaires vers des domaines d'hébergement gratuit nouvellement créés.
* Surveiller les clics sur liens reçus par messagerie, réseaux sociaux ou SMS et les alertes de proxy.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer les URL et domaines au niveau proxy, DNS et passerelle de messagerie.
* Réinitialiser les identifiants des utilisateurs ayant soumis des données sur la page frauduleuse et révoquer les sessions actives.
* Rechercher et purger les messages contenant les liens dans toutes les boîtes aux lettres.
* Notifier l'hébergeur (Cloudflare Pages, Google Blogspot) pour retrait du contenu.

#### Phase 4 — Activités post-incident

* Évaluer l'exposition : comptes compromis, données personnelles ou bancaires saisies, propagation interne.
* Mettre à jour les règles de blocage et les listes de réputation avec les nouveaux domaines de la même campagne.
* Communiquer aux utilisateurs concernés et renforcer la sensibilisation sur le thème utilisé.
* Documenter la chronologie et les indicateurs pour enrichir la base de connaissances CTI.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher d'autres sous-domaines pages.dev ou blogspot.com imitant des marques de sécurité ou de rencontres.
* Corréler les identifiants de campagne (paramètres iduser/ds) avec d'autres URLs soumises.
* Analyser les résolutions DNS et les certificats des domaines détournés pour identifier l'infrastructure partagée.
* Rechercher des balises de suivi ou scripts communs aux deux pages pour confirmer un même opérateur.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxps[:]//web-protect[.]pages[.]dev/?iduser=TkRneU9BPT0=&ds=CVwoQ` | Medium |
| URL | `hxxp[:]//facebookdatingonfacebook[.]blogspot[.]com` | Medium |
| DOMAIN | `web-protect[.]pages[.]dev` | Medium |
| DOMAIN | `facebookdatingonfacebook[.]blogspot[.]com` | Medium |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566.002** | Phishing : lien d'hameçonnage envoyé à la victime |
| **T1204.001** | Exécution par l'utilisateur : clic sur un lien malveillant |
| **T1583.001** | Acquisition d'infrastructure : domaines et hébergements légitimes détournés (pages.dev, blogspot.com) |

---

### Sources

* [https://urldna.io/scan/6b19d7343b775000023328d2](https://urldna.io/scan/6b19d7343b775000023328d2)
* [https://infosec.exchange/@urldna/117758952954160402](https://infosec.exchange/@urldna/117758952954160402)
* [https://urldna.io/scan/6b1982ca3b77500006191a1b](https://urldna.io/scan/6b1982ca3b77500006191a1b)
* [https://infosec.exchange/@urldna/117758716398192712](https://infosec.exchange/@urldna/117758716398192712)


---

<div id="formulariosintecedudo-par-lockbit5"></div>

## formularios.intec.edu.do par lockbit5

### Résumé

Le site de suivi des fuites RansomLook référence une revendication du groupe LockBit 5.0 (RaaS) portant sur le domaine formularios.intec.edu.do, portail de formulaires rattaché à l'Instituto Tecnológico de Santo Domingo (République dominicaine). La fiche indique un décompte de 26/31 revendications « up » pour le groupe, sans détail sur le volume de données ni sur la nature de l'exfiltration.

---

### Analyse opérationnelle

La cible est un portail web de formulaires, typiquement exposé à Internet et souvent moins durci qu'un portail applicatif principal : surface d'attaque classique (injection, upload, authentification faible, composants obsolètes). Pour un SOC du secteur éducation, la priorité est la vérification de l'exposition réelle du service, la recherche d'exfiltration via les journaux du serveur web et des bases de données, et la validation de l'intégrité des sauvegardes. La mention d'un groupe RaaS implique un risque de double extorsion : le chiffrement n'est pas la seule menace, la publication de données personnelles d'étudiants et de personnels est probable.

---

### Implications stratégiques

Le secteur éducation reste une cible privilégiée : budgets de sécurité contraints, données personnelles abondantes, systèmes legacy et forte exposition de services en libre accès. La résurgence de la marque LockBit sous une version 5.0 illustre la résilience du modèle RaaS malgré les actions répressives : la marque survit à l'arrestation de ses opérateurs et se recompose via des affiliés. Pour la direction, cela implique de traiter la continuité pédagogique comme un actif critique et d'intégrer la notification des personnes dans les scénarios de crise.

---

### Recommandations

* Vérifier immédiatement l'exposition et le niveau de correctifs du portail formularios.intec.edu.do.
* Rechercher des traces d'exfiltration dans les journaux web et base de données sur les 90 derniers jours.
* Contrôler l'isolation et la restaurabilité des sauvegardes hors ligne.
* Préparer un plan de notification des personnes en cas de fuite de données étudiantes.
* Surveiller les miroirs du site de fuite LockBit pour la publication effective des données.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les actifs exposés du secteur éducation (portails d'inscription, formulaires en ligne, VPN, messagerie) et les sauvegardes hors ligne.
* Vérifier la couverture EDR sur les serveurs web et les bases de données hébergeant les formulaires.
* Préparer un plan de communication de crise incluant la notification aux étudiants et aux autorités de protection des données.
* Tester la restauration des sauvegardes et documenter les RTO/RPO.

#### Phase 2 — Détection et analyse

* Surveiller les sites de fuite ransomware (dont les miroirs LockBit) pour détecter la mention de l'organisation.
* Détecter les signes de chiffrement massif, de suppression de clichés instantanés et d'altération des sauvegardes.
* Rechercher des connexions RDP/VPN anormales, des créations de comptes et des élévations de privilèges.
* Analyser les flux sortants volumineux vers des services de stockage ou de transfert de fichiers.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les segments compromis et couper les accès distants (VPN, RDP) utilisés par l'attaquant.
* Révoquer les comptes compromis, réinitialiser les secrets et faire tourner les clés de service.
* Déconnecter les sauvegardes du réseau et vérifier leur intégrité avant toute restauration.
* Activer la cellule de crise, informer la direction et préparer la notification réglementaire.

#### Phase 4 — Activités post-incident

* Déterminer le périmètre exact des données exfiltrées (données étudiantes, RH, recherche).
* Notifier les personnes concernées et les autorités compétentes selon les délais légaux.
* Reconstruire les systèmes à partir de bases saines et durcir les accès exposés.
* Réaliser un retour d'expérience sur le vecteur initial et les délais de détection.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les artefacts associés aux affiliés LockBit (binaires de chiffrement, notes de rançon, extensions de fichiers).
* Analyser les journaux d'authentification pour identifier les comptes créés ou utilisés par l'attaquant.
* Rechercher des mécanismes de persistance (tâches planifiées, services, comptes de service).
* Corréler avec les IOC publics des campagnes LockBit récentes et les renseignements sur les affiliés.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| DOMAIN | `formularios[.]intec[.]edu[.]do` | Medium |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Chiffrement des données pour impact |
| **T1657** | Extorsion et vol à des fins financiers |
| **T1567.002** | Exfiltration vers un service de stockage externe (fuite de données) |

---

### Sources

* [https://www.ransomlook.io//group/lockbit5](https://www.ransomlook.io//group/lockbit5)


---

<div id="zentria-by-qilin"></div>

## Zentria By qilin

### Résumé

Le site de suivi RansomLook référence une revendication du groupe de ransomware Qilin (modèle RaaS) visant une entité nommée « Zentria ». La fiche indique un décompte de 3/640 revendications « degraded » pour le groupe, sans information sur le volume de données dérobées, le vecteur d'intrusion ni la date de l'attaque.

---

### Analyse opérationnelle

L'entrée ne fournit aucun IOC exploitable : la valeur opérationnelle réside dans la veille sur la marque Qilin et dans la vérification d'une éventuelle exposition si l'organisation concernée fait partie du périmètre. Qilin est associé à des intrusions avec accès initial via comptes valides et services exposés, suivies d'exfiltration puis de chiffrement. Les équipes doivent prioriser la détection des accès distants anormaux, la surveillance des exfiltrations volumétriques et la validation des sauvegardes immuables.

---

### Implications stratégiques

Qilin illustre la professionnalisation du modèle RaaS avec un volume de victimes très élevé, ce qui en fait un risque statistiquement probable pour tout secteur. La double extorsion déplace l'enjeu du chiffrement vers la protection des données et la conformité (notification, RGPD et équivalents). Pour les dirigeants, la question n'est plus de savoir si l'organisation sera ciblée mais si elle peut restaurer ses activités sans payer, ce qui plaide pour des investissements dans la résilience et l'assurance cyber.

---

### Recommandations

* Vérifier si l'entité « Zentria » correspond à un partenaire, fournisseur ou filiale du périmètre.
* Contrôler l'exposition des accès distants et l'application de la MFA.
* Valider l'immuabilité et la restaurabilité des sauvegardes.
* Surveiller les publications du site de fuite Qilin pour les secteurs d'intérêt.
* Préparer un scénario de crise incluant la double extorsion et la notification des personnes.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les accès distants exposés (VPN, RDP, Citrix) et imposer la MFA sur l'ensemble.
* Segmenter les réseaux pour limiter la propagation d'un chiffrement massif.
* Conserver des sauvegardes immuables et hors ligne avec tests de restauration réguliers.
* Établir une liste de contacts de crise (direction, juridique, assurance cyber, autorités).

#### Phase 2 — Détection et analyse

* Surveiller les sites de fuite Qilin et les flux de renseignement sur les nouvelles victimes.
* Détecter les activités de reconnaissance interne, l'usage d'outils d'administration légitimes détournés et les suppressions de journaux.
* Alerter sur les pics d'accès aux partages réseau et les tentatives d'authentification échouées massives.
* Surveiller les exfiltrations vers des services cloud de stockage et de transfert.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes affectés et désactiver les comptes compromis.
* Bloquer les canaux de commande identifiés et les destinations d'exfiltration.
* Préserver les preuves (images mémoire, journaux) avant toute remédiation.
* Activer le plan de continuité et la communication de crise.

#### Phase 4 — Activités post-incident

* Qualifier les données exfiltrées et les obligations de notification.
* Reconstruire les systèmes compromis et réviser les habilitations.
* Mener une analyse post-incident sur le vecteur d'accès initial.
* Renforcer la surveillance des accès à privilèges et la journalisation.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les artefacts connus des affiliés Qilin (binaires, scripts, notes de rançon).
* Analyser les connexions RDP/VPN inhabituelles et les créations de comptes récentes.
* Rechercher des mouvements latéraux via SMB/WMI/WinRM sur les dernières semaines.
* Corréler avec les campagnes Qilin documentées et les secteurs ciblés.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Chiffrement des données pour impact |
| **T1657** | Extorsion et vol à des fins financiers |
| **T1078** | Utilisation de comptes valides pour l'accès initial et le mouvement latéral |

---

### Sources

* [https://www.ransomlook.io//group/qilin](https://www.ransomlook.io//group/qilin)


---

<div id="un-incident-cyber-bloque-les-nouvelles-ordonnances-au-waianae-coast-comprehensive-health-center-a-hawai"></div>

## Un incident cyber bloque les nouvelles ordonnances au Waianae Coast Comprehensive Health Center à Hawaï

### Résumé

Selon le titre publié par DataBreaches.net, un incident cyber a bloqué l'émission de nouvelles ordonnances au Waianae Coast Comprehensive Health Center, à Hawaï. Le corps de l'article n'était pas accessible au moment de la collecte (page de blocage Cloudflare), de sorte que le vecteur, la nature exacte de l'incident et le périmètre des données éventuellement compromises ne sont pas connus.

---

### Analyse opérationnelle

L'impact décrit — blocage de la délivrance de nouvelles ordonnances — est caractéristique d'une atteinte à la disponibilité des systèmes cliniques (dossier patient, application de prescription, pharmacie). Pour un établissement de santé, la réponse doit immédiatement basculer sur des procédures dégradées afin de ne pas interrompre les soins, tout en isolant les systèmes touchés et en préservant les preuves. La priorité opérationnelle est double : continuité des soins et qualification de l'exposition des données de santé, qui conditionne les obligations de notification.

---

### Implications stratégiques

Le secteur de la santé reste l'une des cibles les plus impactantes pour les attaquants car l'indisponibilité se traduit directement en risque vital et en pression à payer. Les incidents de ce type alimentent la réflexion réglementaire sur la cybersécurité des établissements de soins et sur la notification des violations de données de santé. Pour la direction, l'enjeu est de traiter la cyberrésilience clinique comme une composante de la sécurité des patients, avec des scénarios de crise testés incluant la prescription manuelle et la coordination avec les autorités sanitaires.

---

### Recommandations

* Vérifier la disponibilité des procédures dégradées de prescription et les tester en conditions réelles.
* Qualifier l'exposition des données de santé et préparer la notification si nécessaire.
* Renforcer la supervision des applications cliniques critiques et la journalisation.
* Revoir les accès distants des prestataires et sous-traitants intervenant sur les systèmes cliniques.
* Suivre les communications officielles de l'établissement pour actualiser l'évaluation.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les systèmes critiques pour la délivrance d'ordonnances (dossier patient, pharmacie, e-prescription) et leurs procédures de repli manuel.
* Préparer des procédures dégradées papier pour la prescription et la dispensation des médicaments.
* Cartographier les dépendances aux fournisseurs et aux interconnexions régionales de santé.
* Tester régulièrement les sauvegardes des systèmes cliniques et les plans de continuité.

#### Phase 2 — Détection et analyse

* Surveiller la disponibilité des applications cliniques et les alertes de supervision.
* Détecter les accès anormaux aux systèmes de prescription et les volumétries inhabituelles de requêtes.
* Recueillir les signalements des équipes soignantes sur les blocages fonctionnels.
* Corréler avec les alertes de renseignement sur les campagnes ciblant le secteur santé.

#### Phase 3 — Confinement, éradication et récupération

* Basculer sur les procédures dégradées pour maintenir la prise en charge des patients.
* Isoler les systèmes affectés et préserver les preuves.
* Suspendre les accès distants suspects et réinitialiser les comptes à risque.
* Coordonner avec les autorités sanitaires et les partenaires de soins.

#### Phase 4 — Activités post-incident

* Documenter l'impact clinique et les retards de prise en charge.
* Évaluer l'exposition éventuelle de données de santé et les obligations de notification.
* Reconstruire les systèmes et renforcer la supervision.
* Mettre à jour le plan de continuité à partir des enseignements.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des indicateurs de compromission sur les serveurs d'applications cliniques et les postes administratifs.
* Analyser les journaux d'authentification et les accès aux bases de données patients.
* Rechercher des mécanismes de persistance et des outils de chiffrement ou de sabotage.
* Corréler avec les campagnes connues visant les hôpitaux et les prestataires de santé.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Chiffrement ou sabotage des données pour impact opérationnel (hypothèse non confirmée) |
| **T1489** | Arrêt de services pour perturber l'activité (hypothèse non confirmée) |

---

### Sources

* [https://databreaches.net/2026/12/09/cyber-incident-blocks-new-prescriptions-at-waianae-coast-comprehensive-health-center-in-hawaii/](https://databreaches.net/2026/12/09/cyber-incident-blocks-new-prescriptions-at-waianae-coast-comprehensive-health-center-in-hawaii/)


---

<div id="le-royaume-uni-prevoit-de-nouveaux-pouvoirs-pour-garder-les-hackers-presumes-sous-controle-strict"></div>

## Le Royaume-Uni prévoit de nouveaux pouvoirs pour garder les hackers présumés sous contrôle strict

### Résumé

Selon le titre publié par DataBreaches.net, le Royaume-Uni prévoit de nouveaux pouvoirs destinés à maintenir sous contrôle étroit les hackers présumés. Le corps de l'article n'était pas accessible au moment de la collecte (page de blocage Cloudflare) : le détail des mesures envisagées, leur base légale et leur calendrier ne sont donc pas connus.

---

### Implications stratégiques

Cette annonce s'inscrit dans une tendance de fond : les États renforcent l'arsenal juridique contre la cybercriminalité au-delà de la seule poursuite pénale, avec des mesures de contrôle, de restriction et de surveillance des individus suspectés. Pour les organisations, l'effet attendu est une pression accrue sur les groupes criminels, mais aussi un cadre de coopération avec les autorités qui évolue. Les entreprises opérant au Royaume-Uni ou avec des prestataires britanniques doivent anticiper des obligations de signalement et de conservation de preuves plus formalisées, ainsi qu'un risque de fragmentation réglementaire entre juridictions.

---

### Recommandations

* Assurer une veille sur les textes britanniques relatifs aux pouvoirs d'enquête cyber.
* Vérifier les clauses contractuelles et les obligations de coopération avec les autorités.
* Préparer la conservation des preuves numériques en vue de procédures transfrontalières.
* Intégrer ces évolutions dans la cartographie des risques juridiques et de conformité.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Suivre l'évolution du cadre légal britannique applicable aux cyberdélinquants et à leurs organisations.
* Cartographier les juridictions d'exposition de l'organisation et de ses prestataires.
* Intégrer les évolutions réglementaires dans les procédures juridiques et de coopération avec les autorités.
* Former les équipes sécurité et juridique aux nouvelles mesures (contrôles judiciaires, restrictions).

#### Phase 2 — Détection et analyse

* Assurer une veille sur les publications officielles britanniques relatives aux pouvoirs d'enquête cyber.
* Détecter les communications des autorités concernant des acteurs de menace identifiés.
* Corréler les mesures annoncées avec les campagnes observées contre le secteur.

#### Phase 3 — Confinement, éradication et récupération

* Ajuster les procédures de signalement aux autorités en fonction des nouveaux dispositifs.
* Encadrer la conservation des preuves numériques en vue de poursuites transfrontalières.
* Réviser les clauses contractuelles avec les prestataires soumis à ces juridictions.

#### Phase 4 — Activités post-incident

* Évaluer l'effet des mesures répressives sur la pression exercée par les groupes ciblant l'organisation.
* Mettre à jour la cartographie des risques juridiques et réglementaires.
* Documenter les coopérations avec les forces de l'ordre pour les incidents futurs.

#### Phase 5 — Threat Hunting (proactif)

* Suivre les acteurs de menace visés par les mesures annoncées et leurs éventuelles recompositions.
* Surveiller les changements d'infrastructure ou de mode opératoire consécutifs à une pression répressive.
* Corréler les indicateurs observés avec les renseignements publics sur les poursuites en cours.

---

### Sources

* [https://databreaches.net/2026/12/09/uk-plans-new-powers-to-keep-suspected-hackers-on-a-tight-leash/](https://databreaches.net/2026/12/09/uk-plans-new-powers-to-keep-suspected-hackers-on-a-tight-leash/)


---

<div id="dragos-struvite-lie-a-liran-utilise-le-malware-turntag-ecrit-par-ia-pour-alterer-des-plc-rockwell-exposes-sur-internet"></div>

## Dragos : Struvite, lié à l'Iran, utilise le malware TURNTAG écrit par IA pour altérer des PLC Rockwell exposés sur Internet

### Résumé

Dragos a publié le détail de TURNTAG, dixième malware ciblant les systèmes de contrôle industriels (ICS) identifié par ses équipes et attribué au groupe Struvite, actif depuis mars 2026 contre des équipements OT/ICS exposés sur Internet. Le groupe présente des recoupements avec Cyber Aveng3rs (alias Bauxite), personnage hacktiviste pro-iranien associé à des opérations destructrices et de défiguration. TURNTAG est un petit outil Python qui dialogue directement avec les automates via les fonctions natives des protocoles industriels, sans exploiter de vulnérabilité et sans nécessiter d'identifiants de contrôleur ou de supervision. Il modifie les configurations, écrase les valeurs de tags, verrouille les opérateurs et manipule les lectures HMI. Une première vague (26-27 juillet 2026) a visé environ 1 800 automates MicroLogix 1100/1400 avec une séquence automatisée : arrêt du contrôleur, effacement de la mémoire, définition d'un nouveau mot de passe, changement d'adresse IP. Une seconde vague (28-31 juillet 2026) a visé environ 300 CompactLogix, cette fois sans verrouillage des opérateurs, en modifiant les valeurs de process afin d'altérer l'intégrité du procédé. Forescout recensait 4 407 équipements exposant le port 44818 au 3 août 2026, dont 65 % aux États-Unis, 12 % au Canada et 3 % en Espagne ; 70 % des contrôleurs américains seraient connectés via des routeurs cellulaires. Selon Dragos, le malware est de faible sophistication et aurait probablement été écrit avec l'aide de l'IA.

---

### Analyse opérationnelle

L'absence d'exploitation de vulnérabilité rend la détection purement comportementale : il faut surveiller les commandes CIP/EtherNet-IP légitimes détournées, pas les signatures de CVE. Les sites exposant directement des automates Rockwell sur Internet (port 44818/TCP, NAT, routeurs cellulaires) constituent la surface d'attaque prioritaire. Le risque majeur est l'écart entre l'état affiché en supervision et l'état physique réel : un contrôleur manipulé continue d'apparaître « normal » jusqu'à ce qu'un incident de procédé soit constaté, avec des conséquences potentielles sur la sûreté des personnes et l'environnement. Les équipes SOC/OT doivent corréler les journaux réseau OT, les changements de configuration automate et les historiques de valeurs de tags, et disposer de sauvegardes hors ligne restaurables pour reconstruire un contrôleur en quelques heures. La première vague (arrêt/effacement/verrouillage) provoque un déni de service opérationnel immédiat ; la seconde (altération silencieuse) est bien plus difficile à détecter et impose une vérification croisée avec les mesures capteurs.

---

### Implications stratégiques

Cette campagne illustre la montée en puissance d'acteurs pro-iraniens à faible sophistication technique mais à fort impact potentiel sur les infrastructures critiques occidentales, en particulier l'eau et l'énergie. L'usage probable de l'IA pour produire un outil fonctionnel abaisse la barrière d'entrée et augmente le volume d'attaques OT opportunistes. La dépendance à des automates exposés via des routeurs cellulaires, souvent maintenus par des prestataires ou des collectivités sans moyens de cybersécurité, crée un risque systémique que les régulateurs sectoriels vont devoir traiter (obligation de retrait d'Internet, audits OT, normes de segmentation). Pour les directions, le sujet n'est plus la probabilité d'une attaque ciblée mais l'exposition de masse à des acteurs disruptifs opportunistes, avec un risque réputationnel, assurantiel et de continuité d'activité.

---

### Recommandations

* Recenser et retirer immédiatement d'Internet tout automate Rockwell/Allen-Bradley exposé sur 44818/TCP, y compris derrière des routeurs cellulaires.
* Mettre en place une surveillance des commandes CIP/EtherNet-IP et des changements de configuration automate (mot de passe, IP, mode, programme).
* Vérifier l'intégrité des programmes et des valeurs de tags par rapport à une baseline signée et sauvegardée hors ligne.
* Tester la restauration d'un contrôleur depuis sauvegarde et la procédure de conduite manuelle du procédé.
* Segmenter strictement l'OT, interdire les accès distants non médiatisés et imposer MFA sur les passerelles.
* Signaler toute incohérence HMI/physique et tout arrêt inexpliqué de contrôleur au CERT sectoriel.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier tous les automates Rockwell/Allen-Bradley (MicroLogix 1100/1400, CompactLogix 1769, ControlLogix 5590) et recenser leur exposition sur Internet (port 44818/TCP, EtherNet/IP).
* Bloquer par défaut le port 44818 en périphérie et imposer un accès via passerelle OT/VPN avec authentification forte et journalisation.
* Sauvegarder hors ligne les projets .ACD/.L5X, les configurations et les valeurs de référence des tags critiques, avec procédure de restauration testée.
* Segmenter le réseau OT (Purdue niveau 0-2) et supprimer tout routage direct entre Internet et les automates, y compris via routeurs cellulaires.
* Préparer une procédure de bascule manuelle des procédés et vérifier la disponibilité des équipes d'astreinte pendant les périodes de fêtes.

#### Phase 2 — Détection et analyse

* Surveiller les connexions entrantes vers 44818/TCP et les sessions EtherNet/IP/CIP provenant d'adresses non référencées.
* Détecter les changements non planifiés de mot de passe automate, d'adresse IP ou de mode de fonctionnement (passage en PROG/REM).
* Alerter sur les écarts entre les valeurs de tags/HMI et les mesures physiques réelles, ainsi que sur la disparition d'alarmes.
* Comparer périodiquement les sommes de contrôle des programmes automate avec la baseline signée.
* Corréler avec les campagnes connues de scan de masse sur les séries MicroLogix/CompactLogix et les tentatives d'arrêt/effacement.

#### Phase 3 — Confinement, éradication et récupération

* Isoler immédiatement du réseau les automates présentant des modifications non autorisées, sans redémarrage intempestif du procédé.
* Restaurer les programmes et configurations depuis les sauvegardes hors ligne vérifiées, puis réinitialiser les accès (mots de passe, IP, ACL).
* Couper l'exposition Internet (règles de filtrage, désactivation du NAT/port forwarding, retrait des routeurs cellulaires non maîtrisés).
* Activer le mode manuel/dégradé sur les procédés critiques et notifier les responsables sûreté/HSE.
* Conserver les images forensiques des contrôleurs et les journaux réseau avant remise en service.

#### Phase 4 — Activités post-incident

* Reconstruire une architecture OT sans exposition directe, avec accès distants médiatisés et MFA.
* Mettre à jour la cartographie des actifs et la matrice de criticité des procédés impactés.
* Revoir les contrats de réponse à incident et les délais d'intervention des prestataires DFIR/OT.
* Former les opérateurs à la détection d'incohérences HMI/physiques et aux procédures de bascule manuelle.
* Partager les indicateurs et TTP avec les CERT sectoriels et les ISAC eau/énergie.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des artefacts TURNTAG (outil Python, scripts de dialogue CIP) sur les postes d'ingénierie et serveurs de supervision.
* Rechercher les séquences d'actions caractéristiques : stop contrôleur, effacement mémoire, changement de mot de passe, changement d'IP.
* Analyser les journaux de routeurs cellulaires et pare-feu OT pour des scans massifs de 44818/TCP sur les périodes juillet 2026 et suivantes.
* Traquer l'usage détourné d'outils légitimes de gestion Rockwell (RSLinx, FactoryTalk) depuis des sources inhabituelles.
* Comparer les valeurs de tags historisées avec les données de procédé pour identifier des manipulations furtives non signalées.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T0836** | Modify Parameter : altération des valeurs de tags et de configuration des automates via les fonctions natives du protocole industriel |
| **T0831** | Manipulation of Control : pilotage de l'équipement vers ses limites opérationnelles et neutralisation des alarmes |
| **T0816** | Device Restart/Shutdown : arrêt des automates MicroLogix lors de la première vague |
| **T0809** | Data Destruction : effacement de la mémoire et des fichiers programme du contrôleur |
| **T0889** | Modify Program : réécriture des programmes et verrouillage des opérateurs par changement de mot de passe et d'adresse IP |
| **T0855** | Unauthorized Command Message : envoi de commandes industrielles non authentifiées depuis Internet |

---

### Sources

* [https://databreaches.net/2026/12/09/dragos-says-irans-water-utility-malware-was-simple-and-likely-ai-written/](https://databreaches.net/2026/12/09/dragos-says-irans-water-utility-malware-was-simple-and-likely-ai-written/)
* [https://thehackernews.com/2026/12/new-turntag-malware-alters-alarm-and.html](https://thehackernews.com/2026/12/new-turntag-malware-alters-alarm-and.html)


---

<div id="yeah-i-dont-normally-give-a-fuck-about-n-day-news-because-its-mostly-bullshit-and-especially-as-of-lately-slop-i-also-dont-normally-deal-with-n-day-stuff-unless-it-bleeds-over-into-goop-malware-city-this-has-bled-over-into-goop-city-nemesiis-is-not-slop-and-is-actually-a-really-serious-problem-nemesiis-coupled-with-ai-enhanced-threat-actors-coupled-with-dfir-firms-with-2-6-week-backlogs-coupled-with-christmas-around-the-corner-is-really-really-bad-no-its-not-the-end-of-the-world-we-have-weathered-goop-storms-before-but-this-may-be-the-first-significant-goop-storm-with-ai-enhanced-nerds-this-will-be-interesting-to-watch-its-history-or-something-itll-also-be-interesting-to-see-what-goop-is-delivered-john-hamsandwich-is-reporting-live-on-the-scene-with-some-goop-found-already"></div>

## Yeah, I don't normally give a fuck about n-day news, because it's mostly bullshit and, especially as of lately, slop. I also don't normally deal with n-day stuff unless it bleeds over into goop (malware) city. This has bled over into goop city. NemesIIS is not slop and is actually a really serious problem. NemesIIS, coupled with AI enhanced Threat Actors, coupled with DFIR firms with 2 - 6 week backlogs, coupled with Christmas around the corner, is really really bad. No, it's not the end of the world, we have weathered goop storms before, but this may be the first significant goop storm with AI enhanced nerds. This will be interesting to watch. It's history, or something. It'll also be interesting to see what goop is delivered. John HamSandwich is reporting live on the scene with some goop found already.

### Résumé

Le post de vx-underground alerte sur « NemesIIS », présenté comme une vulnérabilité n-day sérieuse affectant IIS, qui a dépassé le stade de la simple divulgation pour être désormais exploitée pour diffuser des malwares. L'auteur souligne la conjonction de trois facteurs aggravants : des attaquants assistés par l'IA, des capacités de réponse à incident saturées (retards de 2 à 6 semaines chez les prestataires DFIR) et la période des fêtes qui réduit la disponibilité des équipes. Il indique que du code malveillant exploitant cette faille a déjà été observé.

---

### Analyse opérationnelle

Toute organisation exposant des serveurs IIS sur Internet doit considérer cette faille comme activement exploitée et prioriser le correctif ou une règle de virtual patching. La détection repose sur l'analyse des journaux IIS, la recherche de webshells, de processus enfants anormaux de w3wp.exe et de connexions sortantes depuis les serveurs web. Le contexte de saturation des prestataires DFIR impose d'anticiper : préserver les journaux et images avant remédiation, disposer de procédures internes de confinement et de reconstruction, et ne pas dépendre d'un intervenant externe indisponible pendant plusieurs semaines. La période de fin d'année réduit les capacités de réponse et allonge le temps de présence des attaquants.

---

### Implications stratégiques

L'exploitation rapide de n-days par des attaquants augmentés par l'IA modifie l'économie de la menace : le délai entre divulgation et exploitation se compresse, y compris pour des acteurs peu sophistiqués. La saturation du marché de la réponse à incident devient un risque stratégique en soi, au même titre que la vulnérabilité technique. Les directions doivent arbitrer des investissements en patching automatisé, en réduction de surface d'exposition et en capacités internes de réponse, plutôt que de compter uniquement sur des prestataires externes en tension.

---

### Recommandations

* Identifier et corriger en urgence les serveurs IIS exposés ; appliquer une règle WAF en attendant.
* Rechercher webshells et persistance sur tous les serveurs web accessibles depuis Internet.
* Préserver journaux et images forensiques avant toute remédiation.
* Réserver des capacités DFIR à l'avance et préparer une réponse interne autonome.
* Réduire l'exposition directe des services web (reverse proxy, filtrage, MFA sur les interfaces d'administration).

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir à jour l'inventaire des serveurs IIS exposés sur Internet et leur niveau de correctifs.
* Disposer d'un processus de patching d'urgence pour les n-days critiques, avec fenêtre de maintenance pré-approuvée.
* Préparer des règles WAF génériques et des capacités de virtual patching.
* Identifier un prestataire DFIR de secours, les délais actuels de rétention étant de plusieurs semaines.

#### Phase 2 — Détection et analyse

* Surveiller les journaux IIS (w3wp.exe, extensions .aspx/.ashx suspectes, requêtes anormales) et les créations de fichiers dans les répertoires web.
* Détecter les processus enfants anormaux de w3wp.exe et les connexions sortantes depuis le serveur web.
* Alerter sur les tentatives d'exploitation connues via WAF/IDS et sur les scans ciblés.
* Corréler avec les campagnes de malware exploitant la même faille.

#### Phase 3 — Confinement, éradication et récupération

* Appliquer le correctif ou une règle de virtual patching immédiate sur tous les serveurs exposés.
* Isoler les serveurs compromis, préserver les journaux et images mémoire avant remédiation.
* Révoquer les comptes et secrets présents sur les hôtes touchés.
* Reconstruire les serveurs plutôt que nettoyer en place en cas de présence de webshell.

#### Phase 4 — Activités post-incident

* Revoir la politique de patching et les délais de remédiation des services exposés.
* Renforcer la supervision des serveurs web et la chasse aux webshells.
* Documenter les leçons apprises et ajuster les contrats DFIR (capacité réservée).
* Communiquer en interne sur la réduction de la surface d'exposition.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des webshells et des fichiers récemment modifiés dans les répertoires IIS.
* Analyser les chaînes d'exploitation dans les logs IIS sur les 30 derniers jours.
* Rechercher des mécanismes de persistance (tâches planifiées, services, comptes créés).
* Traquer les connexions sortantes et le trafic C2 depuis les serveurs web.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1190** | Exploit Public-Facing Application : exploitation d'une vulnérabilité n-day sur des serveurs IIS exposés |
| **T1505** | Server Software Component : installation de composants malveillants sur le serveur web compromis |

---

### Sources

* [https://t.me/vxunderground/9672](https://t.me/vxunderground/9672)


---

<div id="microsoft-appelle-a-des-lois-de-securite-urgentes-affirmant-que-lia-echappe-a-notre-controle"></div>

## Microsoft appelle à des lois de sécurité urgentes, affirmant que l'IA « échappe à notre contrôle »

### Résumé

Microsoft a déclaré que l'IA « dévie de sa trajectoire » et « échappe à notre contrôle », et appelle le Congrès américain à adopter avant juillet 2027 des lois complètes de sécurité de l'IA. Brad Smith, président et vice-président du groupe, estime que l'IA « échappe au contrôle humain », que « l'usage malveillant par des acteurs malveillants se répand » et que « la société ne suit pas ». Il juge insuffisantes les initiatives récentes des gouvernements américain, britannique et français et plaide pour des contrôles sur l'accès aux modèles d'IA afin de prévenir les usages abusifs. Microsoft cite les récentes annonces selon lesquelles l'IA menacerait de casser les technologies de chiffrement indispensables à la sécurité des transactions financières et de la vie privée, et évoque une extension possible des risques aux domaines chimique, biologique, radiologique et nucléaire. Le groupe propose notamment de réserver la recherche IA la plus avancée aux gouvernements et laboratoires nationaux, d'instaurer des tests gouvernementaux et une autorité légale d'arrêt de déploiement d'un modèle jugé dangereux, et d'imposer aux fournisseurs cloud de connaître leurs clients. Ces déclarations suivent des avertissements d'agences nationales de cybersécurité britannique et américaine appelant les organisations à renforcer leurs défenses.

---

### Analyse opérationnelle

Pour les équipes sécurité, le message opérationnel est la crypto-agilité : les dépendances à RSA et ECC doivent être inventoriées et une trajectoire de migration vers des algorithmes résistants (post-quantiques) doit être planifiée, indépendamment de l'échéance réelle des ruptures annoncées. Les contrôles d'accès aux modèles d'IA et la traçabilité des usages cloud deviennent des exigences de conformité potentielles, avec un impact direct sur les architectures IAM, la journalisation et les contrats fournisseurs. Les RSSI doivent aussi anticiper une pression réglementaire sur la connaissance client (KYC) appliquée aux fournisseurs cloud et aux plateformes d'IA.

---

### Implications stratégiques

Le débat se déplace d'une autorégulation de l'IA vers un encadrement législatif contraignant, avec une échéance politique explicite (juillet 2027) et un parallèle assumé avec le nucléaire civil. Pour les entreprises, cela signifie de nouvelles obligations de conformité, des coûts de mise en conformité et une dépendance accrue aux décisions des grands fournisseurs cloud/IA. La thématique de l'IA capable de casser le chiffrement rejoint les enjeux de souveraineté numérique et de sécurité économique : les organisations doivent intégrer un scénario de rupture cryptographique dans leur gestion des risques, sans céder à la panique médiatique.

---

### Recommandations

* Lancer un inventaire des dépendances cryptographiques (RSA/ECC) et un plan de migration post-quantique.
* Mettre en place une gouvernance des accès aux modèles d'IA et une journalisation des usages.
* Intégrer un scénario de rupture cryptographique aux plans de continuité et de gestion des risques.
* Suivre les échéances réglementaires et anticiper les clauses contractuelles avec les fournisseurs cloud/IA.
* Éviter les décisions précipitées fondées sur des annonces non étayées et privilégier les alertes des agences nationales.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les usages de cryptographie (TLS, PKI, signatures, chiffrement au repos) et identifier les dépendances aux algorithmes RSA/ECC.
* Établir une feuille de route de crypto-agilité et de migration post-quantique.
* Définir une politique d'accès aux modèles d'IA et de contrôle des fournisseurs cloud.
* Sensibiliser les équipes aux risques d'usage détourné de l'IA (recherche de failles, automatisation d'attaques).

#### Phase 2 — Détection et analyse

* Surveiller les annonces de ruptures cryptographiques et les alertes des agences nationales.
* Détecter les accès anormaux aux modèles d'IA et aux API cloud.
* Surveiller les tentatives d'exploitation de faiblesses cryptographiques dans les journaux d'authentification et de transactions.

#### Phase 3 — Confinement, éradication et récupération

* Basculer les services critiques vers des suites cryptographiques agiles et des longueurs de clés renforcées.
* Restreindre l'accès aux modèles les plus sensibles et journaliser les usages.
* Révoquer et remplacer les certificats ou clés jugés à risque.

#### Phase 4 — Activités post-incident

* Mettre à jour la politique de cryptographie et les exigences contractuelles fournisseurs.
* Intégrer les scénarios de rupture cryptographique aux plans de continuité.
* Suivre l'évolution réglementaire (échéances législatives, obligations de contrôle des accès aux modèles).

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des usages non autorisés de modèles d'IA ou d'API cloud par des comptes internes.
* Analyser les journaux de transactions pour détecter des tentatives de déchiffrement ou de forge de signature.
* Traquer les indicateurs de compromission liés à l'exploitation de faiblesses cryptographiques.

---

### Sources

* [https://www.theguardian.com/technology/2026/dec/08/microsoft-calls-for-ai-safety-laws-brad-smith](https://www.theguardian.com/technology/2026/dec/08/microsoft-calls-for-ai-safety-laws-brad-smith)


---

<div id="attaques-kimsuky-ciblant-des-organisations-japonaises-en-2026"></div>

## Attaques Kimsuky ciblant des organisations japonaises en 2026

### Résumé

JPCERT/CC a observé en octobre 2026 des attaques par hameçonnage ciblé attribuées au groupe nord-coréen Kimsuky contre des organisations japonaises. Les messages utilisaient des expéditeurs usurpés et une archive hébergée dans le cloud contenant un fichier LNK déguisé en PDF portant sur un sommet États-Unis/Chine. L'exécution du fichier déclenchait des téléchargeurs VBS et batch, affichait un PDF leurre, obtenait une persistance via le dossier Démarrage, puis installait AnyDesk au moyen d'une tâche planifiée pour le contrôle à distance. JPCERT/CC rapproche cette activité de campagnes similaires menées en Corée du Sud, qui abusaient également d'AnyDesk et de Chrome Remote Desktop, ce qui suggère que le groupe privilégie désormais des outils d'accès distant légitimes plutôt que des implants sur mesure.

---

### Analyse opérationnelle

La chaîne d'attaque repose sur des leurres géopolitiques et des formats de fichiers détournés (LNK en PDF), puis sur des outils légitimes (VBS, batch, AnyDesk, Chrome Remote Desktop) qui contournent les détections basées sur des malwares connus. Les équipes SOC doivent surveiller l'exécution de wscript/cscript, la création de raccourcis dans le dossier Démarrage, les tâches planifiées récentes et l'apparition d'outils d'accès distant non approuvés. La détection doit aussi porter sur la messagerie : usurpation d'expéditeur, archives cloud et pièces jointes LNK. Le recours à des RMM légitimes complique l'attribution et la réponse : il faut distinguer l'usage administratif normal d'un détournement, en s'appuyant sur les horaires, les sources et les comptes associés.

---

### Implications stratégiques

Le ciblage d'organisations japonaises s'inscrit dans une campagne régionale plus large visant la Corée du Sud et les cercles diplomatiques, avec un objectif de renseignement stratégique sur les relations États-Unis/Chine. L'usage d'outils d'accès distant commerciaux réduit le coût de développement et brouille les pistes, rendant la détection plus dépendante de la gouvernance des logiciels que des signatures. Pour les organisations exposées (think tanks, universités, administrations), la priorité est la réduction de la surface d'exposition via le contrôle applicatif et la sensibilisation aux leurres géopolitiques.

---

### Recommandations

* Bloquer ou encadrer strictement les outils d'accès distant non approuvés (AnyDesk, Chrome Remote Desktop).
* Appliquer une politique d'application control interdisant l'exécution des LNK et scripts non signés.
* Renforcer SPF/DKIM/DMARC et la détection d'usurpation d'expéditeur sur les boîtes sensibles.
* Sensibiliser les équipes traitant des dossiers internationaux aux leurres sur les sommets diplomatiques.
* Surveiller le dossier Démarrage et les tâches planifiées créées après ouverture de pièces jointes.
* Partager les indicateurs avec les CERT nationaux et sectoriels.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Sensibiliser les collaborateurs aux leurres géopolitiques (sommets, notes diplomatiques) et aux fichiers LNK déguisés en PDF.
* Restreindre l'exécution des LNK et des scripts VBS/batch par politique d'application control.
* Bloquer ou encadrer les outils d'accès distant non approuvés (AnyDesk, Chrome Remote Desktop) et inventorier les usages légitimes.
* Durcir les règles de messagerie (SPF, DKIM, DMARC) et la détection d'usurpation d'expéditeur.

#### Phase 2 — Détection et analyse

* Détecter les e-mails avec expéditeur usurpé et pièces jointes/liens vers archives cloud contenant des LNK.
* Surveiller l'exécution de wscript/cscript et de scripts batch téléchargeant des charges utiles.
* Alerter sur la création de raccourcis dans le dossier Démarrage et sur l'installation d'AnyDesk ou Chrome Remote Desktop.
* Détecter les tâches planifiées créées peu après l'ouverture d'une pièce jointe.

#### Phase 3 — Confinement, éradication et récupération

* Isoler la machine compromise et révoquer les sessions et identifiants utilisés.
* Supprimer la persistance (raccourcis Démarrage, tâches planifiées) et désinstaller les outils d'accès distant non autorisés.
* Bloquer les domaines et URL de téléchargement identifiés et purger les e-mails malveillants des boîtes.
* Réinitialiser les comptes et vérifier l'absence de mouvement latéral.

#### Phase 4 — Activités post-incident

* Mettre à jour les règles de filtrage et les signatures de détection.
* Renforcer la politique d'usage des outils d'accès distant et la validation des logiciels.
* Former les cibles (affaires internationales, think tanks, universités) aux campagnes nord-coréennes.
* Partager les indicateurs avec les CERT et les partenaires sectoriels.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des fichiers LNK récents pointant vers des scripts VBS/batch ou des URL cloud.
* Rechercher les artefacts d'AnyDesk et Chrome Remote Desktop non approuvés sur le parc.
* Analyser les journaux de messagerie pour des expéditeurs usurpés et des leurres sur des sommets diplomatiques.
* Traquer les connexions sortantes vers des infrastructures de stockage cloud utilisées pour le dépôt de charges utiles.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566.001** | Spearphishing Attachment : expéditeurs usurpés et archive hébergée dans le cloud contenant un fichier LNK déguisé en PDF |
| **T1204.002** | Malicious File : exécution du raccourci LNK par la victime |
| **T1059.005** | Visual Basic : déclenchement d'un téléchargeur VBS |
| **T1059.003** | Windows Command Shell : téléchargeur batch |
| **T1547.001** | Registry Run Keys / Startup Folder : persistance via le dossier Démarrage |
| **T1219** | Remote Access Software : installation d'AnyDesk via tâche planifiée pour le contrôle à distance |

---

### Sources

* [https://blogs.jpcert.or.jp/en/2026/12/kimsuky.html](https://blogs.jpcert.or.jp/en/2026/12/kimsuky.html)


---

<div id="le-ransomware-emperador-utilise-le-nouvel-outil-systemkiller-pour-desactiver-les-protections-de-securite"></div>

## Le ransomware Emperador utilise le nouvel outil SystemKiller pour désactiver les protections de sécurité

### Résumé

Le groupe ransomware Emperador, relativement récent, utilise un outil personnalisé signé par Microsoft appelé SystemKiller, capable de désactiver les produits de sécurité d'une trentaine d'éditeurs avant de procéder au chiffrement des fichiers. Selon les recherches de Symantec, SystemKiller repose sur une approche « bring-your-own-vulnerable-driver » (BYOVD) qui nécessite moins d'étapes que les méthodes habituellement observées pour neutraliser les logiciels de sécurité.

---

### Analyse opérationnelle

L'intérêt de SystemKiller pour les équipes SOC réside dans l'usage d'un binaire signé Microsoft comme vecteur de chargement d'un pilote vulnérable : la signature légitime contourne une partie des contrôles de confiance et réduit le nombre d'étapes nécessaires pour tuer les protections. La surface d'attaque est le noyau Windows et la chaîne de chargement des pilotes. Les mesures techniques prioritaires sont l'activation d'HVCI, le déploiement de WDAC/AppLocker en mode bloquant sur les pilotes, l'application de la blocklist Microsoft des pilotes vulnérables, la protection contre la falsification des EDR et la télémétrie Sysmon EventID 6. La détection doit se concentrer sur les chargements de pilotes jamais vus dans l'environnement et sur les arrêts de services de sécurité, avec une corrélation rapide vers l'isolation de l'hôte.

---

### Implications stratégiques

Cette campagne illustre la professionnalisation et la commoditisation de l'écosystème ransomware : des groupes récents accèdent à des outils d'évasion matures, ce qui abaisse le niveau de compétence requis pour neutraliser des défenses complètes. Elle pose aussi la question de la confiance accordée aux binaires signés et de la responsabilité des éditeurs dans la gestion des pilotes vulnérables. Pour les directions, le risque est celui d'une fenêtre de détection réduite à quelques minutes entre l'évasion et le chiffrement, imposant des investissements dans la défense en profondeur noyau et dans la résilience des sauvegardes.

---

### Recommandations

* Activer HVCI et une politique WDAC/AppLocker bloquante sur le chargement des pilotes.
* Appliquer et maintenir la blocklist Microsoft des pilotes vulnérables, avec mise à jour automatisée.
* Vérifier la protection contre la falsification sur tous les agents EDR et restreindre les droits de désinstallation.
* Centraliser et alertir sur les événements de chargement de pilotes et d'arrêt de services de sécurité.
* Tester régulièrement la restauration hors ligne et l'immuabilité des sauvegardes.
* Traquer proactivement les artefacts BYOVD et les outils de type kill-switch de sécurité.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier et durcir les politiques de chargement de pilotes (WDAC/AppLocker, HVCI, blocklist Microsoft des pilotes vulnérables) sur l'ensemble du parc Windows.
* Vérifier que la protection contre la falsification (tamper protection) des EDR est activée et que les agents ne peuvent pas être désinstallés sans jeton d'administration dédié.
* Mettre en place une journalisation centralisée des événements de chargement de pilotes (Sysmon EventID 6, EventID 7045, télémétrie EDR) avec rétention suffisante.
* Tester la capacité de restauration hors ligne (sauvegardes immuables, procédures de rebuild) et documenter les dépendances critiques.

#### Phase 2 — Détection et analyse

* Surveiller le chargement de pilotes signés mais inhabituels ou jamais vus dans l'environnement, en particulier ceux connus comme vulnérables.
* Alerter sur les tentatives de désactivation/arrêt des services de sécurité (arrêt de service, suppression de clés de registre de protection, kill d'agents EDR).
* Corréler l'exécution d'un outil de type SystemKiller avec des signaux de reconnaissance locale et d'élévation de privilèges dans une fenêtre courte.
* Détecter les tentatives de suppression des journaux d'événements et les modifications de configuration des produits de sécurité.

#### Phase 3 — Confinement, éradication et récupération

* Isoler immédiatement le poste concerné du réseau et révoquer les sessions/ jetons associés au compte compromis.
* Bloquer par hash et par nom de pilote les binaires identifiés, et pousser la règle sur l'ensemble du parc via l'EDR.
* Réinitialiser les comptes administrateurs locaux et les secrets présents sur la machine (krbtgt si mouvement latéral détecté).
* Suspendre les partages réseau accessibles depuis l'hôte et vérifier l'intégrité des sauvegardes avant toute restauration.

#### Phase 4 — Activités post-incident

* Analyser la chronologie complète : vecteur d'accès initial, exécution de SystemKiller, comptes utilisés, données exfiltrées.
* Renforcer la politique de pilotes autorisés et ajouter les pilotes abusés à la blocklist interne.
* Revoir les droits d'administration locale et appliquer le principe du moindre privilège sur les serveurs et postes d'administration.
* Mettre à jour les playbooks et organiser un retour d'expérience avec les équipes SOC/IT et la direction.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher sur 90 jours les chargements de pilotes signés Microsoft non standard et les services créés de manière éphémère.
* Chercher des séquences de type désactivation de sécurité suivie d'exécution d'outils de chiffrement ou de suppression de clichés instantanés.
* Examiner les journaux de désinstallation d'antivirus/EDR et les tentatives d'altération de la protection contre la falsification.
* Traquer les artefacts associés à Emperador et aux familles utilisant des outils de kill-switch de sécurité (noms de binaires, chemins, clés de registre).

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1562.001** | Impair Defenses: Disable or Modify Tools — SystemKiller neutralise les produits de sécurité de 30 éditeurs avant le chiffrement. |
| **T1553.006** | Subvert Trust Controls: Code Signing Policy Modification — abus d'un binaire signé Microsoft pour charger un pilote vulnérable. |
| **T1068** | Exploitation for Privilege Escalation — exploitation d'un pilote vulnérable (BYOVD) pour obtenir des privilèges noyau. |
| **T1211** | Exploitation for Defense Evasion — mise hors service des protections avant l'action sur les objectifs. |
| **T1486** | Data Encrypted for Impact — chiffrement des fichiers en fin de chaîne d'attaque. |

---

### Sources

* [https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/](https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/)


---

<div id="comment-lia-agentique-transforme-le-paysage-des-cybermenaces-dans-le-secteur-de-la-sante"></div>

## Comment l'IA agentique transforme le paysage des cybermenaces dans le secteur de la santé

### Résumé

Unit 42 documente l'usage d'agents d'IA par les adversaires contre les organisations de santé, à grande échelle, ainsi que la transformation des systèmes d'IA cliniques en cible. Selon le rapport Health-ISAC Health Sector Heartbeat 2026 Q3, les organisations de santé représentent près de 10 % des incidents de sécurité des infrastructures critiques, contre une moyenne historique de 7,5 %, et les prestataires de soins sont des cibles de forte valeur en raison de leurs relations fournisseurs partagées. Les vecteurs identifiés sont l'automatisation de l'évaluation de la surface d'attaque, l'ingénierie sociale à grande échelle adaptée aux rôles, l'exploitation de l'identité, la vitesse de pivot interne et la classification automatisée des données à des fins d'extorsion. L'article souligne aussi que l'IA intégrée aux workflows cliniques constitue une nouvelle surface d'attaque pouvant exposer des PHI, manipuler des recommandations cliniques, altérer l'intégrité des dossiers ou perturber la délivrance des soins, avec des risques réglementaires HIPAA (amendes, supervision gouvernementale, poursuites).

---

### Analyse opérationnelle

Pour les équipes SOC/IT du secteur santé, la menace se traduit par des campagnes plus rapides et plus ciblées : reconnaissance automatisée des infrastructures exposées, leurres adaptés aux métiers cliniques, énumération de comptes et cartographie interne accélérée. Les contrôles prioritaires portent sur l'inventaire des IoMT et des intégrations tierces, l'authentification forte et l'accès conditionnel sur les comptes à privilèges et fournisseurs, la limitation des accès aux entrepôts de données PHI, et la surveillance des extractions massives. Il faut également étendre la détection aux systèmes d'IA eux-mêmes : journalisation des requêtes et des décisions, contrôle d'intégrité des modèles, validation des sorties cliniques. La réponse doit intégrer un mode dégradé clinique documenté, car l'indisponibilité des systèmes peut avoir un impact direct sur les soins.

---

### Implications stratégiques

La santé combine une criticité vitale et une maturité sécurité souvent hétérogène, ce qui en fait un terrain privilégié pour des attaques assistées par IA. Les conséquences dépassent la perte financière : elles touchent la sécurité des patients, la confiance du public et la conformité réglementaire (HIPAA, notifications obligatoires, supervision fédérale). L'écosystème de fournisseurs partagés crée un risque systémique où la compromission d'un prestataire peut affecter plusieurs organisations simultanément. Les décideurs doivent traiter l'IA à la fois comme un outil de défense et comme un actif critique à gouverner, avec des budgets dédiés à la résilience opérationnelle et à la sécurité des chaînes d'approvisionnement logicielles et matérielles.

---

### Recommandations

* Cartographier et classer par criticité les systèmes d'IA cliniques, les IoMT et les intégrations tierces.
* Imposer MFA et accès conditionnel sur tous les comptes à privilèges et les accès fournisseurs.
* Surveiller les extractions massives de PHI/PII et les requêtes de classification automatisée.
* Mettre en place une journalisation et un contrôle d'intégrité des modèles et des sorties d'IA.
* Tester régulièrement les procédures de continuité clinique en mode dégradé.
* Intégrer les risques IA dans l'analyse de risque HIPAA et les clauses de sécurité des contrats fournisseurs.
