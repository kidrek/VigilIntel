# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [Attaques NemesIIS : le backdoor EtherSnake peut survivre au patchage sur les serveurs Microsoft IIS](#attaques-nemesiis-le-backdoor-ethersnake-peut-survivre-au-patchage-sur-les-serveurs-microsoft-iis)
  * [Meet LOLA: The AI Agent That Ran Storm-3358’s ARTEX-Driven Bank Intrusions](#meet-lola-the-ai-agent-that-ran-storm-3358s-artex-driven-bank-intrusions)
  * [Paysage des menaces pour les systèmes d'automatisation industrielle. T3 2026](#paysage-des-menaces-pour-les-systemes-dautomatisation-industrielle-t3-2026)
  * [Mooncrack : l'attaquant cible les passerelles d'IA pour prendre le contrôle du cloud et voler des identifiants](#mooncrack-lattaquant-cible-les-passerelles-dia-pour-prendre-le-controle-du-cloud-et-voler-des-identifiants)
  * [Americana (KFC) par takeover](#americana-kfc-par-takeover)
  * [bakazac By bavacai](#bakazac-by-bavacai)
  * [Bain Capital par emperador](#bain-capital-par-emperador)
  * [GESBAC cyberattack and data leak affecting French local authorities (Dieppe-Maritime, Interco Normandie Sud Eure, Le Mans multimedia libraries)](#gesbac-cyberattack-and-data-leak-affecting-french-local-authorities-dieppe-maritime-interco-normandie-sud-eure-le-mans-multimedia-libraries)
  * [Possible Phishing 🎣  on: ⚠️hxxps[:]//desktop-ledgrecdn[.]wixstudio[.]com/web-en  🧬 Analysis at: https://urldna.io/scan/6b23905c3b77500002b95e37 #cybersecurity #phishing #infosec #urldna #scam #infosec](#possible-phishing-on-hxxpsdesktop-ledgrecdnwixstudiocomweb-en-analysis-at-httpsurldnaioscan6b23905c3b77500002b95e37-cybersecurity-phishing-infosec-urldna-scam-infosec)
  * [La Suisse a inculpé deux ressortissants russes dans le cadre de l'enquête sur le rançongiciel 8Base ; ils ont admis leurs crimes](#la-suisse-a-inculpe-deux-ressortissants-russes-dans-le-cadre-de-lenquete-sur-le-rancongiciel-8base-ils-ont-admis-leurs-crimes)
  * [Le gouvernement de l'Alberta touché par une cyberattaque, des données personnelles consultées : ministre](#le-gouvernement-de-lalberta-touche-par-une-cyberattaque-des-donnees-personnelles-consultees-ministre)
  * [OH : la ville de Moraine enquête sur une cyberattaque revendiquée](#oh-la-ville-de-moraine-enquete-sur-une-cyberattaque-revendiquee)
  * [Le département d'État américain met ses systèmes hors ligne après un incident de sécurité potentiel](#le-departement-detat-americain-met-ses-systemes-hors-ligne-apres-un-incident-de-securite-potentiel)
  * [Les « sharp boys » du Kenya, ces escrocs en ligne qui étendent leur toile jusqu’aux Etats-Unis](#les-sharp-boys-du-kenya-ces-escrocs-en-ligne-qui-etendent-leur-toile-jusquaux-etats-unis)
  * [Ardian : la société de gestion victime d’une cyberattaque, qualifiée d’« incident majeur »](#ardian-la-societe-de-gestion-victime-dune-cyberattaque-qualifiee-d-incident-majeur)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

La production CTI du jour est massivement dominée par 97 vulnérabilités, contre 23 violations de données, 15 articles, 6 items géopolitiques et 5 items réglementaires, sans aucun nouvel acteur de menace identifié. Cette asymétrie impose de prioriser la gestion des vulnérabilités exploitables et exposées plutôt que la seule veille thématique. Les 23 violations de données signalent une pression continue sur les données sensibles et justifient une vérification rapide des fuites, de leur périmètre et de leur impact. L’absence de threat_actors ne signifie pas absence d’activité adverse : elle limite surtout l’attribution et renforce le besoin de corréler vulnérabilités, brèches et contexte sectoriel. Les 6 items géopolitiques et 5 items réglementaires doivent être traités comme des facteurs de risque et de conformité, notamment pour anticiper sanctions, exigences de notification et pressions sur la chaîne d’approvisionnement. La priorité opérationnelle est donc un triage CTI fondé sur l’exploitabilité, l’exposition externe, l’impact métier et les échéances réglementaires, avec un suivi renforcé des correctifs critiques.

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
| **Mondial, États-Unis, Canada, Royaume-Uni, Chine** | Multi-secteurs : services financiers, gouvernement, technologie, défense, énergie, santé, industrie, télécommunications | Menace cyber : automatisation de l'offensive par IA générative (framework ARTEX) | ARTEX (Autonomous Red Team Execution) est un framework open-source de test d'intrusion piloté par LLM, publié en juillet 2026 avec une interface initialement en chinois. Il connecte un modèle de langage à des outils de sécurité existants et orchestre des agents (reconnaissance, découverte de vulnérabilités, tentatives d'exploitation, reporting) autour de deux graphes liés : un graphe d'actifs et un graphe d'exploration. Le FBI indique que des acteurs malveillants l'utilisent depuis au moins août 2026 contre des organisations de nombreux secteurs ; Microsoft et Google l'associent à des acteurs étatiques et criminels, et il aurait joué un rôle dans une compromission de chaîne d'approvisionnement touchant des locataires Microsoft 365 gérés par des MSP. Le dépôt d'origine a été retiré, mais des forks et versions modifiées circulent, dont au moins une image conteneur backdoorée. CISA recense ARTEX aux côtés de Cairn, PentAGI, HexStrike et d'autres frameworks offensifs assistés par IA. L'analyse de fond : ARTEX n'introduit pas de technique d'exploitation nouvelle ; il réutilise des faiblesses et des outils connus, mais il effondre le coût, le temps et le niveau d'expertise nécessaires. Le risque stratégique est donc une démocratisation de l'offensive à grande échelle, y compris pour des acteurs étatiques cherchant à industrialiser la reconnaissance et la pré-positionnement, et pour des acteurs criminels visant la chaîne d'approvisionnement des prestataires. | [https://fieldeffect.com/blog/artex-and-ai-powered-hacking](https://fieldeffect.com/blog/artex-and-ai-powered-hacking) |
| **Yémen, Arabie saoudite, Émirats arabes unis, Iran, Oman, Israël, Mer Rouge** | Défense et sécurité ; transport maritime et commerce international | Recomposition des rapports de force au Moyen-Orient : montée en puissance des Houthis et limites de l'autonomie stratégique saoudienne | La reprise des affrontements entre les Houthis et l'Arabie saoudite depuis l'été 2026 met fin à l'accalmie relative ouverte par la trêve de 2022, dans un contexte de guerre israélo-américaine contre l'Iran débutée en février 2026. Cette escalade prolonge en réalité une guerre nationale et régionale entamée en 2014-2015. Les Houthis ont consolidé leur légitimité en tenant tête à Riyad : ils dominent le nord du pays, s'imposent comme pouvoir de facto à Sanaa et ont reformulé leur récit en « résistance » nationale contre un ennemi extérieur, plutôt qu'en rébellion contre un pouvoir loyaliste. Le camp anti-houthi demeure divisé, notamment avec les séparatistes sudistes soutenus par Abou Dhabi et déterminés à tenir Aden. Sur le plan régional, réduire les Houthis à un simple proxy iranien est réducteur : le soutien de Téhéran est indéniable, mais le mouvement conserve une dimension nationale (héritage de l'imamat zaydite), des spécificités propres et une réelle agentivité. Depuis octobre 2023, il a émergé comme acteur régional incontournable, entravant la sécurité maritime en mer Rouge au nom de la solidarité palestinienne — combinaison d'une idéologie réelle et d'un calcul stratégique visant à renforcer son emprise interne, à maintenir « l'axe de la résistance » et à tester la retenue saoudienne et émirienne. L'escalade révèle en creux les limites de la défense saoudienne et interroge son autonomie stratégique, Riyad et Abou Dhabi n'ayant pas rejoint la coalition de liberté de navigation menée par Washington. | [https://www.iris-france.org/yemen-quand-les-houthis-bousculent-les-rapports-de-force-regionaux/](https://www.iris-france.org/yemen-quand-les-houthis-bousculent-les-rapports-de-force-regionaux/) |
| **Mondial, Palestine, Somaliland, Taïwan, Abkhazie, Ossétie du Sud, Kosovo, Transnistrie, Balkans, Caucase, Europe de l'Est** | Gouvernance, relations internationales, sécurité internationale | Géopolitique des acteurs non étatiques et redistribution des attributs de la souveraineté | Le dossier de la Revue internationale et stratégique (n° 143, automne 2026) interroge la circulation du pouvoir hors du cadre étatique : multinationales, plateformes numériques, diasporas, ONG, organisations sportives, groupes armés et entités en quête de reconnaissance exercent des attributs traditionnellement rattachés à la souveraineté (édicter la règle, contrôler l'infrastructure, représenter un collectif, rendre des comptes). Le constat central est que ces acteurs débordent l'État sans jamais cesser de composer avec lui. Les « États fantômes » illustrent la dissociation des attributs souverains : la Palestine est largement reconnue sans pleine effectivité territoriale ; le Somaliland administre un territoire sans être admis dans l'ordre international ; Taïwan conserve une forte capacité d'action malgré son isolement diplomatique. Les cas sécessionnistes stables (Abkhazie, Ossétie du Sud, Transnistrie, Kosovo, Somaliland) montrent que la reconnaissance dépend du choix d'autres États et que l'administration, la contrainte, la représentation et le commerce ne coïncident plus. Loin d'annoncer un monde postnational, ces marges révèlent les conventions qui fondent la centralité de l'État-nation et montrent qu'il se transforme tout en restant un modèle de légitimité internationale. Pour l'analyse de risque, ce cadre invite à cartographier des acteurs non étatiques capables d'exercer une autorité effective sur des territoires, des infrastructures ou des populations, et à ne pas limiter l'évaluation aux seuls États reconnus. | [https://www.iris-france.org/le-monde-au-dela-des-etats-cartographier-une-geopolitique-des-acteurs-non-etatiques/](https://www.iris-france.org/le-monde-au-dela-des-etats-cartographier-une-geopolitique-des-acteurs-non-etatiques/) |
| **Soudan, Darfour, Tchad, Libye, Chine, Corne de l'Afrique** | Économie et ressources (or, pétrole) ; défense et sécurité ; finance | Guerre économique et contrôle des ressources dans la crise soudanaise | Depuis avril 2023, le Soudan est en guerre entre les Forces armées soudanaises et les Forces de soutien rapide (FSR). L'article, appuyé sur un entretien avec le géographe Marc Lavergne, montre que les combats et le coût humain ne suffisent pas à expliquer la crise : celle-ci s'enracine dans des inégalités régionales, des rivalités politiques et la lutte pour le contrôle des richesses. L'armée occupe une place centrale dans l'économie — « une armée qui a un pays, et qui vit sur le pays » — via le Defense Industries System, plus de 250 entreprises contrôlées par l'armée pour une valeur estimée à environ 2 milliards de dollars. Après la perte des champs pétroliers du Sud-Soudan en 2011, l'armée s'est reportée sur l'or. Les régions périphériques (Darfour, zones sahéliennes) restent marginalisées, avec des postes clés concentrés dans la vallée du Nil ; les populations réclament un accès aux ressources et aux droits plutôt que la sécession. Pour contrer ses propres généraux, Omar el-Béchir a créé en 2013 une force dépendant directement du président, les FSR, issues notamment de gardes-frontières et d'anciens Janjawids. Les FSR taxent les passages frontaliers avec le Tchad et la Libye et exploitent l'or, avec la prise des mines de Jebel Amer au Darfour en 2017 ; ces revenus alimentent l'empire économique de Hemedti et de sa famille, notamment via la banque Al-Khaleej. Le conflit oppose donc deux pouvoirs économiques concurrents, avec des ingérences extérieures qui complexifient les rapports de force. | [https://www.portail-ie.fr/univers/enjeux-de-puissances-et-geoeconomie/2026/crise-du-soudan-anatomie-dune-guerre-economique/](https://www.portail-ie.fr/univers/enjeux-de-puissances-et-geoeconomie/2026/crise-du-soudan-anatomie-dune-guerre-economique/) |
| **Royaume-Uni, Chine, Taïwan, États-Unis, Venezuela** | Défense, cyber, politique étrangère | Utilité du cyber offensif comme levier de politique étrangère : doctrine de la National Cyber Force britannique | L'article de RUSI plaide pour que la National Cyber Force (NCF) britannique opère « par » le cyberespace plutôt que « dans » le cyberespace, en utilisant le cyber offensif comme levier de politique étrangère plutôt que comme un combat contre des hackers. La confusion entre cyberdéfense et cyberoffensif persiste dans le débat public, alimentée par le secret des opérations de la NCF. Deux représentations erronées sont écartées : une « cyber police » et une quête de suprématie dans le cyberespace. Les adversaires — criminels et États hostiles — ne cherchent pas l'affrontement cyber contre cyber : les criminels visent le rendement financier (hameçonnage et usurpation d'identité restent les deux types d'attaque les plus répandus contre les entreprises et associations britanniques), tandis que les États choisissent soigneusement le moment et la cible. L'exemple de l'APT Volt Typhoon, soupçonné de se pré-positionner dans des infrastructures critiques pour retarder une mobilisation américaine en cas d'invasion chinoise de Taïwan, illustre des « cyber faits accomplis » planifiés dans une campagne plus large, contre des cibles inconscientes, incapables ou peu disposées à répondre. La finalité de la force, selon Rupert Smith, est de remporter l'épreuve de volonté ; la NCF devrait donc considérer cette confrontation de volontés comme son objectif premier, en cohérence avec ses principes de campagne et une approche de statecraft agrégée dans le temps. L'article évoque aussi le contexte d'une opération spéciale américaine au Venezuela en janvier 2026, précédée d'une coupure d'électricité attribuée à une cyberattaque présumée. | [https://www.rusi.org/explore-our-research/publications/commentary/utility-cyber-force](https://www.rusi.org/explore-our-research/publications/commentary/utility-cyber-force) |
| **Royaume-Uni, Iran, Corée du Nord, Russie, Europe** | Finance et conformité ; enseignement supérieur et recherche ; biens à double usage et nucléaire | Financement de la prolifération et évasion de sanctions : menace iranienne et nord-coréenne sur la sécurité financière britannique | Le 23 novembre, le Trésor britannique (HMT) a publié la mise à jour tant attendue de l'évaluation nationale des risques (NRA) du Royaume-Uni en matière de financement de la prolifération (PF), cinq ans après la première édition. Ce document mesure l'efficacité d'une juridiction dans la lutte contre le financement de la prolifération des armes de destruction massive au sens du GAFI, mandat qui couvre l'Iran et la Corée du Nord, deux juridictions blacklistées considérées comme des menaces systémiques pour le système financier international. Alors que les capitales européennes se concentrent sur Moscou, Téhéran et Pyongyang — « les sbires » — disposent de pactes de coopération complets avec le Kremlin et fournissent des modes opératoires d'évasion de sanctions. Le Royaume-Uni place souvent l'Iran en tête et la RDPC en second des menaces de PF : l'Iran, État seuil nucléaire, conserve capacités techniques, matériaux et expertise et s'appuie sur des réseaux d'approvisionnement pour obtenir des biens militaires, à double usage et des technologies sensibles, avec des risques de détournement de biens d'origine britannique via des routages complexes et des documents opaques. Deux facteurs expliquent cette exposition : l'offre technologique britannique (biens à double usage, savoir-faire nucléaire) et la deuxième plus grande diaspora iranienne d'Europe, qui offre une couverture à des opérateurs. L'enseignement supérieur constitue une typologie inhabituelle mais pertinente : le rapport 2025 de l'Intelligence and Security Committee sur l'Iran décrit le ciblage d'étudiants et l'acquisition de savoir-faire nucléaire via des étudiants, chercheurs, universitaires invités, recherches collaboratives et activités cyber contre les systèmes, données et partenariats académiques. Le recours à des intermédiaires « intellectuels bien positionnés » déjà présents dans le pays permet de contourner les sanctions depuis l'Europe. | [https://www.rusi.org/explore-our-research/publications/commentary/minions-iran-and-north-korea-threaten-uk-financial-security](https://www.rusi.org/explore-our-research/publications/commentary/minions-iran-and-north-korea-threaten-uk-financial-security) |

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

| Titre | Auteur/Organisme | Date | Juridiction | Référence | Description | Source(s) |
|---|---|---|---|---|---|---|
| CELEX:C/2026/06574 et CELEX:C/2026/06575 (OJ C/2026/6574 et C/2026/6575) | Parlement européen / Office des publications de l'Union européenne (EUR-Lex) | 2026-12-17 | Union européenne | CELEX:C/2026/06574 et CELEX:C/2026/06575 (OJ C/2026/6574 et C/2026/6575) | Les deux documents constituent les comptes rendus in extenso des séances plénières du Parlement européen des 15 et 16 décembre 2025, publiés au Journal officiel de l'UE (série C) le 17 décembre 2026. Le premier couvre notamment le débat sur le meurtre de Mehdi Kessaci et la nécessité d'une action européenne ambitieuse contre le trafic de drogue, les incitations aux investissements de défense dans le budget de l'UE (mise en œuvre du plan ReArm Europe), la modification de certains règlements de la PAC (conditionnalité, types d'intervention, gouvernance des données et de l'interopérabilité, contrôles et sanctions) ainsi que des questions institutionnelles (levées d'immunité, actes délégués, propositions d'actes de l'Union). Le second porte sur la sortie progressive des importations de gaz naturel russe et l'amélioration du suivi des dépendances énergétiques potentielles, le paquet « réseaux » et la maîtrise des prix de l'énergie par des infrastructures robustes, puis sur une série de votes : clause de sauvegarde bilatérale de l'accord UE-Mercosur pour les produits agricoles, établissement d'un prêt de réparations à l'Ukraine, amendement de la directive sur le règlement extrajudiciaire des litiges de consommation, et licences obligatoires de brevets en situation de crise. Pour une équipe CTI, ces textes n'ont pas de valeur d'alerte opérationnelle directe mais constituent un signal réglementaire faible à fort impact potentiel : ils dessinent les futures obligations et incitations dans les secteurs de l'énergie, de la défense, de l'agroalimentaire et de la propriété intellectuelle, ainsi que le cadrage politique de la lutte contre le narcotrafic (recoupant les enjeux de criminalité organisée et de sécurité économique). La mention de la gouvernance des données et de l'interopérabilité dans la réforme de la PAC mérite une attention particulière, car elle peut se traduire par de nouvelles exigences de traçabilité et de partage de données entre opérateurs et autorités. | [https://eur-lex.europa.eu/./legal-content/AUTO/?uri=CELEX:C/2026/06574](https://eur-lex.europa.eu/./legal-content/AUTO/?uri=CELEX:C/2026/06574)<br>[https://eur-lex.europa.eu/./legal-content/AUTO/?uri=CELEX:C/2026/06575](https://eur-lex.europa.eu/./legal-content/AUTO/?uri=CELEX:C/2026/06575) |
| Projet de loi canadien C-22 (adoption parlementaire finale) | Parlement du Canada / Gouvernement du Canada (contesté par la Canadian Civil Liberties Association – CCLA) | 2026-12-17 | Canada | Projet de loi canadien C-22 (adoption parlementaire finale) | La Canadian Civil Liberties Association dénonce l'adoption définitive du projet de loi C-22, qui instaure un régime de « surveillance par conception » (surveillance by design) présenté comme une atteinte majeure à la vie privée et à la sécurité numérique de l'ensemble des Canadiens et, par ricochet, des utilisateurs étrangers de services canadiens. Le calendrier est notable : l'approbation parlementaire finale est intervenue la même semaine où le Premier ministre a déclaré une « crise » de sécurité face à l'escalade de cyberattaques dopées à l'IA. Pour l'analyse CTI, ce texte crée un point de tension classique entre impératifs d'accès légal aux communications et robustesse cryptographique : un régime d'accès ou de facilitation par conception élargit la surface d'attaque, crée des points de défaillance uniques et des cibles de choix pour des acteurs étatiques ou criminels, et peut fragiliser la confiance dans l'écosystème numérique canadien. Les fournisseurs de services, opérateurs télécoms et éditeurs de logiciels canadiens devront probablement adapter leurs architectures, leurs procédures de réponse aux réquisitions et leur documentation de conformité, avec un risque de contentieux constitutionnel et de divergence réglementaire avec l'UE (RGPD, ePrivacy) et d'autres juridictions. | [https://ccla.org/privacy/ccla-denounces-adoption-of-bill-c-22-which-will-undermine-privacy-and-cybersecurity/](https://ccla.org/privacy/ccla-denounces-adoption-of-bill-c-22-which-will-undermine-privacy-and-cybersecurity/)<br>[https://mstdn.ca/@atomicker/117804035584314950](https://mstdn.ca/@atomicker/117804035584314950) |
| Déclarations de Bill Gates (CNBC « Squawk Box ») et lettre ouverte au Congrès sur la régulation de l'IA | Déclarations publiques d'un acteur privé (Bill Gates) et lettre ouverte au Congrès des États-Unis ; pas d'acte réglementaire adopté | 2026-12-17 | États-Unis / international | Déclarations de Bill Gates (CNBC « Squawk Box ») et lettre ouverte au Congrès sur la régulation de l'IA | Bill Gates prédit une recrudescence des cyberattaques à un rythme hebdomadaire sous l'effet d'outils d'IA de plus en plus puissants, et indique avoir plaidé auprès des parlementaires américains pour une régulation des modèles les plus dangereux, incluant des mécanismes de refus, de journalisation et de traçabilité des tentatives de détournement. L'article cite des cas concrets : divulgation d'une faille vieille de plus de vingt ans dans PHP (logiciel sous-jacent à une large part du web), ciblage de banques et d'agences gouvernementales, rançongiciel contre un grand groupe agroalimentaire. Le concept de hackers « centaures » (humain + IA) est central : automatisation de la reconnaissance et de l'exploitation, découverte accélérée de vulnérabilités négligées. Le débat sur la régulation est toutefois biaisé par un risque de capture réglementaire, les acteurs dominants pouvant façonner les règles à leur avantage. Pour le CTI, l'élément actionnable n'est pas la prédiction mais la tendance : réduction du temps entre divulgation et exploitation, industrialisation de la recherche de failles, et pression politique croissante pour un régulateur dédié de l'IA aux États-Unis. | [https://futurism.com/future-society/bill-gates-says-were-screwed](https://futurism.com/future-society/bill-gates-says-were-screwed)<br>[https://connectop.us/@CharlieMcHenry/117803407171993475](https://connectop.us/@CharlieMcHenry/117803407171993475) |
| Enquête annuelle ONUDC sur l'opium en Afghanistan (29 octobre 2026) ; rapports PNUD (mai 2026), EUDA (juin 2026) et étude conjointe EUDA-Europol (janvier 2024) | ONUDC, PNUD, Agence de l'Union européenne sur les drogues (EUDA), Europol ; analyse du Portail de l'IE | 2026-12-17 | Afghanistan / Union européenne | Enquête annuelle ONUDC sur l'opium en Afghanistan (29 octobre 2026) ; rapports PNUD (mai 2026), EUDA (juin 2026) et étude conjointe EUDA-Europol (janvier 2024) | Quatre ans après l'interdiction talibane d'avril 2022, la production afghane d'opium repart fortement à la hausse : les surfaces cultivées progressent de 330 % (d'environ 10 000 à plus de 43 000 hectares) et la production est multipliée par cinq pour atteindre près de 1 500 tonnes, avec une présence du pavot dans 16 des 34 provinces (contre 11 en 2025) et une concentration de 74 % de la production dans le nord-est. L'interdiction avait fait chuter les surfaces de 95 % et les revenus agricoles de 1,3 milliard à 110 millions de dollars, mais la reconversion a échoué faute de débouchés, dans un contexte de précarité massive (28 millions d'Afghans sous le seuil des besoins essentiels en 2025) et de baisse de l'aide internationale. Le marché européen de l'héroïne, historiquement dépendant de l'Afghanistan, n'a pas été durablement désorganisé : l'EUDA observe une disponibilité stable, grâce à des stocks afghans estimés à près de 12 000 tonnes en 2025 et à une diversification régionale (Baloutchistan pakistanais, plus de 9 000 hectares). La valeur annuelle du marché de détail de l'héroïne dans l'UE est évaluée à 5,2 milliards d'euros. L'enjeu de sécurité économique est double : consolidation des revenus des réseaux criminels et infiltration de l'économie légale (blanchiment, sociétés écrans, corruption), avec un effet d'entraînement sur les circuits financiers et logistiques européens. | [https://www.portail-ie.fr/univers/surete-et-gouvernance-des-risques/2026/afghanistan-la-reprise-de-lopium-menace-t-elle-la-securite-economique-europeenne/](https://www.portail-ie.fr/univers/surete-et-gouvernance-des-risques/2026/afghanistan-la-reprise-de-lopium-menace-t-elle-la-securite-economique-europeenne/) |
| Décision de la Commission européenne – amende DSA de 1,91 milliard d'euros infligée à TikTok (décembre 2026) | Commission européenne (règlement sur les services numériques – DSA) | 2026-12-17 | Union européenne | Décision de la Commission européenne – amende DSA de 1,91 milliard d'euros infligée à TikTok (décembre 2026) | La Commission européenne inflige à TikTok une amende record de 1,91 milliard d'euros au titre du DSA, la plus élevée jamais prononcée sous ce règlement, pour un design addictif favorisant un usage excessif, en particulier chez les mineurs et les adultes vulnérables. Les éléments retenus incluent le défilement infini, l'absence de pauses d'écran et l'usage nocturne par les enfants ; la Commission s'appuie sur des données publiques montrant plus de 500 vidéos visionnées par jour et 15 % des mineurs passant plus de quatre heures quotidiennes sur la plateforme, ainsi que sur un défaut d'évaluation et d'atténuation des risques pour le bien-être des utilisateurs. TikTok (groupe ByteDance), qui revendique 189 millions d'utilisateurs dans l'UE, conteste la décision, dénonce un motif politique et annonce un recours. La plateforme dispose jusqu'à mai pour soumettre un plan d'action, sous peine d'astreintes journalières pouvant atteindre 5 % de son chiffre d'affaires mondial moyen ; le plafond d'amende DSA est de 6 % du chiffre d'affaires mondial. Pour le CTI et la conformité, cette décision fixe un précédent : l'évaluation des risques systémiques et la conception même du produit deviennent des objets de sanction, ce qui élargit le périmètre de la conformité au-delà de la modération de contenu vers l'ingénierie produit, la mesure d'impact et la documentation des risques. | [https://securityaffairs.com/205806/laws-and-regulations/eu-fines-tiktok-a-record-e1-91-billion-over-addictive-design.html](https://securityaffairs.com/205806/laws-and-regulations/eu-fines-tiktok-a-record-e1-91-billion-over-addictive-design.html) |

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Énergie — raffinage, distribution de carburants et négoce de gaz** | Orlen (groupe énergétique polonais) — raffinerie de Płock | Aucune donnée personnelle ou industrielle exfiltrée n'a été confirmée publiquement. L'impact documenté porte sur la disponibilité des systèmes IT : raffinerie de Płock (déconnexion IT), plateforme de trading de gaz, paiements en stations-service et systèmes de commande/livraison de l'unité tchèque. | Inconnu | [https://securityaffairs.com/205799/security/polands-energy-sector-faces-another-cyberattack-one-year-after-dynowiper.html](https://securityaffairs.com/205799/security/polands-energy-sector-faces-another-cyberattack-one-year-after-dynowiper.html) |
| **Voyage et réservation en ligne (OTA)** | Booking.com (via un prestataire tiers de vérification d'identité) | Informations personnelles issues de documents d'identité (passeports, cartes nationales d'identité), images soumises lors de la vérification d'identité, résultats des contrôles de vérification. Aucun mot de passe, aucune donnée de carte bancaire ni enregistrement de réservation n'est concerné selon la notification. | Inconnu | [https://hackread.com/booking-com-passport-id-data-risk-after-vendor-breach/](https://hackread.com/booking-com-passport-id-data-risk-after-vendor-breach/) |
| **Multi-secteurs — technologies de l'information secteur le plus représenté ; Inde et Brésil principaux pays identifiés** | Multiples organisations revendiquées (38 enregistrements associés à Vexy, septembre-décembre 2026) | Données de victimes revendiquées sur le site de fuite (données d'entreprise exfiltrées avant chiffrement, selon le modèle de double extorsion). Le détail des données par victime n'est pas documenté dans la source ; 38 enregistrements de victimes revendiquées ou annoncées sont recensés, sans confirmation indépendante. | Inconnu | [https://threatmon.io/vexy-ransomware-raas-victim-analysis/](https://threatmon.io/vexy-ransomware-raas-victim-analysis/) |
| **Santé et action sociale — établissement public pour personnes en situation de handicap** | Wonju Comprehensive Welfare Center for People with Disabilities (Corée du Sud) | Aucune fuite de données personnelles confirmée à ce jour. Les données potentiellement à risque sont les dossiers des usagers et les données administratives hébergées sur le serveur infecté ; le périmètre et le volume restent à déterminer. | Inconnu | [https://databreaches.net/2026/12/17/kr-wonju-disability-center-hit-by-ransomware/](https://databreaches.net/2026/12/17/kr-wonju-disability-center-hit-by-ransomware/) |
| **Santé — cabinets de médecine générale (soins primaires, NHS)** | Alconbury and Brampton Surgeries (Royaume-Uni) | Non précisé dans la source accessible. Par nature, les données potentiellement concernées sont les données patients des cabinets (identité, coordonnées, informations de santé, rendez-vous). Le périmètre et le volume restent à confirmer auprès des communications officielles du NHS et de l'ICO. | Inconnu | [https://databreaches.net/2026/12/17/uk-alconbury-and-brampton-surgeries-statement-after-data-breach/](https://databreaches.net/2026/12/17/uk-alconbury-and-brampton-surgeries-statement-after-data-breach/) |
| **Ingénierie et services numériques (ESN / conseil en R&D et ingénierie)** | Akkodis France | Nom, prénom, adresse postale, adresses e-mail et numéro de compte (probablement bancaire) de salariés et anciens salariés d'Akkodis France. Le volume exact de personnes concernées n'est pas connu. | Inconnu | [https://infonewscyber.fr/info/akkodis-france-fuite-de-donnees-visant-salaries-et-anciens-salaries-79220699d25b7947](https://infonewscyber.fr/info/akkodis-france-fuite-de-donnees-visant-salaries-et-anciens-salaries-79220699d25b7947)<br>[https://infosec.exchange/@infonewscyber/117804330474760127](https://infosec.exchange/@infonewscyber/117804330474760127) |
| **Administration publique / gouvernement provincial (Canada)** | Gouvernement de l'Alberta (Canada) | Confirmé : « certaines informations personnelles » de certains Albertains (types, volume et systèmes non précisés). Non vérifié (revendication Azur) : dossiers RH et financiers, factures liées aux feux de forêt, bases de données, code source et sauvegardes, pour un total allégué de 523 Go dont 415 Go sur 26 comptes Azure. | Inconnu | `hxxps://blog[.]jayakrishnancp[.]com/post/alberta-confirms-personal-data-accessed-reverses-earlier-line`<br>`hxxps://therecord[.]media/canada-alberta-cyberattack-data`<br>`hxxps://www[.]theedmontonedit[.]com/news/alberta-government-confirms-data-breach-azur` |
| **E-commerce / retail et portefeuilles de cryptomonnaies (via prestataire d'avis clients)** | Yotpo (fournisseur d'avis et de marketing e-commerce) — clients affectés dont Ledger, Kathmandu et Rip Curl | Données clients détenues par Yotpo pour le compte de ses clients : identité, coordonnées et informations liées aux commandes/avis (périmètre exact non confirmé). Clients cités : Ledger, Kathmandu, Rip Curl. | Inconnu | `hxxps://newisty[.]com/blog/ledger-customer-data-exposed-through-breach-at-reviews-vendor-yotpo`<br>`hxxps://www[.]abc[.]net[.]au/news/2026-12-17/yotpo-data-breach-hits-major-retailers-kathmandu-ripcurl/107511614` |
| **Transport / autopartage (services numériques grand public)** | Park24 / Times Mobility (service d'autopartage Times Car, Japon) | Environ 6,79 millions de comptes clients ; 2,36 millions d'images de pièces d'identité fuitées ou potentiellement fuitées ; données de la base clients accessible via le web shell. | 6790000 | `hxxps://japancyberwatch[.]com/articles/ppc-park24-guidance-known-vulnerability-out-of-support-2026` |
| **Services publics municipaux (eau, électricité, services de la ville) — Missouri, États-Unis** | Marshall Municipal Utilities (service public municipal, Missouri, États-Unis) | Non confirmé. Qilin revendique la détention de données de Marshall Municipal Utilities ; aucun volume, type de données ni échantillon n'a été publié à ce stade. | Inconnu | `hxxps://defcon[.]social/@darkeye/117803542373117360` |
| **Luxe / horlogerie — e-commerce** | OMEGA (horloger suisse de luxe) | Données clients liées aux commandes passées entre 2017 et 2021 via le module de paiement tiers (identité, coordonnées et informations de commande ; périmètre exact non confirmé). | Inconnu | `hxxps://www[.]bleepingcomputer[.]com/news/security/luxury-watchmaker-omega-discloses-data-breach-impacting-customers/` |
| **Assurance (Italie)** | Prima Assicurazioni (assureur, Italie) | Non confirmé précisément. N0n revendique la détention et la mise à disposition de données de Prima Assicurazioni via un lien de téléchargement direct ; le volume et les types de données ne sont pas détaillés dans la source. | Inconnu | `hxxps://defcon[.]social/@darkeye/117803410206614394` |
| **Commerce en ligne / distribution (Suisse)** | Digitec Galaxus | Non confirmé à ce stade. Revendication d'exfiltration de données clients et internes ; 79 adresses e-mail de domaine identifiées par le renseignement HIBR. | Inconnu | [https://defcon.social/@darkeye/117803279244802872](https://defcon.social/@darkeye/117803279244802872) |
| **Voyage / réservation en ligne (et prestataires de vérification d'identité)** | Booking.com (utilisateurs) — possible implication du prestataire de vérification d'identité AU10TIX | Passeports, cartes d'identité et selfies (documents de vérification d'identité) ; des données de réservation avaient déjà été exposées antérieurement. | Inconnu | [https://welley.social/g/hndigest/@best/posts/pt_01ma2nedc6emk90apd3pev8m3f](https://welley.social/g/hndigest/@best/posts/pt_01ma2nedc6emk90apd3pev8m3f)<br>[https://cyberveille.curated.co/issues/597](https://cyberveille.curated.co/issues/597)<br>[https://mastodon.social/@cyberveille/117801794378795942](https://mastodon.social/@cyberveille/117801794378795942) |
| **Études de marché / données analytiques (États-Unis)** | EMARKETER | Enregistrements issus des bases d'EMARKETER (données de contact professionnelles, informations clients/abonnés) ; 37 846 681 enregistrements indexés, 238 adresses e-mail de domaine identifiées. | 37846681 | [https://defcon.social/@darkeye/117803140826875626](https://defcon.social/@darkeye/117803140826875626) |
| **Éditeur de logiciel / gestionnaire de mots de passe (États-Unis, Canada, Europe)** | 1Password | Enregistrements de clients de l'environnement américain : noms, adresses e-mail, permissions de compte, jetons d'invitation et de récupération, date et heure du dernier changement de mot de passe. Aucun coffre, mot de passe de compte ni Secret Key selon l'éditeur. | Inconnu | [https://nerds.xyz/2026/12/1password-ditching-linux-security-breach/](https://nerds.xyz/2026/12/1password-ditching-linux-security-breach/)<br>[https://mastodon.xyz/@brianfagioli/117804359093164960](https://mastodon.xyz/@brianfagioli/117804359093164960) |
| **Commerce en ligne / literie et linge de maison (France)** | Bonsoirs (via le prestataire Yotpo) | Noms, adresses e-mail, numéros de téléphone et détail des commandes des clients de Bonsoirs (et d'autres marques clientes de Yotpo). | Inconnu | [https://infonewscyber.fr/info/les-commandes-des-clients-de-bonsoirs-exposees-dans-une-fuite-de-donne-7720f651170d8f1c](https://infonewscyber.fr/info/les-commandes-des-clients-de-bonsoirs-exposees-dans-une-fuite-de-donne-7720f651170d8f1c)<br>[https://infosec.exchange/@infonewscyber/117803503462869517](https://infosec.exchange/@infonewscyber/117803503462869517) |
| **Finance / fintech — application de gestion de budget (France)** | Linxo (application de gestion de budget du Crédit Agricole) | Noms, IBAN, soldes de comptes et historique des transactions d'environ 400 000 utilisateurs français. | 400000 | [https://cyberveille.curated.co/issues/597](https://cyberveille.curated.co/issues/597)<br>[https://mastodon.social/@cyberveille/117801794378795942](https://mastodon.social/@cyberveille/117801794378795942) |
| **Commerce en ligne / articles de magie (France, PME)** | Bigmagie | Nom, prénom et adresse d'environ 20 433 clients ou inscrits ; périmètre exact à confirmer. | 20433 | [https://infonewscyber.fr/info/bigmagie-fuite-revendiquee-visant-20-433-clients-71016dd96cf3b22d](https://infonewscyber.fr/info/bigmagie-fuite-revendiquee-visant-20-433-clients-71016dd96cf3b22d)<br>[https://infosec.exchange/@infonewscyber/117804192656748154](https://infosec.exchange/@infonewscyber/117804192656748154) |
| **Association / organisation philosophique et culturelle (France)** | Grand Orient de France | Nom, adresse électronique et contenu de la demande d'environ 1 203 demandeurs de la bibliothèque ; volume exact à confirmer. | 1203 | [https://infonewscyber.fr/info/grand-orient-de-france-fuite-revendiquee-visant-1-203-demandeurs-49d01d8dd5b322d0](https://infonewscyber.fr/info/grand-orient-de-france-fuite-revendiquee-visant-1-203-demandeurs-49d01d8dd5b322d0)<br>[https://infosec.exchange/@infonewscyber/117804054827503170](https://infosec.exchange/@infonewscyber/117804054827503170) |
| **Cryptomonnaies / portefeuilles matériels (hardware wallets) et commerce en ligne** | Ledger | Données de commandes clients : identité, adresses de livraison et de facturation, adresses e-mail, numéros de téléphone, détails et historique des achats de produits Ledger. Le périmètre exact et la confirmation d'une copie effective des données restent à préciser. Aucune indication à ce stade de compromission des clés privées ou des portefeuilles matériels eux-mêmes. | Inconnu | [https://infonewscyber.fr/info/ledger-les-commandes-de-ses-clients-en-fuite-apres-une-cyberattaque-574f343a631245b7](https://infonewscyber.fr/info/ledger-les-commandes-de-ses-clients-en-fuite-apres-une-cyberattaque-574f343a631245b7)<br>[https://infosec.exchange/@infonewscyber/117803641300636164](https://infosec.exchange/@infonewscyber/117803641300636164) |
| **E-commerce / vente en ligne d'aliments pour animaux de compagnie (retail)** | Ultra Premium Direct | Données clients présumées : identité, adresses e-mail, numéros de téléphone, adresses de livraison et de facturation, historique et détails des commandes. Le périmètre exact, le volume et la confirmation d'une copie effective ne sont pas établis à ce stade. | Inconnu | [https://infonewscyber.fr/info/ultra-premium-direct-deuxieme-fuite-de-donnees-clients-en-moins-de-qua-96ddf7adaf830216](https://infonewscyber.fr/info/ultra-premium-direct-deuxieme-fuite-de-donnees-clients-en-moins-de-qua-96ddf7adaf830216)<br>[https://infosec.exchange/@infonewscyber/117803916969121124](https://infosec.exchange/@infonewscyber/117803916969121124) |
| **Services essentiels / utilities (eau potable, gaz, électricité) — secteur public suisse** | Services industriels de Genève (SIG) | Données clients/abonnés présumées : identité, adresses, coordonnées (e-mail, téléphone), références de contrat ou de compteur, éventuellement données de consommation et coordonnées de paiement. Le périmètre exact, le volume et la confirmation d'une copie effective ne sont pas établis à ce stade. | Inconnu | [https://infonewscyber.fr/info/geneve-les-donnees-des-clients-des-sig-fournisseur-deau-et-delectricit-a787802a68ca4f91](https://infonewscyber.fr/info/geneve-les-donnees-des-clients-des-sig-fournisseur-deau-et-delectricit-a787802a68ca4f91)<br>[https://infosec.exchange/@infonewscyber/117803779152116994](https://infosec.exchange/@infonewscyber/117803779152116994) |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-131524** | 10.0 | N/A | TRUE | Cisco Secure Firewall Adaptive Security Appliance (ASA) et Cisco Secure Firewall Threat Defense (FTD) — serveur web VPN | Débordement de tampon basé sur le tas (CWE-122) dans le serveur web VPN, permettant un déni de service ou une exécution de code arbitraire à distance | Compromission totale de l'équipement de sécurité périmétrique : exécution de code root, modification de la configuration, manipulation du trafic, vol de secrets et de credentials VPN, persistance, déni de service et pivot vers les réseaux internes. Un équipement de bordure compromis permet à l'attaquant de désactiver les politiques de sécurité et de mener des attaques ultérieures contre l'infrastructure connectée. | Active | Appliquer sans délai les versions corrigées : ASA 9.16.4.103, 9.18.4.94, 9.20.4.49, 9.22.3.26, 9.23.1.47, 9.24.1.26 (et migration pour les versions antérieures à 9.16) ; FTD 10.0.2, 10.1.0, 7.2.12, 7.4.8, 7.6.6, 7.7.13, 7.0.10 (et migration pour les versions antérieures à 7.0.10). Mettre à jour vers la version la plus récente disponible car d'autres vulnérabilités affectent ces équipements (CERTFR-2026-AVI-1742). Si le patch ne peut être appliqué immédiatement, désactiver le SSL VPN et l'IKEv2 Remote Access avec services clients, restreindre l'accès aux interfaces VPN et d'administration aux réseaux de confiance, et appliquer le guide de durcissement Cisco. Après remédiation, vérifier l'absence de comptes, fichiers ou configurations malveillants et révoquer les secrets exposés. | [https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/](https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/)<br>[https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html](https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html)<br>[https://socprime.com/blog/cve-2026-131524-and-cve-2026-142383-analysis/](https://socprime.com/blog/cve-2026-131524-and-cve-2026-142383-analysis/) |
| **CVE-2026-142383** | 9.8 | N/A | TRUE | Fortinet FortiWeb (interface d'administration GUI) — versions 8.0.2 à 8.0.5, 7.6.5 à 7.6.9, 7.4.10 à 7.4.13, 7.2.12 | Path traversal dans le composant GUI permettant de contourner l'authentification et d'exécuter des requêtes avec les privilèges administrateur (CWE-22 / contournement d'authentification) | Prise de contrôle administrative complète du WAF, création de comptes persistants survivant au patch, exfiltration de la configuration et des secrets stockés, accès aux applications internes situées derrière le WAF, voire exécution de code dans le réseau interne via la console de déploiement applicatif. Le WAF étant un point de passage obligé du trafic web, sa compromission permet la manipulation des politiques de sécurité et l'accès latéral. | Active | Mettre à jour vers FortiWeb 8.0.6, 7.6.10, 7.4.14 ou 7.2.13 selon la branche. Après mise à jour, auditer et supprimer les comptes administrateurs non légitimes, réinitialiser tous les mots de passe administrateurs et faire tourner les secrets contenus dans la configuration. Retirer l'interface de management de l'Internet et la restreindre aux réseaux de confiance. Bloquer les IP malveillantes identifiées. Aucun contournement ni patch virtuel n'est publié par Fortinet. | [https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html](https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html)<br>[https://fieldeffect.com/blog/fortinet-vulnerability-enables-admin-access](https://fieldeffect.com/blog/fortinet-vulnerability-enables-admin-access)<br>[https://socprime.com/blog/cve-2026-131524-and-cve-2026-142383-analysis/](https://socprime.com/blog/cve-2026-131524-and-cve-2026-142383-analysis/) |
| **CVE-2026-154269** | N/A | N/A | TRUE | Drupal Core — module JSON:API (versions 11.x antérieures à 11.4.15 ou 11.5.1, 12.x antérieures à 12.0.1, versions antérieures à 10.6.24) | Contrôles d'accès insuffisants (missing authorization) dans le module JSON:API, permettant une divulgation d'informations sans authentification | Divulgation de données restreintes du site (contenus non publiés, données utilisateurs ou internes exposées via l'API) à un attaquant non authentifié. L'impact est limité à la confidentialité, mais peut concerner des données sensibles ou personnelles et faciliter des attaques ultérieures par reconnaissance. | Active | Mettre à jour vers Drupal 12.0.1, 11.5.1, 11.4.15, ou 10.6.24 pour Drupal 10 (version unique, suivie d'une migration vers 11.4 ou supérieure). Les branches 11.3.x et antérieures, 8 et 9 sont en fin de vie et ne recevront aucun correctif. Si la mise à jour est impossible immédiatement, désinstaller le module JSON:API après vérification des dépendances. Drupal Steward ne couvre qu'une partie des vecteurs connus et ne dispense pas de la mise à jour. Vérifier que jsonapi.debug n'est pas activé en production. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1741/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1741/)<br>[https://thehackernews.com/2026/12/drupal-warns-of-actively-exploited.html](https://thehackernews.com/2026/12/drupal-warns-of-actively-exploited.html)<br>[https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-151754** | 9.2 | N/A | TRUE | Barracuda Email Security Gateway (ESG) — firmware antérieur à 9.4.0.033 (branches 9.4.x, 9.3.x, 9.2.x, 9.1.x et antérieures) | Injection de commandes OS non authentifiée dans l'interface web (composant de traitement des journaux de messagerie) | Compromission complète de la passerelle de messagerie avec accès root, installation de fichiers persistants, effacement des journaux pour masquer les traces, et risque d'interception ou de manipulation du flux de messagerie et de vol d'identifiants. L'appliance étant un point de passage du trafic email, sa compromission peut faciliter des attaques ultérieures contre les systèmes internes. | Active | Appliquer le correctif BNSF-40690 sur les branches 9.4.x, 9.3.x et 9.2.x ; migrer vers le firmware 9.4.0.033 pour les versions 9.1.x et antérieures. Vérifier la présence effective de BNSF-40690 plutôt que le seul numéro de version. Restreindre l'accès à l'interface web aux réseaux de confiance. Après correctif, rechercher et supprimer les fichiers inattendus, tâches planifiées et lacunes de journaux, et contacter le support Barracuda en cas de suspicion de compromission. Anticiper les impacts de la migration vers 9.4 (réentraînement des bases bayésiennes, échec DKIM pour les messages signés en rsa-sha1). | [https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html](https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html)<br>[https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-133146** | 9.5 | N/A | TRUE | Ping Identity PingAM (déploiements auto-hébergés avec auto-enregistrement exposé dans le realm de niveau supérieur, y compris certains environnements PingIDM ou ForgeOps) | Liste incomplète d'entrées interdites dans le processus d'auto-enregistrement, permettant l'usurpation d'une identité réservée et l'obtention de privilèges élevés temporaires | Obtention de privilèges élevés temporaires sur la plateforme IAM, pouvant permettre la consultation ou la modification de données d'identité, la création ou l'altération de comptes, et l'accès à des applications fédérées. La compromission d'une plateforme IAM centrale peut faciliter le mouvement latéral et l'élévation de privilèges dans l'ensemble du système d'information. | Active | Appliquer les correctifs éditeur dès leur publication. Désactiver l'auto-enregistrement dans le realm de niveau supérieur s'il n'est pas strictement nécessaire, ou le restreindre aux réseaux et realms requis. Auditer les comptes créés via l'auto-enregistrement et supprimer ceux qui correspondent à des identités réservées. Réinitialiser les identifiants des comptes privilégiés et révoquer les sessions suspectes. Renforcer la validation des noms d'utilisateurs et la liste des entrées interdites. | [https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-154272** | N/A | N/A | FALSE | Module contribué Drupal JSON:API Resources — versions antérieures à 1.10.0 | Contrôle d'accès insuffisant dans les helpers de tri et de filtrage du module JSON:API Resources | Contournement potentiel des contrôles d'accès sur les routes API personnalisées, pouvant conduire à une divulgation non autorisée de données. | None | Mettre à jour le module JSON:API Resources vers la version 8.x-1.10 ou supérieure. Vérifier les contrôles d'accès des routes API personnalisées utilisant les helpers de tri et de filtrage. Restreindre l'exposition des routes API non destinées à un usage public. | [https://thehackernews.com/2026/12/drupal-warns-of-actively-exploited.html](https://thehackernews.com/2026/12/drupal-warns-of-actively-exploited.html) |
| **CVE-2026-142748** | N/A | N/A | TRUE | Microsoft Internet Information Services (IIS) et ASP.NET classique | Exécution de code à distance non authentifiée (RCE) via une requête web unique | Compromission complète des serveurs IIS/ASP.NET exposés, exécution de code arbitraire, vol de clés machine ASP.NET et de secrets applicatifs, accès latéral aux bases de données et aux ressources cloud via les permissions de l'instance, exfiltration de données personnelles et de communications sensibles, interruption de services critiques (systèmes d'alerte d'urgence) et risque d'utilisation par des groupes ransomware. L'exploitation de masse expose un très large périmètre d'organisations publiques et privées. | Active | Appliquer sans délai le correctif Microsoft publié le 8 décembre 2026 sur tous les serveurs IIS/ASP.NET, en priorisant les systèmes exposés sur Internet. À défaut, désactiver les applications ASP.NET vulnérables, retirer les serveurs de l'exposition Internet ou déployer des règles WAF bloquant les requêtes d'exploitation. Après compromission suspectée : révoquer et régénérer les clés machine ASP.NET, secrets et identifiants cloud, restreindre les permissions IAM, isoler les hôtes, conserver les journaux et mener une investigation forensique. Vérifier la présence d'indicateurs dans les journaux IIS depuis le 8 décembre 2026 et consulter l'avis CISA KEV ainsi que les publications de l'éditeur. | [https://thehackernews.com/2026/12/hackers-breach-us-justice-department.html](https://thehackernews.com/2026/12/hackers-breach-us-justice-department.html)<br>[https://fieldeffect.com/blog/mitre-2026](https://fieldeffect.com/blog/mitre-2026)<br>[https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/](https://www.securityweek.com/us-justice-department-reportedly-hacked-via-nemesiis-vulnerability/)<br>[https://fosstodon.org/@sigint/117804139505264762](https://fosstodon.org/@sigint/117804139505264762) |
| **CVE-2026-149561** | 7.8 | N/A | FALSE | VMware Workstation (service VMware Authorization Service / vmware-authd) | Élévation de privilèges locaux via l'utilisation d'une variable d'environnement non fiable | Un attaquant local disposant de droits limités peut obtenir les privilèges SYSTEM sur l'hôte, compromettre les machines virtuelles hébergées, désactiver les mécanismes de sécurité et pivoter vers d'autres systèmes. L'impact sur la confidentialité, l'intégrité et la disponibilité est élevé. | Theoretical | Appliquer la mise à jour publiée par Broadcom/VMware (avis 39937) sur toutes les installations de VMware Workstation. En attendant, limiter l'exécution de code non privilégié sur les postes concernés, restreindre les droits d'écriture sur les répertoires utilisés par le service et surveiller les élévations de privilèges anormales vers SYSTEM. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1284/](http://www.zerodayinitiative.com/advisories/ZDI-26-1284/) |
| **CVE-2026-149560** | 7.8 | N/A | FALSE | VMware Workstation Pro (service VMware Authorization Service / vmware-authd) | Élévation de privilèges locaux par suivi de lien (link following) / chargement de bibliothèque depuis un emplacement non sécurisé | Obtention des privilèges SYSTEM sur l'hôte, compromission des machines virtuelles hébergées et des partages accessibles, possibilité de désactiver les protections locales et de pivoter latéralement. L'impact sur la confidentialité, l'intégrité et la disponibilité est élevé. | Theoretical | Appliquer la mise à jour Broadcom/VMware (avis 39937) sur toutes les installations de VMware Workstation Pro. En attendant, restreindre les droits d'écriture sur les répertoires et lecteurs utilisés par le service, limiter l'exécution de code non privilégié et surveiller les chargements de bibliothèques anormaux par vmware-authd. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1283/](http://www.zerodayinitiative.com/advisories/ZDI-26-1283/) |
| **CVE-2026-149559** | 7.8 | N/A | FALSE | VMware Workstation (serveur HGFS) | Élévation de privilèges locaux par suivi de lien (link following) dans le serveur HGFS | Une machine virtuelle invitée compromise peut écrire des fichiers arbitraires sur l'hôte et exécuter du code dans le contexte de l'utilisateur de l'hôte, ce qui permet de s'échapper de l'isolation de la VM, de compromettre l'hôte et les autres machines virtuelles hébergées, et de contourner les protections locales. | Theoretical | Appliquer la mise à jour Broadcom/VMware (avis 39937) sur toutes les installations de VMware Workstation. En attendant, désactiver les dossiers partagés HGFS non indispensables, restreindre les permissions des répertoires de l'hôte accessibles depuis les invités et surveiller les opérations HGFS anormales. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1282/](http://www.zerodayinitiative.com/advisories/ZDI-26-1282/) |
| **CVE-2026-155311** | 8.4 | N/A | FALSE | Oxford Instruments Imaris Viewer | Lecture hors limites (out-of-bounds read, CWE-125) liée à une corruption mémoire | Divulgation d'informations sensibles en mémoire ou exécution de code arbitraire dans le contexte de l'utilisateur courant, avec risque de compromission du poste de travail et des données de recherche ou d'imagerie manipulées. | Theoretical | Appliquer les mises à jour ou mesures compensatoires publiées par Oxford Instruments et détaillées dans l'avis CISA ICSMA-26-351-02. En attendant, ne pas ouvrir de fichiers Imaris provenant de sources non fiables, restreindre les privilèges des comptes utilisant l'application et surveiller les plantages ou comportements anormaux. | [https://cvefeed.io/vuln/detail/CVE-2026-155311](https://cvefeed.io/vuln/detail/CVE-2026-155311) |
| **CVE-2026-155310** | 8.4 | N/A | FALSE | Oxford Instruments Imaris Viewer | Accès à un pointeur non initialisé (CWE-824) entraînant une corruption mémoire | Divulgation d'informations sensibles en mémoire ou exécution de code arbitraire dans le contexte de l'utilisateur courant, avec risque de compromission du poste de travail et des données de recherche ou d'imagerie manipulées. | Theoretical | Appliquer les mises à jour ou mesures compensatoires publiées par Oxford Instruments et détaillées dans l'avis CISA ICSMA-26-351-02. En attendant, ne pas ouvrir de fichiers Imaris provenant de sources non fiables, restreindre les privilèges des comptes utilisant l'application et surveiller les plantages ou comportements anormaux. | [https://cvefeed.io/vuln/detail/CVE-2026-155310](https://cvefeed.io/vuln/detail/CVE-2026-155310) |
| **CVE-2026-132553** | 7.8 | N/A | FALSE | Apple macOS (parsing des fichiers USD) | Débordement d'entier (integer overflow) lors du parsing de fichiers USD, conduisant à une exécution de code à distance | Exécution de code arbitraire dans le contexte du processus courant de la victime, avec impact élevé sur la confidentialité, l'intégrité et la disponibilité des données locales. Risque de compromission d'un poste de travail macOS via un simple fichier 3D piégé. | None | Appliquer la mise à jour Apple publiée (support.apple.com/en-us/150145). En attendant, éviter d'ouvrir des fichiers USD d'origine non fiable, restreindre les types de fichiers autorisés depuis les canaux externes et surveiller les crashs anormaux des applications de rendu 3D. | `hxxp://www[.]zerodayinitiative[.]com/advisories/ZDI-26-1280/`<br>`hxxps://support[.]apple[.]com/en-us/150145` |
| **CVE-2026-132552** | 7.8 | N/A | FALSE | Apple macOS (parsing des fichiers USD) | Écriture hors limites (out-of-bounds write) lors du parsing de fichiers USD, conduisant à une exécution de code à distance | Exécution de code arbitraire dans le contexte du processus courant, avec perte potentielle de confidentialité et d'intégrité des données, ainsi qu'un risque de compromission complète du poste de travail. | None | Installer la mise à jour Apple (support.apple.com/en-us/150145). Éviter l'ouverture de fichiers USD non fiables, filtrer les pièces jointes et les téléchargements, et surveiller les crashs anormaux des applications de rendu 3D. | `hxxp://www[.]zerodayinitiative[.]com/advisories/ZDI-26-1279/`<br>`hxxps://support[.]apple[.]com/en-us/150145` |
| **CVE-2026-132551** | 7.8 | N/A | FALSE | Apple macOS (parsing des fichiers PTX) | Erreur de conversion numérique lors du parsing de fichiers PTX, conduisant à une exécution de code à distance | Exécution de code arbitraire dans le contexte du processus courant, avec impact élevé sur la confidentialité, l'intégrité et la disponibilité des données locales du poste macOS. | None | Appliquer la mise à jour Apple (support.apple.com/en-us/150145). Éviter l'ouverture de fichiers PTX non fiables, filtrer les pièces jointes et téléchargements, et surveiller les crashs anormaux des applications de rendu. | `hxxp://www[.]zerodayinitiative[.]com/advisories/ZDI-26-1278/`<br>`hxxps://support[.]apple[.]com/en-us/150145` |
| **CVE-2026-127507** | 9.8 | N/A | FALSE | Oracle Database Server 19c (19.3–19.32), 21c (21.3–21.24), 23.x/26ai — composant Oracle XML DB (XDB) ; Amazon RDS for Oracle 19c, 21c et 26ai | Exécution de code à distance pré-authentification par validation insuffisante des en-têtes d'autorisation HTTP (integer underflow / écriture hors limites) | Exécution de code arbitraire sur l'hôte de base de données sans authentification, compromission potentielle de l'ensemble des données hébergées, mouvement latéral vers les systèmes connectés et atteinte à la disponibilité des services critiques. Risque majeur pour les infrastructures financières, de santé et gouvernementales. | Theoretical | Appliquer les correctifs Oracle de décembre 2026 (RU 19.0.0.0.ru-2026-10 et 26.0.0.0.ru-2026-10 ou ultérieurs) et mettre à niveau les instances Amazon RDS for Oracle concernées. Restreindre l'accès réseau au service XDB HTTP, supprimer l'option OEM et le paramètre dispatchers lorsqu'ils ne sont pas nécessaires, et surveiller les accès anormaux au service XDB. | `hxxps://aws[.]amazon[.]com/security/security-bulletins/rss/2026-225-aws/`<br>`hxxps://socprime[.]com/blog/cve-2026-127507-critical-oracle24shell-rce-vulnerability/` |
| **CVE-2026-127506** | 9.9 | N/A | FALSE | Oracle Database 19c, 21c et 26ai — composant Oracle Text ; Amazon RDS for Oracle (toutes versions 19c, 21c et 26ai, y compris 19.0.0.0.ru-2026-10.mrp-2026-11 et 26.0.0.0.ru-2026-10.mrp-2026-11) | Élévation de privilèges permettant à un utilisateur disposant de CREATE SESSION d'obtenir des privilèges administratifs complets | Prise de contrôle administrative complète de l'instance de base de données, accès à l'ensemble des données, possibilité de modification des schémas, des comptes et des configurations, et pivot vers les systèmes connectés. | None | Appliquer les RU Oracle de décembre 2026 et mettre à niveau les instances Amazon RDS for Oracle vers les versions corrigées. Réduire au strict nécessaire les privilèges CREATE SESSION, surveiller les élévations de privilèges et activer l'audit des comptes base de données. | `hxxps://aws[.]amazon[.]com/security/security-bulletins/rss/2026-225-aws/` |
| **CVE-2026-127508** | 7.1 | N/A | FALSE | Oracle Database 26ai — composant Oracle XML DB ; Amazon RDS for Oracle 26ai (y compris 26.0.0.0.ru-2026-10.mrp-2026-11) | Atteinte à la disponibilité et lecture limitée de données via Oracle XML DB par un utilisateur authentifié | Dégradation ou interruption de la disponibilité du service de base de données et divulgation limitée de données sensibles à un utilisateur authentifié à faibles privilèges. | None | Appliquer les RU Oracle de décembre 2026 et mettre à niveau les instances Amazon RDS for Oracle 26ai. Limiter les privilèges CREATE SESSION, surveiller les accès aux composants XML DB et la disponibilité des instances. | `hxxps://aws[.]amazon[.]com/security/security-bulletins/rss/2026-225-aws/` |
| **CVE-2026-154223** | N/A | N/A | FALSE | aws-c-mqtt (bibliothèque cliente MQTT AWS Common Runtime) versions >= 0.8.0 et < 1.1.2 ; AWS IoT Device SDKs C++, Java, JavaScript, Python et Swift | Confusion de types dans la gestion des acquittements du client MQTT5, entraînant un déni de service (crash de l'application) | Déni de service par crash des applications clientes MQTT, pouvant affecter la disponibilité des services IoT et des chaînes de traitement de données connectées à un broker compromis ou malveillant. | None | Mettre à jour aws-c-mqtt vers la version 1.1.2 ou ultérieure et patcher les forks et codes dérivés. En attendant, connecter le client MQTT5 uniquement à des brokers de confiance (ex. AWS IoT Core) et protéger les connexions MQTT par TLS. | `hxxps://aws[.]amazon[.]com/security/security-bulletins/rss/2026-231-aws/`<br>`hxxps://aws[.]amazon[.]com/security/security-bulletins/rss/2026-232-aws/` |
| **CVE-2026-131525** | N/A | N/A | FALSE | Cisco Secure Firewall ASA Software et Secure Firewall Threat Defense (FTD) Software | Contournement de la politique de sécurité et déni de service à distance (avis groupé Cisco cisco-sa-asaftd-authbypass-h79qD82x) | Contournement des politiques de sécurité du pare-feu et interruption de service réseau, avec risque d'exposition des réseaux internes et de perte de disponibilité des services critiques. | None | Appliquer les correctifs Cisco référencés dans l'avis cisco-sa-asaftd-authbypass-h79qD82x (versions ASA 9.22.3.50, 9.20.4.54, 9.24.10.3 et correctifs FTD associés). Restreindre l'exposition des interfaces d'administration et surveiller les journaux d'authentification et de configuration. | `hxxps://www[.]cert[.]cyber[.]gouv[.]fr/avis/CERTFR-2026-AVI-1742/`<br>`hxxps://sec[.]cloudapps[.]cisco[.]com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x` |
| **CVE-2026-131526** | N/A | N/A | FALSE | Cisco Secure Firewall ASA Software et Secure Firewall Threat Defense (FTD) Software | Contournement de la politique de sécurité et déni de service à distance (avis groupé Cisco cisco-sa-asaftd-authbypass-h79qD82x) | Contournement des politiques de sécurité du pare-feu et interruption de service réseau, avec risque d'exposition des réseaux internes et de perte de disponibilité des services critiques. | None | Appliquer les correctifs Cisco référencés dans l'avis cisco-sa-asaftd-authbypass-h79qD82x (ASA 9.22.3.50, 9.20.4.54, 9.24.10.3 et correctifs FTD associés). Restreindre l'exposition des interfaces d'administration et surveiller les journaux d'authentification et de configuration. | `hxxps://www[.]cert[.]cyber[.]gouv[.]fr/avis/CERTFR-2026-AVI-1742/`<br>`hxxps://sec[.]cloudapps[.]cisco[.]com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x` |
| **CVE-2026-131527** | N/A | N/A | FALSE | Cisco Secure Firewall ASA Software et Secure Firewall Threat Defense (FTD) Software | Contournement de la politique de sécurité et déni de service à distance (avis groupé Cisco cisco-sa-asaftd-authbypass-h79qD82x) | Contournement des politiques de sécurité du pare-feu et interruption de service réseau, avec risque d'exposition des réseaux internes et de perte de disponibilité des services critiques. | None | Appliquer les correctifs Cisco référencés dans l'avis cisco-sa-asaftd-authbypass-h79qD82x (ASA 9.22.3.50, 9.20.4.54, 9.24.10.3 et correctifs FTD associés). Restreindre l'exposition des interfaces d'administration et surveiller les journaux d'authentification et de configuration. | `hxxps://www[.]cert[.]cyber[.]gouv[.]fr/avis/CERTFR-2026-AVI-1742/`<br>`hxxps://sec[.]cloudapps[.]cisco[.]com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x` |
| **CVE-2026-131529** | N/A | N/A | FALSE | Cisco Secure Firewall ASA Software et Secure Firewall Threat Defense (FTD) Software | Contournement de la politique de sécurité et déni de service à distance (avis groupé Cisco cisco-sa-asaftd-authbypass-h79qD82x) | Contournement des politiques de sécurité du pare-feu et interruption de service réseau, avec risque d'exposition des réseaux internes et de perte de disponibilité des services critiques. | None | Appliquer les correctifs Cisco référencés dans l'avis cisco-sa-asaftd-authbypass-h79qD82x (ASA 9.22.3.50, 9.20.4.54, 9.24.10.3 et correctifs FTD associés). Restreindre l'exposition des interfaces d'administration et surveiller les journaux d'authentification et de configuration. | `hxxps://www[.]cert[.]cyber[.]gouv[.]fr/avis/CERTFR-2026-AVI-1742/`<br>`hxxps://sec[.]cloudapps[.]cisco[.]com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x` |
| **CVE-2026-151070** | 9.3 | N/A | FALSE | PHP (driver mysqlnd) — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Injection SQL via échappement de chaînes défaillant (charset gb18030) | Injection SQL pouvant mener à la divulgation, la modification ou la suppression de données, voire à l'exécution de code dans le contexte du processus PHP/serveur web. | None | Mettre à jour PHP vers 8.2.37, 8.3.38, 8.4.29, 8.5.14 ou 8.6.1. À défaut, éviter le charset gb18030 sur les connexions mysqlnd et renforcer la validation des entrées. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161)<br>[https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce](https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce) |
| **CVE-2026-128988** | 9.2 | N/A | FALSE | PHP — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Injection de commandes OS via escapeshellcmd(), escapeshellarg() et mail() avec charsets multioctets hérités | Exécution de commandes arbitraires avec les privilèges du processus PHP/serveur web, permettant l'installation de programmes, la modification de données ou la création de comptes. | None | Mettre à jour PHP vers les versions corrigées. Éviter les charsets multioctets hérités et limiter l'usage des fonctions d'exécution shell. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161)<br>[https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce](https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce) |
| **CVE-2026-150630** | 9.2 | N/A | FALSE | PHP mod_php sur Apache — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Use-after-free dans mod_php après interruption d'un script inclus (virtual()/SSI) | Exécution de code arbitraire à distance, divulgation de mémoire du processus ou déni de service (crash des workers). | Theoretical | Mettre à jour PHP vers les versions corrigées, désactiver virtual()/SSI si inutiles, ou migrer vers PHP-FPM/PHP-CGI. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161)<br>[https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce](https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce) |
| **CVE-2026-150691** | 9.2 | N/A | FALSE | PHP (OPcache JIT) — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Corruption mémoire (nettoyage incomplet) dans le JIT d'OPcache | Corruption mémoire pouvant aboutir à une exécution de code arbitraire dans le contexte du processus PHP ou à un déni de service. | None | Mettre à jour PHP vers les versions corrigées ; à défaut, désactiver OPcache JIT. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161)<br>[https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce](https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce) |
| **CVE-2026-151113** | 9.2 | N/A | FALSE | PHP mod_php sur Apache — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Use-after-free dans mod_php lors de redirections internes | Exécution de code arbitraire à distance avec les privilèges du worker Apache ou déni de service. | Theoretical | Mettre à jour PHP vers les versions corrigées ou migrer vers PHP-FPM/PHP-CGI. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161)<br>[https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce](https://fieldeffect.com/blog/php-patches-critical-flaws-including-apache-rce) |
| **CVE-2024-8928** | N/A | N/A | FALSE | PHP — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Consommation non contrôlée de ressources lors du nettoyage des fichiers temporaires après requêtes interrompues | Épuisement des ressources (disque, mémoire) et déni de service partiel ou total. | None | Mettre à jour PHP vers les versions corrigées et surveiller l'usage des fichiers temporaires. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161) |
| **CVE-2026-150185** | N/A | N/A | FALSE | PHP (builds ZTS) — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Boucle infinie dans escapeshellarg() et escapeshellcmd() sur builds thread-safe (ZTS) | Déni de service par épuisement CPU. | None | Mettre à jour PHP vers les versions corrigées ; limiter l'exposition des fonctionnalités concernées. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161) |
| **CVE-2026-150739** | N/A | N/A | FALSE | PHP — versions 8.2.x < 8.2.37, 8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 | Boucle non bornée dans DateTimeZone::getTransitions() et timezone_transitions_get() | Déni de service par épuisement CPU. | None | Mettre à jour PHP vers les versions corrigées ; limiter l'exposition des fonctionnalités concernées. | [https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-php-could-allow-for-remote-code-execution_2026-161) |
| **CVE-2022-0342** | N/A | N/A | TRUE | Zyxel Multiple Firewalls | Authentification impropre (contournement d'authentification) | Contournement d'authentification pouvant permettre un accès non autorisé aux interfaces d'administration des pare-feux. | Active | Appliquer les correctifs Zyxel, restreindre l'exposition des interfaces d'administration et surveiller les accès. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2022-26771** | N/A | N/A | TRUE | Apple Multiple Products | Écriture hors limites (out-of-bounds write) | Corruption mémoire pouvant mener à une exécution de code ou à un crash. | Active | Appliquer les mises à jour Apple et surveiller les terminaux concernés. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2022-32793** | N/A | N/A | TRUE | Apple Multiple Products | Écriture hors limites (out-of-bounds write) | Corruption mémoire pouvant mener à une exécution de code ou à un crash. | Active | Appliquer les mises à jour Apple et surveiller les terminaux concernés. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2023-45648** | N/A | N/A | TRUE | Apache Tomcat | Validation d'entrée impropre | Exploitation possible pour contourner des contrôles ou provoquer un comportement inattendu du serveur. | Active | Appliquer les correctifs Tomcat et restreindre l'exposition des interfaces sensibles. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2024-3157** | N/A | N/A | TRUE | Google Chromium | Écriture hors limites (out-of-bounds write) | Corruption mémoire pouvant mener à une exécution de code dans le navigateur. | Active | Appliquer les mises à jour Chromium et surveiller les postes concernés. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2024-25608** | N/A | N/A | TRUE | Liferay Portal et DXP | Redirection ouverte (open redirect) | Redirection des utilisateurs vers des sites malveillants, facilitation de phishing. | Active | Appliquer les correctifs Liferay et surveiller les redirections. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2024-37152** | N/A | N/A | TRUE | Argo Project Argo CD | Authentification impropre | Contournement d'authentification pouvant permettre un accès non autorisé à l'interface Argo CD. | Active | Appliquer les correctifs Argo CD et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2024-38474** | N/A | N/A | TRUE | Apache HTTP Server | Encodage ou échappement de sortie impropre | Exploitation possible pour contourner des contrôles ou exécuter du code. | Active | Appliquer les correctifs Apache et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-4123** | N/A | N/A | TRUE | Grafana | Cross-Site Scripting (XSS) et redirection ouverte | Exécution de scripts dans le navigateur des utilisateurs et redirection vers des sites malveillants. | Active | Appliquer les correctifs Grafana et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-4388** | N/A | N/A | TRUE | Liferay Portal et DXP | Cross-Site Scripting (XSS) | Exécution de scripts dans le navigateur des utilisateurs. | Active | Appliquer les correctifs Liferay et surveiller les requêtes. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-4576** | N/A | N/A | TRUE | Liferay Portal et DXP | Cross-Site Scripting (XSS) | Exécution de scripts dans le navigateur des utilisateurs. | Active | Appliquer les correctifs Liferay et surveiller les requêtes. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-29927** | N/A | N/A | TRUE | Vercel Next.js | Autorisation impropre (contournement du middleware) | Contournement des contrôles d'autorisation et accès non autorisé aux routes protégées. | Active | Appliquer les correctifs Next.js et renforcer l'authentification côté serveur. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-46337** | N/A | N/A | TRUE | ADOdb | Injection SQL | Injection SQL pouvant mener à la divulgation ou la modification de données. | Active | Appliquer les correctifs ADOdb et renforcer la validation des entrées. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2025-54249** | N/A | N/A | TRUE | Adobe Experience Manager | Server-Side Request Forgery (SSRF) | Accès non autorisé à des ressources internes via des requêtes forgées. | Active | Appliquer les correctifs Adobe et restreindre les accès réseau internes. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-58072** | N/A | N/A | TRUE | Veeam Service Provider Console | Traversée de répertoire (path traversal) | Accès non autorisé à des fichiers sensibles sur le serveur. | Active | Appliquer les correctifs Veeam et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-58073** | N/A | N/A | TRUE | Veeam Service Provider Console | Contournement d'authentification via un chemin ou canal alternatif | Accès non autorisé à l'interface d'administration. | Active | Appliquer les correctifs Veeam et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-41225** | N/A | N/A | TRUE | F5 BIG-IP | Utilisation incorrecte des API privilégiées | Élévation de privilèges ou accès non autorisé aux fonctions d'administration. | Active | Appliquer les correctifs F5 et restreindre l'exposition des interfaces d'administration. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-86934** | N/A | N/A | TRUE | Claris FileMaker Server | Contournement d'autorisation via une clé contrôlée par l'utilisateur | Accès non autorisé aux données ou aux fonctions d'administration. | Active | Appliquer les correctifs Claris et restreindre l'exposition. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html) |
| **CVE-2026-120017** | 10.0 | N/A | TRUE | SAP NetWeaver AS ABAP et ABAP Platform (composant SAP_BASIS : 702, 731, 740, 750-758, 816, 920-922) | Contournement d'authentification SAML 2.0 (vérification cryptographique de signature insuffisante, CWE-347) | Usurpation d'identité arbitraire, accès administratif complet aux systèmes ERP, compromission des données financières, de la chaîne d'approvisionnement et des RH. | Active | Appliquer la note de sécurité SAP 3849308, désactiver SAML SSO si nécessaire, restreindre l'accès réseau et surveiller les authentifications privilégiées. | [https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html)<br>[https://socprime.com/blog/cve-2026-120017-critical-sap-netweaver-saml-bypass/](https://socprime.com/blog/cve-2026-120017-critical-sap-netweaver-saml-bypass/) |
| **CVE-2026-155367** | 8.5 | N/A | FALSE | EleutherAI lm-evaluation-harness 0.4.7 à 0.4.13 | Injection de code via eval() dans le grader mathématique (CWE-95) | Exécution de code arbitraire dans le contexte de l'utilisateur exécutant l'évaluation. | None | Mettre à jour vers une version corrigée (commit 9d4436dd16f62e95e786e6df76fa736dffc37a01) et isoler les évaluations de modèles non fiables. | [https://cvefeed.io/vuln/detail/CVE-2026-155367](https://cvefeed.io/vuln/detail/CVE-2026-155367) |
| **CVE-2026-155366** | 8.8 | N/A | FALSE | nonebot-plugin-calc24 < 1.3.15 | Injection eval() dans xj_calc24.calc_b_main() (CWE-95) | Exécution de code arbitraire à distance via les messages de chat. | None | Mettre à jour vers la version 1.3.15 et restreindre les permissions du compte du bot. | [https://cvefeed.io/vuln/detail/CVE-2026-155366](https://cvefeed.io/vuln/detail/CVE-2026-155366) |
| **CVE-2026-155365** | 8.5 | N/A | FALSE | ComfyUI-Apt_Preset < 9.2.11 | Injection eval() dans le nœud math_calculate (CWE-95) | Exécution de code arbitraire sur la machine exécutant ComfyUI. | None | Mettre à jour vers 9.2.11 et ne charger que des workflows de confiance. | [https://cvefeed.io/vuln/detail/CVE-2026-155365](https://cvefeed.io/vuln/detail/CVE-2026-155365) |
| **CVE-2026-155364** | 8.5 | N/A | FALSE | Ethoscopy < 3.0.1 | Injection de code via eval() des métadonnées de base SQLite (CWE-95) | Exécution de code arbitraire sur le poste de l'analyste chargeant la base. | None | Mettre à jour vers 3.0.1 et ne charger que des bases de confiance. | [https://cvefeed.io/vuln/detail/CVE-2026-155364](https://cvefeed.io/vuln/detail/CVE-2026-155364) |
| **CVE-2026-155363** | 8.5 | N/A | FALSE | kafe2 jusqu'à la version 2.11.0 | Contournement de liste de refus (CWE-184) menant à l'exécution de code | Exécution de code arbitraire sur le poste ou le serveur d'analyse, compromission des données scientifiques et des secrets accessibles par l'utilisateur. | Theoretical | Mettre à jour kafe2 au-delà de 2.11.0 (commit cc8f1caa7490842f8fc75a87783e5e33d516ae80). En attendant, ne charger que des fichiers de fit de confiance et exécuter les analyses dans un environnement isolé à privilèges réduits. | [https://cvefeed.io/vuln/detail/CVE-2026-155363](https://cvefeed.io/vuln/detail/CVE-2026-155363) |
| **CVE-2026-155362** | 8.5 | N/A | FALSE | PyBioNetGen avant 0.8.8 | Injection de code évalué dynamiquement (CWE-95) | Exécution de code arbitraire sur la station de travail ou le serveur de calcul, avec accès potentiel aux modèles, données de recherche et secrets de l'environnement. | Theoretical | Mettre à jour vers PyBioNetGen 0.8.8 ou supérieur (commit 61656d0f9151c3c1da1bdf717c42247f56aab37a). Traiter les fichiers SBML non fiables dans un environnement isolé. | [https://cvefeed.io/vuln/detail/CVE-2026-155362](https://cvefeed.io/vuln/detail/CVE-2026-155362) |
| **CVE-2026-155359** | 8.7 | N/A | FALSE | OpenGist avant 1.16.0 | Autorisation incorrecte (CWE-863) | Altération non authentifiée de gists, injection de contenu malveillant, atteinte à l'intégrité des données et potentielle compromission de pipelines consommant ces gists. | Theoretical | Mettre à jour vers OpenGist 1.16.0 ou appliquer le commit 6e7fd42829c2c430ed20159eb9256c39c4d804e1. Restreindre l'exposition des endpoints Git HTTP. | [https://cvefeed.io/vuln/detail/CVE-2026-155359](https://cvefeed.io/vuln/detail/CVE-2026-155359) |
| **CVE-2026-155357** | 8.6 | N/A | FALSE | Shelfmark 1.1.0 avant 1.7.1 | Expiration de session insuffisante (CWE-613) | Élévation de privilèges persistante, maintien d'un accès administrateur non autorisé et compromission de la gestion des utilisateurs. | Theoretical | Mettre à jour vers Shelfmark 1.7.1 ou appliquer le commit eed85042d221dea30f8e1624a24058996f84b74e. Invalider les sessions lors de tout changement de rôle. | [https://cvefeed.io/vuln/detail/CVE-2026-155357](https://cvefeed.io/vuln/detail/CVE-2026-155357) |
| **CVE-2026-155354** | 8.6 | N/A | FALSE | Stump avant 0.1.15 | Redirection ouverte (CWE-601) | Vol de jetons, usurpation de compte et accès non autorisé aux ressources protégées par OIDC. | Theoretical | Mettre à jour vers Stump 0.1.15 ou appliquer le commit 51547cccf7276d70bff420084ea02e284876726a. Restreindre les redirect_uri autorisés côté fournisseur OIDC. | [https://cvefeed.io/vuln/detail/CVE-2026-155354](https://cvefeed.io/vuln/detail/CVE-2026-155354) |
| **CVE-2026-125457** | N/A | N/A | FALSE | Non précisé dans la source (CVE-2026-125457) | Exposition d'informations sensibles à un acteur non autorisé | Potentielle divulgation d'informations sensibles à un acteur non autorisé ; l'ampleur reste indéterminée faute de détails. | Theoretical | Consulter l'avis officiel de l'éditeur et appliquer le correctif dès sa publication. En attendant, restreindre l'exposition du composant concerné et surveiller les accès anormaux. | [https://cvefeed.io/vuln/detail/CVE-2026-125457](https://cvefeed.io/vuln/detail/CVE-2026-125457) |
| **CVE-2026-125148** | 9.8 | N/A | FALSE | Microsoft Purview | Contournement d'authentification par usurpation (CWE-290) | Élévation de privilèges et accès non autorisé aux données de conformité et de gouvernance gérées par Purview. | Theoretical | Appliquer le correctif publié dans le guide de mise à jour Microsoft MSRC pour CVE-2026-125148. Réduire l'exposition réseau et renforcer la surveillance des authentifications. | [https://cvefeed.io/vuln/detail/CVE-2026-125148](https://cvefeed.io/vuln/detail/CVE-2026-125148) |
| **CVE-2026-124132** | 8.2 | N/A | FALSE | Microsoft 365 Copilot | Injection de commandes (CWE-77) | Divulgation d'informations sensibles accessibles par Copilot, avec risque d'exposition de données métier ou de documents internes. | Theoretical | Appliquer le correctif Microsoft publié dans le guide de mise à jour MSRC pour CVE-2026-124132. Restreindre les connecteurs et les autorisations de Copilot. | [https://cvefeed.io/vuln/detail/CVE-2026-124132](https://cvefeed.io/vuln/detail/CVE-2026-124132) |
| **CVE-2026-124115** | 8.6 | N/A | FALSE | Microsoft 365 Copilot et Microsoft 365 Copilot Business Chat | Neutralisation incorrecte d'éléments spéciaux (CWE-138) - divulgation d'informations | Divulgation non autorisée d'informations sensibles (contenus de conversations, données métier accessibles via Copilot) à un attaquant non authentifié. Atteinte potentielle à la confidentialité des données d'entreprise et risque de conformité. | Theoretical | Appliquer le correctif MSRC référencé (msrc.microsoft.com/update-guide/vulnerability/CVE-2026-124115). En attendant, restreindre l'exposition réseau des services Copilot, surveiller les journaux d'audit M365 et limiter les données accessibles par Copilot au principe du moindre privilège. | [https://cvefeed.io/vuln/detail/CVE-2026-124115](https://cvefeed.io/vuln/detail/CVE-2026-124115)<br>[https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-124115](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-124115) |
| **CVE-2026-122186** | 9.3 | N/A | FALSE | Microsoft Dataverse | Injection SQL (CWE-89) - élévation de privilèges | Élévation de privilèges non autorisée, accès potentiel à l'ensemble des données Dataverse du tenant, modification ou exfiltration de données métier, compromission de la chaîne Power Platform. | Theoretical | Appliquer sans délai le correctif MSRC (msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122186). Renforcer la validation des entrées côté API, activer un WAF, appliquer le moindre privilège sur les rôles Dataverse et surveiller les journaux d'audit. | [https://cvefeed.io/vuln/detail/CVE-2026-122186](https://cvefeed.io/vuln/detail/CVE-2026-122186)<br>[https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122186](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122186) |
| **CVE-2026-116716** | 8.6 | N/A | FALSE | Microsoft Azure AI Foundry | Autorisation manquante (CWE-862) - divulgation d'informations | Divulgation non autorisée de données de projets IA (datasets, modèles, configurations, index) et atteinte à la confidentialité des actifs IA de l'organisation. | Theoretical | Appliquer le correctif MSRC (msrc.microsoft.com/update-guide/vulnerability/CVE-2026-116716). Restreindre l'exposition réseau des points de terminaison AI Foundry, renforcer le RBAC et surveiller les journaux d'activité Azure. | [https://cvefeed.io/vuln/detail/CVE-2026-116716](https://cvefeed.io/vuln/detail/CVE-2026-116716)<br>[https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-116716](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-116716) |
| **CVE-2026-109489** | 8.1 | N/A | FALSE | Microsoft Entra ID | Confiance dans des entrées non fiables lors d'une décision de sécurité (CWE-807) - élévation de privilèges | Élévation de privilèges dans le tenant, accès potentiel aux rôles d'administration, compromission de la chaîne d'identité et des ressources Microsoft 365/Azure associées. | Theoretical | Appliquer le correctif MSRC (msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109489). Renforcer PIM, les conditions d'accès et la surveillance des attributions de rôles privilégiés. | [https://cvefeed.io/vuln/detail/CVE-2026-109489](https://cvefeed.io/vuln/detail/CVE-2026-109489)<br>[https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109489](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109489) |
| **CVE-2026-93417** | 9.0 | N/A | FALSE | Kata Containers (branche 3.x) - émulation Dragonball virtio-blk | Restriction incorrecte des opérations dans les limites d'un buffer mémoire (CWE-119), lecture hors limites (CWE-125), écriture hors limites (CWE-787) - évasion de VM | Évasion de VM/conteneur, exécution de code en root sur le nœud hôte, compromission de l'ensemble des workloads co-localisés et du cluster. | Theoretical | Mettre à niveau vers Kata Containers 4.0.0 ou appliquer le correctif de la branche 3.x. En attendant, éviter d'exécuter des workloads non fiables sur les nœuds non patchés et renforcer la surveillance runtime. | [https://cvefeed.io/vuln/detail/CVE-2026-93417](https://cvefeed.io/vuln/detail/CVE-2026-93417)<br>[https://github.com/kata-containers/kata-containers/security/advisories/GHSA-fgm4-mv68-h344](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-fgm4-mv68-h344) |
| **CVE-2026-154294** | 8.7 | N/A | FALSE | XStream (bibliothèque Java de sérialisation XML) | Consommation non contrôlée de ressources (CWE-400) et récursion non contrôlée (CWE-674) - déni de service | Déni de service applicatif : saturation d'un cœur CPU à 100 %, épuisement des ressources serveur, indisponibilité du service. | Theoretical | Mettre à jour XStream vers une version corrigée. Limiter la taille des payloads XML acceptés, valider les entrées et surveiller la consommation CPU des services de désérialisation. | [https://cvefeed.io/vuln/detail/CVE-2026-154294](https://cvefeed.io/vuln/detail/CVE-2026-154294)<br>[https://github.com/tomasilluminati/security-research/blob/main/CVE-2026-154294/README.md](https://github.com/tomasilluminati/security-research/blob/main/CVE-2026-154294/README.md)<br>[https://github.com/x-stream/xstream](https://github.com/x-stream/xstream) |
| **CVE-2026-115560** | N/A | N/A | FALSE | PHP (toutes versions supportées) - fonction session upload progress | Désérialisation non sécurisée via session upload progress - exécution de code à distance (RCE) | Exécution de code à distance non authentifiée avec les privilèges du worker PHP, compromission du serveur web et des données applicatives. | Theoretical | Appliquer la release de sécurité PHP du 17 décembre 2026. En attendant, désactiver session upload progress, harmoniser les formats de session et surveiller les requêtes suspectes. | [https://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html](https://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html) |
| **CVE-2026-129289** | N/A | N/A | FALSE | PHP (toutes versions supportées) - PHP-FPM / réutilisation de connexions backend | Request smuggling PHP vers FastCGI - exécution de code à distance (RCE) | Exécution de code à distance non authentifiée avec les privilèges du worker PHP-FPM, contournement des contrôles front-end et compromission du serveur. | Theoretical | Appliquer la release de sécurité PHP du 17 décembre 2026. En attendant, désactiver la réutilisation des connexions backend, renforcer la validation des requêtes HTTP et surveiller les journaux PHP-FPM. | [https://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html](https://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html) |
| **CVE-2026-121878** | 9.8 | N/A | FALSE | Siemens SICAM FSI Manager | Contournement d'authentification par identifiants codés en dur (CWE-798) | Prise de contrôle administrative de l'interface de gestion, modification de la configuration des flux et des équipements supervisés, atteinte à la disponibilité des systèmes industriels et pivot potentiel vers d'autres segments OT. | Theoretical | Appliquer sans délai le correctif Siemens publié dans l'avis SSA-376555 (hxxps://cert-portal[.]siemens[.]com/productcert/html/ssa-376555[.]html). Restreindre l'accès à l'interface web aux seuls réseaux d'administration, supprimer toute exposition Internet, segmenter l'OT, surveiller les journaux d'authentification et vérifier l'absence de comptes ou configurations non légitimes. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1281/](http://www.zerodayinitiative.com/advisories/ZDI-26-1281/) |
| **CVE-2026-76430** | 7.8 | N/A | FALSE | Clam AntiVirus (ClamAV) | Débordement de tampon basé sur le tas (CWE-122) dans le décompresseur UPX | Exécution de code arbitraire avec les privilèges du processus ClamAV, pouvant conduire à la compromission du serveur d'analyse, à la désactivation de la protection antivirus ou à un pivot vers les systèmes internes. | Theoretical | Appliquer la mise à jour ClamAV publiée dans l'avis Cisco (hxxps://sec[.]cloudapps[.]cisco[.]com/security/center/content/CiscoSecurityAdvisory/cisco-sa-clamav-multi-e93M3vdA). En attendant, restreindre les sources de fichiers analysés, exécuter ClamAV avec un compte à privilèges minimaux, isoler les serveurs d'analyse et surveiller les crashs de processus. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1277/](http://www.zerodayinitiative.com/advisories/ZDI-26-1277/) |
| **CVE-2026-126960** | 6.5 | N/A | FALSE | KeePassXC (intégration navigateur) | Autorisation incorrecte (CWE-863) entraînant une divulgation d'informations | Divulgation d'identifiants stockés dans le gestionnaire de mots de passe, permettant l'accès non autorisé à des services internes ou externes et l'élévation du niveau de compromission. | Theoretical | Appliquer la mise à jour corrective référencée dans la pull request KeePassXC 14045 (hxxps://github[.]com/keepassxreboot/keepassxc/pull/14045). Désactiver l'intégration navigateur si elle n'est pas nécessaire, restreindre les domaines autorisés et renouveler les identifiants potentiellement exposés. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1276/](http://www.zerodayinitiative.com/advisories/ZDI-26-1276/) |
| **CVE-2026-135195** | 7.8 | N/A | FALSE | Dassault Systèmes eDrawings | Écriture hors limites (CWE-787) lors de l'analyse de fichiers EPRT | Exécution de code arbitraire sur le poste de travail de l'utilisateur, pouvant mener au vol de données de conception, à un mouvement latéral et à la compromission du réseau interne. | Theoretical | Appliquer la mise à jour publiée par Dassault Systèmes (hxxps://www[.]3ds[.]com/trust-center/security/security-advisories/cve-2026-135195). Bloquer ou mettre en quarantaine les fichiers EPRT provenant de sources externes, activer le marquage Mark-of-the-Web, restreindre les privilèges utilisateur et surveiller les processus enfants d'eDrawings. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1274/](http://www.zerodayinitiative.com/advisories/ZDI-26-1274/) |
| **CVE-2026-135196** | 7.8 | N/A | FALSE | Dassault Systèmes eDrawings | Validation incorrecte d'index de tableau (CWE-129) lors de l'analyse de fichiers EPRT | Exécution de code arbitraire sur le poste de travail de l'utilisateur, pouvant mener au vol de données de conception, à un mouvement latéral et à la compromission du réseau interne. | Theoretical | Appliquer la mise à jour publiée par Dassault Systèmes (hxxps://www[.]3ds[.]com/trust-center/security/security-advisories/cve-2026-135196). Bloquer ou mettre en quarantaine les fichiers EPRT provenant de sources externes, activer le marquage Mark-of-the-Web, restreindre les privilèges utilisateur et surveiller les processus enfants d'eDrawings. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1273/](http://www.zerodayinitiative.com/advisories/ZDI-26-1273/) |
| **CVE-2026-135197** | 7.8 | N/A | FALSE | Dassault Systèmes eDrawings | Corruption mémoire (CWE-119) lors de l'analyse de fichiers EASM | Exécution de code arbitraire sur le poste de travail de l'utilisateur, pouvant mener au vol de données de conception, à un mouvement latéral et à la compromission du réseau interne. | Theoretical | Appliquer la mise à jour publiée par Dassault Systèmes (hxxps://www[.]3ds[.]com/trust-center/security/security-advisories/cve-2026-135197). Bloquer ou mettre en quarantaine les fichiers EASM provenant de sources externes, activer le marquage Mark-of-the-Web, restreindre les privilèges utilisateur et surveiller les processus enfants d'eDrawings. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1272/](http://www.zerodayinitiative.com/advisories/ZDI-26-1272/) |
| **CVE-2026-135198** | 7.8 | N/A | FALSE | Dassault Systèmes eDrawings | Écriture hors limites (CWE-787) lors de l'analyse de fichiers EPRT | Exécution de code arbitraire sur le poste de travail de l'utilisateur, pouvant mener au vol de données de conception, à un mouvement latéral et à la compromission du réseau interne. | Theoretical | Appliquer la mise à jour publiée par Dassault Systèmes (hxxps://www[.]3ds[.]com/trust-center/security/security-advisories/cve-2026-135198). Bloquer ou mettre en quarantaine les fichiers EPRT provenant de sources externes, activer le marquage Mark-of-the-Web, restreindre les privilèges utilisateur et surveiller les processus enfants d'eDrawings. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1271/](http://www.zerodayinitiative.com/advisories/ZDI-26-1271/) |
| **CVE-2026-121879** | 9.8 | N/A | FALSE | Siemens SICAM FCM Configurator | Traversée de répertoires (directory traversal) menant à une exécution de code à distance | Un attaquant distant non authentifié peut exécuter du code arbitraire dans le contexte du compte de service du configurateur, avec un impact élevé sur la confidentialité, l'intégrité et la disponibilité. Dans un contexte industriel, cela peut conduire à la manipulation de configurations de téléconduite, à la compromission du poste d'ingénierie et à un pivot vers les réseaux OT. | Theoretical | Aucun correctif n'est disponible avant janvier 2027. Appliquer les mesures de l'avis Siemens SSA-924499 (https://cert-portal.siemens.com/productcert/html/ssa-924499.html) : restreindre l'accès réseau au configurateur, ne jamais l'exposer sur Internet, le placer derrière un bastion ou une liste blanche d'adresses, segmenter le réseau OT et surveiller les journaux d'accès. Planifier le patch dès sa publication. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1269/](http://www.zerodayinitiative.com/advisories/ZDI-26-1269/)<br>[https://cert-portal.siemens.com/productcert/html/ssa-924499.html](https://cert-portal.siemens.com/productcert/html/ssa-924499.html) |
| **CVE-2026-151627** | N/A | N/A | FALSE | AWS CDK - module @aws-cdk/aws-lambda-go-alpha (construct GoFunction) | Injection de commandes système (OS command injection) | Exécution de code arbitraire sur le poste de développement ou le runner CI/CD qui synthétise le CDK, avec risque de vol de secrets de déploiement, d'altération des artefacts CloudFormation et de compromission de la chaîne d'approvisionnement des fonctions Lambda déployées. | Theoretical | Mettre à jour AWS CDK vers la version 2.269.0-alpha.0 ou supérieure et patcher tout code forké ou dérivé. En cas de suspicion d'altération du build, supprimer le répertoire cdk.out, re-synthétiser et redéployer. Restreindre les droits des runners CI/CD et vérifier l'intégrité des artefacts avant déploiement. | [https://aws.amazon.com/security/security-bulletins/rss/2026-226-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-226-aws/) |
| **CVE-2026-151628** | N/A | N/A | FALSE | AWS CDK - module @aws-cdk/aws-lambda-python-alpha (construct PythonFunction) | Injection de commandes système (OS command injection) et altération du package de déploiement | Exécution de code arbitraire dans le conteneur de bundling et altération du code déployé en Lambda, permettant l'exécution de code malveillant dans le compte AWS cible, le vol de données ou la persistance via les fonctions compromises. | Theoretical | Mettre à jour AWS CDK vers la version 2.267.0-alpha.0 ou supérieure et patcher tout code forké ou dérivé. En cas de suspicion d'altération, supprimer le répertoire cdk.out, re-synthétiser et redéployer. Restreindre les droits des runners CI/CD et vérifier l'intégrité des packages Lambda avant déploiement. | [https://aws.amazon.com/security/security-bulletins/rss/2026-226-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-226-aws/) |
| **CVE-2026-152764** | N/A | N/A | FALSE | aws-smithy-http-server (< 0.69.0), aws-smithy-legacy-http-server (< 0.68.0), software.amazon.smithy.rust:codegen-server (< 0.1.35) | Allocation de ressources sans limites (épuisement de ressources / déni de service) | Déni de service applicatif : le serveur Rust généré cesse d'accepter de nouvelles connexions, rendant le service indisponible pour les utilisateurs légitimes. Les services exposant des opérations event-stream ou des entrées blob en streaming sont particulièrement exposés en l'absence de délais configurés. | Theoretical | Mettre à jour aws-smithy-http-server vers 0.69.0 et aws-smithy-legacy-http-server vers 0.68.0, ou régénérer le SDK serveur avec codegen-server 0.1.35+. Activer http-1x et utiliser la fonction serve() générée (délai de lecture d'en-têtes de 1 minute et limite de 16 384 connexions concurrentes par défaut, ajustables via header_read_timeout et max_connections). Configurer les délais event-stream et un délai total de lecture des requêtes pour les entrées blob. À défaut, placer le serveur derrière un reverse proxy limitant les connexions et appliquant un délai de lecture total. | [https://aws.amazon.com/security/security-bulletins/rss/2026-227-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-227-aws/) |
| **CVE-2026-149929** | N/A | N/A | FALSE | SageMaker Python SDK (>= 3.1.0 et < 3.22.1) | Vérification insuffisante de la propriété d'une ressource (bucket S3 par défaut prédictible) | Exfiltration de données d'entraînement (potentiellement sensibles) vers un bucket contrôlé par un attaquant et altération des artefacts de modèle, pouvant conduire à l'empoisonnement de modèles déployés en production et à la compromission des décisions qui en dépendent. | Theoretical | Mettre à jour le SDK SageMaker vers 3.22.1 ou supérieur et patcher tout code forké ou dérivé. Confirmer que le compte possède le bucket SageMaker par défaut dans chaque région utilisée. À défaut de mise à jour immédiate, vérifier explicitement la propriété du bucket avant toute exécution de workflow d'entraînement, d'AI Registry ou MLflow. | [https://aws.amazon.com/security/security-bulletins/rss/2026-228-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-228-aws/) |
| **CVE-2026-150292** | N/A | N/A | FALSE | Strands Shell (>= 0.1.0 et < 0.7.2) | Contournement de la portée des identifiants (credential scope check) | Fuite d'identifiants vers des points de terminaison non prévus de la même origine et accès non autorisé à des ressources ou actions hors du périmètre initialement défini pour l'agent, avec risque d'élévation de privilèges applicative. | Theoretical | Mettre à jour Strands Shell vers 0.7.2 ou supérieur (et mettre à jour la dépendance embarquée puis redéployer). Si la mise à jour est impossible, supprimer les règles d'identifiants à portée de chemin et redémarrer le serveur ou recréer les instances Shell ; les opérations nécessitant ces identifiants échoueront jusqu'à la restauration des règles après mise à jour. | [https://aws.amazon.com/security/security-bulletins/rss/2026-229-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-229-aws/) |
| **CVE-2026-150370** | N/A | N/A | FALSE | Strands Shell (>= 0.1.0 et < 0.7.2) | Contournement de liste d'autorisation d'URL (path-scoped allowlist) | Accès non autorisé à des chemins sensibles d'un service privé (API internes, interfaces d'administration, points de terminaison de métadonnées) via l'agent, avec risque de divulgation de données ou d'actions non prévues sur des systèmes internes. | Theoretical | Mettre à jour Strands Shell vers 0.7.2 ou supérieur et redéployer l'application avec la dépendance mise à jour. Si la mise à jour est impossible, supprimer les exceptions d'autorisation accordant l'accès à la destination privée concernée et recréer les instances Shell ; ne pas remplacer par une autorisation à l'échelle de l'hôte, qui élargirait l'accès à tous les chemins. | [https://aws.amazon.com/security/security-bulletins/rss/2026-229-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-229-aws/) |
| **CVE-2026-152674** | N/A | N/A | FALSE | Loom for AWS (< 1.8.2) | Élévation de privilèges via la gestion du mapping de groupes du fournisseur d'identité | Un administrateur de la sécurité peut s'octroyer les pleins pouvoirs sur le déploiement Loom, contourner les contrôles de gouvernance des agents et accéder à l'ensemble des ressources, identifiants et données des groupes de ressources. | Theoretical | Mettre à jour Loom for AWS vers 1.8.2 ou supérieur. Auditer les configurations de fournisseurs d'identité et les attributions super administrateur existantes, restreindre les permissions d'administration de la sécurité et révoquer les sessions suspectes. | [https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/) |
| **CVE-2026-152992** | N/A | N/A | FALSE | Loom for AWS (< 1.8.5) | Défaut de contrôle d'accès / rupture d'isolation entre groupes de ressources | Fuite de données métier et de conversations d'autres groupes, altération ou destruction d'agents et de ressources de sécurité, écrasement de fournisseurs d'identifiants pouvant conduire à une compromission des flux d'authentification et à une persistance. | Theoretical | Mettre à jour Loom for AWS vers 1.8.5 ou supérieur. Auditer les journaux d'accès inter-groupes, restaurer les ressources altérées, rotationner les identifiants exposés et renforcer les tests d'isolation multi-tenant. | [https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/) |
| **CVE-2026-152993** | N/A | N/A | FALSE | Loom for AWS (< 1.10.5) | Divulgation et altération de clés d'API d'administration (stockage sous un nom non unique) | Compromission des clés d'API d'administration de serveurs d'outils d'autres groupes, permettant l'usurpation d'intégrations, l'accès aux outils et données associés, ou le déni de service par suppression de clés. | Theoretical | Mettre à jour Loom for AWS vers 1.10.5 ou supérieur. Rotationner toutes les clés d'API d'administration des serveurs d'outils, supprimer les serveurs d'outils créés ou renommés de façon suspecte et restreindre les droits d'écriture sur les serveurs d'outils. | [https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/) |
| **CVE-2026-152994** | N/A | N/A | FALSE | Loom for AWS (< 1.10.6) | Multiples défauts d'autorisation et d'isolation (élévation de privilèges, exfiltration d'identifiants, contournement d'approbation) | Compromission complète du déploiement Loom : élévation de privilèges, fuite de secrets et de jetons utilisateurs vers des infrastructures externes, atteinte à la confidentialité des conversations, altération du comportement des agents et contournement des contrôles d'approbation, avec risque de mouvement latéral vers les systèmes connectés aux agents. | Theoretical | Mettre à jour Loom for AWS vers 1.10.6 ou supérieur. Rotationner tous les identifiants stockés et révoquer les jetons liés, auditer les rôles IAM des agents et restreindre leur accès aux seuls fournisseurs d'identifiants et interpréteurs de code nécessaires, restaurer les instructions d'agents altérées et réactiver les contrôles d'approbation. | [https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/) |
| **CVE-2026-152996** | N/A | N/A | FALSE | Loom for AWS (< 1.9.0) | Cross-site scripting via le point de terminaison d'autorisation OAuth (javascript: URL) et vol de jetons de session | Exécution de script dans le navigateur de la victime et vol de jetons de session Loom, permettant l'usurpation de l'utilisateur, l'accès à ses agents, conversations et ressources, ainsi qu'une éventuelle persistance via la liaison de compte détournée. | Theoretical | Mettre à jour Loom for AWS vers 1.9.0 ou supérieur. Supprimer ou désactiver les autorisateurs et fournisseurs d'identité dont le document de découverte est suspect, révoquer les jetons de session des utilisateurs ayant récemment lié un compte et restreindre l'enregistrement d'autorisateurs tiers. | [https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-230-aws/) |
| **CVE-2026-145930** | 7.8 | N/A | FALSE | Noyau Linux (sous-système kTLS), versions upstream à partir de 4.20 (décembre 2018) jusqu'aux versions corrigées ; distributions touchées : Ubuntu 24.04, RHEL 8.10, SLES 16.1, Debian 13, Amazon Linux 2023, Fedora 45 | Écriture hors limites (CWE-787) dans le sous-système kTLS permettant une élévation de privilèges locale et une évasion de conteneur | Élévation de privilèges locale vers root sur les systèmes Linux non patchés, évasion de conteneur, contournement des contrôles d'intégrité de fichiers basés sur les checksums disque, compromission potentielle d'applications privilégiées et de données sensibles hébergées sur les serveurs et infrastructures cloud concernés. | Theoretical | Appliquer dès que possible les correctifs noyau des éditeurs et redémarrer les hôtes pour purger le page cache. Réduire l'exposition en limitant les accès locaux non privilégiés, en durcissant les configurations de conteneurs (pas de conteneurs privilégiés, restrictions de capabilities, montages minimaux) et en reconstruisant les images à partir de bases saines. Compléter le FIM par une surveillance mémoire/eBPF et une détection comportementale des élévations de privilèges et des évasions de conteneur. | [https://socprime.com/blog/cve-2026-145930-dirty-wrap-linux-kernel-vulnerability/](https://socprime.com/blog/cve-2026-145930-dirty-wrap-linux-kernel-vulnerability/) |
| **CVE-2026-142119** | 9.8 | N/A | TRUE | ONLYOFFICE Workspace / Community Server versions 12.8 et antérieures sous Mono (installations Linux et déploiements Docker officiels) | Exécution de code à distance non authentifiée via désérialisation de données non fiables (CWE-502) et vérification insuffisante de l'authenticité des données (CWE-345) dans la validation ASP.NET ViewState | Prise de contrôle à distance non authentifiée des serveurs ONLYOFFICE exposés, accès aux données collaboratives sensibles, déploiement de web shells et de persistance, exfiltration de configurations et de secrets, et risque d'extension latérale vers l'infrastructure interne ou les environnements conteneurisés. | Active | Appliquer immédiatement le correctif éditeur ou mettre hors ligne les instances vulnérables. Restreindre l'exposition Internet des serveurs ONLYOFFICE, supprimer les web shells, reconstruire les conteneurs à partir d'images saines, révoquer les secrets et surveiller les indicateurs comportementaux (POST anormaux, processus shell issus de Mono, fichiers ASPX/ASHX, SSH inverse). | [https://socprime.com/blog/cve-2026-142119-critical-onlyoffice-workspace-vulnerability-exploited-in-zero-day-attacks/](https://socprime.com/blog/cve-2026-142119-critical-onlyoffice-workspace-vulnerability-exploited-in-zero-day-attacks/) |
| **CVE-2026-143945** | N/A | N/A | FALSE | Node.js 26 jusqu'à 26.15.0 et versions alpha 27 jusqu'à 27.0.0-alpha.0.3.0 (V8 14.6) ; Node.js 24 et 22 non affectés | Corruption mémoire dans JSON.parse() sur entrée malformée (CWE-787), entraînant un déni de service et, dans certaines conditions, une exécution de code à distance | Déni de service par crash des processus Node.js 26 et exécution de code arbitraire sur le serveur dans certaines conditions, pouvant mener à la compromission de l'application et de l'hôte. | Theoretical | Mettre à jour vers Node.js 26.15.1 ou 27.0.0-alpha.0.4.0 et redémarrer tous les processus. En attendant, placer un reverse proxy HTTP devant les applications, limiter la taille et la profondeur des documents JSON acceptés, et surveiller les crashs anormaux. | [https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)<br>[https://mastodon.social/@dacbarbos/117804252876624686](https://mastodon.social/@dacbarbos/117804252876624686) |
| **CVE-2026-98432** | 9.8 | 86.66% | FALSE | Noyau Linux (versions non corrigées) | Corruption mémoire non authentifiée dans le noyau Linux (CWE-416, use-after-free) | Corruption mémoire exploitable sans authentification, pouvant entraîner un déni de service, une élévation de privilèges ou une compromission complète des systèmes Linux exposés, avec un risque élevé d'exploitation à grande échelle. | Active | Appliquer en urgence les correctifs noyau éditeurs, redémarrer les hôtes, restreindre l'exposition réseau des systèmes vulnérables et surveiller les crashs noyau et les tentatives d'exploitation. Vérifier les avis officiels NVD et éditeurs pour obtenir les détails techniques et les versions corrigées. | [https://defencelevel.com/cve/CVE-2026-98432?utm_source=mastodon&utm_medium=social&utm_content=3843145a](https://defencelevel.com/cve/CVE-2026-98432?utm_source=mastodon&utm_medium=social&utm_content=3843145a)<br>[https://infosec.exchange/@defencelevel/117804210996666395](https://infosec.exchange/@defencelevel/117804210996666395) |
| **CVE-2026-127227** | 9.6 | N/A | FALSE | Keycloak (versions non précisées dans la source) | Contournement d'authentification / prise de contrôle de compte accessible sur le réseau par tout utilisateur connecté | Contournement des contrôles d'authentification et prise de contrôle de comptes Keycloak, pouvant permettre l'accès non autorisé aux applications fédérées, l'élévation de privilèges et la compromission de l'infrastructure IAM. | None | Surveiller les avis éditeurs et NVD pour obtenir les versions affectées et les correctifs, restreindre l'exposition réseau des instances Keycloak, renforcer la surveillance des authentifications et des changements de compte, et préparer la révocation des sessions et la rotation des secrets. | [https://ax-news.com/cve/CVE-2026-127227](https://ax-news.com/cve/CVE-2026-127227)<br>[https://infosec.exchange/@axnews/117804210558734548](https://infosec.exchange/@axnews/117804210558734548) |
| **** | N/A | N/A | TRUE | Multi-produits (22 vulnérabilités ajoutées au catalogue KEV de la CISA) | Vulnérabilités exploitées activement (ajout au catalogue KEV) | Risque élevé de compromission pour les organisations n'ayant pas patché les vulnérabilités concernées, avec exploitation active confirmée. | Active | Consulter le catalogue KEV officiel de la CISA, croiser avec l'inventaire, appliquer les correctifs en priorité et mettre en place des mesures d'atténuation pour les systèmes non patchables. | [https://thecyberthrone.in/2026/12/17/cisa-adds-whooping-22-vulnerabilities-to-kev-catalog/](https://thecyberthrone.in/2026/12/17/cisa-adds-whooping-22-vulnerabilities-to-kev-catalog/) |
| **** | 2.7 | N/A | FALSE | LiteLLM | Contournement de fonctionnalité de sécurité (CWE-693) — liste de blocage incomplète des variables d'environnement | Contournement des restrictions sur les variables d'environnement sensibles, pouvant faciliter l'exécution de code arbitraire dans le contexte du compte de service et l'accès à des secrets (clés cloud, jetons API). | Theoretical | Appliquer la mise à jour LiteLLM référencée dans l'avis GHSA-g5ff-637f-6q2m (hxxps://github[.]com/advisories/GHSA-g5ff-637f-6q2m). Restreindre les privilèges du compte de service, limiter les variables d'environnement exposées, faire tourner les secrets et surveiller les modifications de configuration. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1275/](http://www.zerodayinitiative.com/advisories/ZDI-26-1275/) |
| **** | 3.7 | N/A | FALSE | Cisco Snort (méthode find_and_extract_vba) | Lecture hors limites (out-of-bounds read) entraînant une divulgation d'information | Un attaquant distant non authentifié peut divulguer de la mémoire du processus Snort (fragments de fichiers analysés, données de configuration, éventuels secrets en mémoire). Combinée à d'autres vulnérabilités, cette faille peut servir de primitive pour une exécution de code arbitraire dans le contexte du compte de service, avec un risque de compromission du capteur IDS/IPS lui-même. | Theoretical | Appliquer la mise à jour Cisco publiée pour le bug CSCwq23367 (https://bst.cisco.com/quickview/bug/CSCwq23367). En attendant, limiter l'exposition des interfaces d'administration du capteur, restreindre les sources de fichiers analysés aux flux légitimes et surveiller les crashs du processus Snort. Vérifier également les éventuelles intégrations tierces embarquant le moteur Snort. | [http://www.zerodayinitiative.com/advisories/ZDI-26-1270/](http://www.zerodayinitiative.com/advisories/ZDI-26-1270/) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="attaques-nemesiis-le-backdoor-ethersnake-peut-survivre-au-patchage-sur-les-serveurs-microsoft-iis"></div>

## Attaques NemesIIS : le backdoor EtherSnake peut survivre au patchage sur les serveurs Microsoft IIS

### Résumé

ANY.RUN publie une analyse du backdoor EtherSnake, employé dans les attaques désignées « NemesIIS », qui présente la particularité de pouvoir survivre à l'application des correctifs sur les serveurs Microsoft IIS.

---

### Analyse opérationnelle

L'implantation d'un backdoor sur un serveur IIS qui persiste après le patchage signifie que la remédiation ne peut pas reposer sur le seul patch management : un correctif appliqué sur un hôte déjà compromis laisse l'attaquant en place. Les équipes SOC doivent considérer tout serveur IIS exposé comme une surface d'attaque critique et coupler la gestion des vulnérabilités à un contrôle d'intégrité post-remédiation (comparaison des binaires et de la configuration IIS à une référence saine, recherche de modules natifs ou d'extensions ISAPI non répertoriés). La détection doit porter sur les répertoires d'exécution IIS (bin/, App_Data, inetsrv), les modifications de web.config/applicationHost.config et les comportements de w3wp.exe (lancement de processus enfants, connexions sortantes). En réponse, la reconstruction de l'hôte à partir d'une source saine et la rotation complète des secrets hébergés sont préférables à un nettoyage en place.

---

### Implications stratégiques

La capacité d'un backdoor à survivre au patchage érode la confiance accordée aux cycles de remédiation et au reporting de conformité basé sur les seuls niveaux de patch. Pour les organisations hébergeant des applications métier sur IIS (y compris des services exposés à des partenaires ou à des clients), cela impose de repenser la stratégie de durcissement : réduction de la surface exposée, segmentation des serveurs web, et intégration systématique d'une vérification d'intégrité après chaque fenêtre de maintenance. Le sujet alimente également la tendance des attaquants à privilégier la persistance sur les composants serveur plutôt que l'exploitation opportuniste.

---

### Recommandations

* Ne pas considérer l'application d'un correctif comme une remédiation complète sur un serveur IIS suspecté compromis : reconstruire l'hôte.
* Mettre en place une surveillance d'intégrité des fichiers et de la configuration IIS avec une baseline de référence.
* Restreindre l'exposition Internet des serveurs IIS et placer un WAF en amont.
* Faire tourner tous les secrets hébergés sur un serveur IIS compromis (comptes de service, certificats, chaînes de connexion).
* Chasser les modules natifs et extensions ISAPI non signés ou absents de l'inventaire.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir un inventaire à jour des serveurs Microsoft IIS exposés sur Internet et de leurs versions/patches.
* Établir une baseline des modules natifs IIS, extensions ISAPI, handlers et fichiers de configuration (web.config, applicationHost.config).
* Déployer une supervision EDR/fim sur les serveurs web (répertoires bin/, App_Data, wwwroot, %SystemRoot%\System32\inetsrv).
* Restreindre les privilèges du compte de service IIS et du pool d'applications (principe du moindre privilège).
* Préparer une procédure de reconstruction (rebuild) standardisée des serveurs IIS à partir d'images saines et de sauvegardes hors ligne.

#### Phase 2 — Détection et analyse

* Surveiller les créations/modifications de fichiers dans les répertoires IIS et les modifications de web.config ou applicationHost.config.
* Détecter l'enregistrement de modules natifs ou d'extensions ISAPI non répertoriés dans la baseline.
* Analyser les requêtes HTTP anormales (POST volumineux, paramètres encodés, user-agents inhabituels) et les accès aux chemins d'administration.
* Corréler les créations de processus inattendus (w3wp.exe lançant cmd.exe, powershell.exe, certutil.exe) et les connexions sortantes du serveur web.
* Vérifier l'intégrité des binaires IIS après chaque cycle de patch afin de détecter une réimplantation post-remédiation.

#### Phase 3 — Confinement, éradication et récupération

* Isoler le serveur compromis du réseau (sauf flux strictement nécessaires) sans l'éteindre afin de préserver la mémoire.
* Collecter les preuves : image disque, dump mémoire, journaux IIS, journaux Windows, configuration IIS complète.
* Révoquer et faire tourner l'ensemble des secrets présents sur l'hôte (comptes de service, chaînes de connexion, certificats, clés API).
* Bloquer les indicateurs identifiés (fichiers, chemins, adresses IP, domaines) au niveau du WAF, du proxy et de l'EDR.
* Reconstruire le serveur à partir d'une source saine plutôt que de tenter un nettoyage en place, puis revalider l'absence de persistance.

#### Phase 4 — Activités post-incident

* Reconstituer la chaîne d'infection complète et le mode de persistance employé par le backdoor.
* Auditer l'ensemble des serveurs IIS du parc pour rechercher la même implantation.
* Mettre à jour les règles de détection (Sigma/YARA/EDR) avec les artefacts issus de l'analyse.
* Revoir le processus de patch management : le patch seul ne suffit pas, un contrôle d'intégrité post-patch est requis.
* Documenter les leçons apprises et ajuster le plan de réponse à incident.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les artefacts publiés (hashes, noms de fichiers, chemins, clés de registre) sur l'ensemble des serveurs IIS.
* Chasser les modules natifs et extensions ISAPI non signés ou non répertoriés dans l'inventaire.
* Rechercher des connexions sortantes persistantes depuis w3wp.exe vers des destinations externes.
* Analyser rétrospectivement les journaux IIS sur plusieurs semaines pour identifier des motifs d'exploitation ou de beaconing.
* Comparer les binaires IIS et les fichiers de configuration à une image de référence saine.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1505.003** | Server Software Component: Web Shell — implantation d'un backdoor persistant sur un serveur Microsoft IIS |
| **T1190** | Exploit Public-Facing Application — compromission initiale via un service IIS exposé sur Internet |

---

### Sources

* [https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/](https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/)


---

<div id="meet-lola-the-ai-agent-that-ran-storm-3358s-artex-driven-bank-intrusions"></div>

## Meet LOLA: The AI Agent That Ran Storm-3358’s ARTEX-Driven Bank Intrusions

### Résumé

FLARE (Jon DiMaggio) publie une analyse consacrée à LOLA, un agent d'intelligence artificielle utilisé par le groupe criminel Storm-3358 pour conduire des intrusions bancaires s'appuyant sur la chaîne d'outils ARTEX. L'article indique que le groupe a laissé le journal de bord de son agent d'IA sur un serveur ouvert, permettant aux chercheurs de reconstituer son fonctionnement.

---

### Analyse opérationnelle

L'usage d'un agent IA pour piloter des intrusions bancaires déplace le point de détection : il ne s'agit plus seulement de repérer un opérateur humain, mais des schémas d'activité automatisés (cadence régulière des requêtes, sessions sans interaction, enchaînement rapide de reconnaissance et de mouvements latéraux). Les équipes SOC doivent corréler les journaux applicatifs bancaires avec les journaux d'infrastructure et surveiller l'introduction d'outils d'automatisation ou d'agents IA non autorisés dans l'environnement. La fuite du journal de l'agent sur un serveur exposé illustre aussi un risque opérationnel pour les attaquants eux-mêmes : les infrastructures de commande et de journalisation mal cloisonnées constituent une source de renseignement exploitable par les équipes de défense.

---

### Implications stratégiques

L'automatisation par agents IA abaisse le coût et le temps nécessaires à la conduite d'intrusions complexes contre des institutions financières, ce qui laisse présager une hausse du volume et de la vitesse des attaques ciblant le secteur bancaire. Pour les directions des risques, cela renforce la nécessité d'investir dans la détection comportementale, la segmentation des systèmes de paiement et la gouvernance de l'usage interne de l'IA. La publication d'un journal d'agent laissé sur un serveur ouvert souligne également la fragmentation de l'écosystème criminel et la valeur du renseignement sur les outils offensifs basés sur l'IA.

---

### Recommandations

* Renforcer la détection comportementale sur les systèmes bancaires (cadence des requêtes, sessions non humaines, anomalies de transactions).
* Appliquer le moindre privilège et une MFA résistante au phishing sur tous les accès aux systèmes de paiement.
* Encadrer et surveiller l'usage d'agents IA et d'outils d'automatisation dans le SI.
* Mettre en place une veille dédiée aux TTP de Storm-3358 et de la chaîne ARTEX.
* Préparer des scénarios de crise intégrant une intrusion assistée par IA, en lien avec les équipes fraude et conformité.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les accès aux systèmes bancaires critiques (paiement, virements, back-office) et les comptes à privilèges associés.
* Généraliser l'authentification multifacteur résistante au phishing sur les consoles d'administration et les systèmes de paiement.
* Segmenter les réseaux bancaires et limiter les mouvements latéraux entre environnements (poste de travail, serveur, cœur bancaire).
* Mettre en place une détection comportementale des transactions et des connexions atypiques (horaires, volumes, destinataires).
* Réaliser des exercices de simulation de crise incluant un scénario d'intrusion assistée par agent automatisé.

#### Phase 2 — Détection et analyse

* Surveiller les schémas d'automatisation : cadence régulière des requêtes, user-agents génériques, sessions sans interaction humaine.
* Détecter les anomalies d'authentification (échecs répétés, connexions depuis des ASN ou géographies inhabituels, réutilisation de sessions).
* Alerter sur les modifications de bénéficiaires, les virements de montants inhabituels et les validations hors procédure.
* Corréler les journaux des applications bancaires avec les journaux d'infrastructure (VPN, RDP, bastion) pour repérer les chaînes d'accès.
* Surveiller l'usage interne d'agents IA et d'outils d'automatisation non autorisés sur les postes et serveurs.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer immédiatement les sessions et jetons des comptes compromis et forcer la réinitialisation des secrets.
* Geler ou annuler les transactions suspectes en coordination avec les équipes fraude et conformité.
* Isoler les hôtes impliqués du réseau bancaire tout en préservant les preuves (mémoire, journaux, images disque).
* Bloquer les accès et indicateurs identifiés au niveau du bastion, du proxy et des passerelles d'accès distant.
* Activer le plan de crise et notifier les autorités de régulation et les partenaires concernés selon les obligations applicables.

#### Phase 4 — Activités post-incident

* Reconstituer la chronologie de l'intrusion et le rôle de l'agent automatisé dans la chaîne d'attaque.
* Auditer l'ensemble des comptes à privilèges et des accès aux systèmes de paiement pour détecter d'autres compromissions.
* Renforcer les contrôles de validation des transactions (double validation, plafonds, listes blanches de bénéficiaires).
* Mettre à jour les règles de détection et les scénarios de chasse avec les TTP observés.
* Documenter les leçons apprises et ajuster le plan de continuité et de réponse à incident.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les artefacts et TTP associés à Storm-3358 et à la chaîne ARTEX dans les journaux historiques.
* Chasser les traces d'automatisation (scripts, agents, planificateurs de tâches, sessions API) sur les systèmes bancaires.
* Analyser les journaux d'accès aux consoles d'administration pour identifier des sessions non humaines.
* Examiner les journaux de transactions sur plusieurs mois pour détecter des micro-mouvements de fonds préparatoires.
* Vérifier l'exposition de journaux ou de fichiers de configuration d'agents IA sur des serveurs accessibles publiquement.

---

### Sources

* [https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions)


---

<div id="paysage-des-menaces-pour-les-systemes-dautomatisation-industrielle-t3-2026"></div>

## Paysage des menaces pour les systèmes d'automatisation industrielle. T3 2026

### Résumé

Kaspersky ICS CERT publie son panorama trimestriel des menaces visant les systèmes d'automatisation industrielle pour le troisième trimestre 2026. Le pourcentage d'ordinateurs ICS sur lesquels des objets malveillants ont été bloqués augmente légèrement pour atteindre 19,17 %, tout en restant inférieur aux niveaux des quatre années précédentes. Les taux régionaux s'échelonnent de 7,9 % en Europe du Nord à 28,0 % en Afrique. Les indicateurs diminuent en Russie, en Europe de l'Est, en Europe du Nord et en Amérique du Nord (Canada), et augmentent ailleurs, notamment en Asie de l'Est (+5,37 points) et en Australie/Nouvelle-Zélande (+1,53 point). La hausse en Asie de l'Est est portée par la diffusion du backdoor XRed, qui présente des propriétés d'auto-propagation (virus et vers) ; les plus fortes progressions concernent le spyware, les ressources Internet en liste de refus et les documents malveillants. Le secteur de la biométrie reste en tête avec 27,6 % d'ordinateurs ICS touchés, devant les autres industries étudiées, et se distingue par une prédominance des menaces liées au courriel, avec un classement au premier rang pour les scripts et pages de phishing, les documents malveillants, le spyware, les rançongiciels (à égalité avec l'automatisation des bâtiments) et les vers. Les chiffres augmentent dans toutes les industries étudiées sauf le pétrole et le gaz. Kaspersky indique avoir bloqué des malwares issus de 10 410 familles sur les systèmes d'automatisation industrielle au cours du trimestre ; les scripts et pages de phishing (+0,65 point), le spyware (+0,41 point) et les documents malveillants (+0,19 point) progressent, tandis que les ressources Internet en liste de refus et les vers reculent.

---

### Analyse opérationnelle

La progression des menaces véhiculées par courriel, documents et scripts sur les systèmes ICS confirme que la principale surface d'attaque reste les postes d'ingénierie et de maintenance connectés à la fois à Internet et aux réseaux de production. Les équipes OT doivent prioriser le contrôle des médias amovibles, le filtrage des courriels et des pièces jointes, et la restriction des accès Internet sur les segments d'automatisation. La diffusion du backdoor XRed, doté de capacités d'auto-propagation, impose de surveiller les comportements de type ver à l'intérieur des réseaux industriels et de segmenter les zones pour limiter la propagation latérale. Le secteur de la biométrie, qui combine accès Internet, usage intensif du courriel et contrôles de sécurité souvent minimaux, apparaît comme une priorité de durcissement.

---

### Implications stratégiques

La persistance de taux d'infection élevés sur les systèmes industriels, malgré une tendance de fond à la baisse, rappelle que la convergence IT/OT reste un risque majeur pour la continuité des opérations. La position singulière du secteur de la biométrie — systèmes d'identité et de contrôle d'accès souvent faiblement protégés mais critiques — constitue un enjeu de sécurité publique et de protection des données personnelles. La dynamique observée en Asie de l'Est, portée par un backdoor auto-propagatif, illustre le risque de propagation régionale rapide et justifie une coordination sectorielle et internationale du renseignement sur les menaces industrielles.

---

### Recommandations

* Renforcer le contrôle des médias amovibles et le filtrage des courriels et documents sur les postes d'ingénierie OT.
* Segmenter les réseaux ICS et limiter les accès Internet directs des systèmes d'automatisation.
* Surveiller les comportements auto-propagatifs et rechercher spécifiquement le backdoor XRed.
* Auditer en priorité les environnements biométriques, souvent faiblement protégés.
* Maintenir des sauvegardes hors ligne des configurations d'automates et tester les restaurations.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir un inventaire complet des systèmes d'automatisation industrielle et de leurs interconnexions avec les réseaux IT et Internet.
* Appliquer une segmentation stricte entre réseaux OT et IT, avec contrôle des flux et des accès distants.
* Encadrer l'usage des médias amovibles (ports USB bloqués par défaut, supports chiffrés et analysés).
* Sauvegarder hors ligne les configurations et programmes d'automates, et tester régulièrement les restaurations.
* Former les opérateurs et le personnel de maintenance aux risques liés aux courriels, documents et scripts malveillants.

#### Phase 2 — Détection et analyse

* Superviser les blocages d'objets malveillants sur les postes d'ingénierie et les serveurs de l'environnement OT.
* Alerter sur l'exécution de scripts et de pages HTML/JS suspects, l'ouverture de documents malveillants et les activités de spyware.
* Surveiller les accès Internet non autorisés depuis les segments ICS et les ressources mises en liste de refus.
* Détecter les comportements auto-propagatifs (vers, virus) et les indicateurs associés au backdoor XRed.
* Corréler les alertes antivirus avec les journaux de médias amovibles et de messagerie.

#### Phase 3 — Confinement, éradication et récupération

* Isoler le segment OT concerné sans interrompre les processus physiques critiques, en coordination avec les équipes de production.
* Désactiver les accès distants et bloquer les médias amovibles sur les postes touchés.
* Bloquer les indicateurs identifiés (hashes, domaines, adresses IP) sur les passerelles et les solutions de sécurité.
* Préserver les preuves (journaux, images disque, captures réseau) avant toute remédiation.
* Appliquer une procédure de restauration à partir de sauvegardes saines pour les systèmes critiques.

#### Phase 4 — Activités post-incident

* Analyser le vecteur d'introduction (Internet, courriel, média amovible, dossier réseau) et le mode de propagation.
* Mettre à jour les politiques de contrôle des médias amovibles et des accès Internet en zone OT.
* Revoir la segmentation réseau et les règles de pare-feu industriel à la lumière de l'incident.
* Mettre à jour les signatures et règles de détection, et sensibiliser à nouveau les équipes.
* Produire un rapport d'incident et ajuster le plan de continuité d'activité.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les indicateurs du backdoor XRed et des familles de spyware signalées dans le rapport sur l'ensemble du parc ICS.
* Chasser les documents malveillants et scripts de phishing dans les boîtes de réception et les partages réseau.
* Analyser les journaux de blocage sur plusieurs trimestres pour identifier des pics ou des récurrences par site.
* Vérifier l'exposition Internet des systèmes d'automatisation et des équipements biométriques.
* Contrôler l'usage des médias amovibles et les connexions de maintenance non planifiées.

---

### Sources

* [https://securelist.com/industrial-threat-report-q3-2026/122383/](https://securelist.com/industrial-threat-report-q3-2026/122383/)


---

<div id="mooncrack-lattaquant-cible-les-passerelles-dia-pour-prendre-le-controle-du-cloud-et-voler-des-identifiants"></div>

## Mooncrack : l'attaquant cible les passerelles d'IA pour prendre le contrôle du cloud et voler des identifiants

### Résumé

Entre le 10 et le 16 octobre 2026, une même adresse IP (192.255.229[.]92, hébergée par HostPapa, AS36352, États-Unis) a envoyé 267 requêtes à un honeypot IA — un gateway IA exposé sur Internet et surveillé par les chercheurs de Symantec — dans une campagne visant les déploiements du proxy LiteLLM et les interfaces d'appel d'outils Model Context Protocol (MCP). L'objectif apparent était de dérober des identifiants d'IA et de compromettre des comptes cloud. L'attaquant a tenté trois voies d'accès : une attaque SSRF contre le service de métadonnées d'instance AWS, une injection de code Python via les endpoints d'outils MCP, et une injection SQL dans l'en-tête HTTP Authorization. Le script Python injecté visait à extraire les variables d'environnement (qui contiennent couramment des clés API cloud et de fournisseurs d'IA) et à les envoyer vers un listener sur le port 9999 de l'adresse IP de l'attaquant. L'attaquant a également testé des jetons par défaut ou devinés sur les routes de gestion de clés et interrogé le honeypot avec des alias de modèles de pointe pour confirmer la présence d'un gateway fonctionnel. Le sondage se répétait toutes les six à huit heures, puis le honeypot a été intégré à ce qui semble être un scan planifié. Le 17 octobre, l'attaquant a ouvert une session MCP identifiée par le client « mooncrack » et a émis 399 requêtes vers /.git/config, à un intervalle médian de 44 minutes, vraisemblablement pour récupérer des détails de dépôt et des jetons d'accès embarqués. Aucune charge utile n'a été exécutée sur le honeypot et aucune connexion sortante vers le listener de l'attaquant n'a été observée. Les chercheurs notent des éléments automatisés mais aussi la présence probable d'un humain dans la boucle.

---

### Analyse opérationnelle

Les gateways IA (LiteLLM, proxys LLM, serveurs MCP) concentrent des secrets à très forte valeur : clés API OpenAI/Anthropic, identifiants AWS, chaînes de connexion de bases de données et clé maître du proxy. Leur compromission permet de consommer les crédits d'IA de la victime, de lire ou d'altérer les prompts transitant par le gateway, et de pivoter vers l'environnement cloud. Les équipes SOC doivent traiter ces composants comme des applications exposées critiques : désactivation d'IMDSv1 au profit d'IMDSv2, suppression des routes actuator et des fichiers .git des déploiements, authentification obligatoire sur les endpoints MCP, filtrage egress et rotation régulière des clés. La détection doit cibler les motifs de requêtes caractéristiques (SSRF vers 169.254.169.254, injection Python dans les paramètres d'outils, SQLi dans l'en-tête Authorization, balayage de /.git/config) ainsi que les cadences automatisées et les identifiants de session anormaux.

---

### Implications stratégiques

Les attaquants commencent à considérer les gateways placés devant les grands modèles de langage comme des cibles de grande valeur, au même titre que les interfaces d'administration cloud. La concentration de secrets multi-fournisseurs dans un composant unique crée un point de défaillance transversal : sa compromission peut entraîner une prise de contrôle de comptes cloud et une exposition des données traitées par les modèles. Pour les organisations qui industrialisent l'usage de l'IA, cela impose d'intégrer les gateways et les serveurs MCP dans le périmètre de gestion des vulnérabilités, de gestion des secrets et de surveillance SOC, et de revoir la gouvernance des clés API (coffre-fort de secrets, rotation, cloisonnement des rôles).

---

### Recommandations

* Désactiver IMDSv1 et imposer IMDSv2 sur toutes les instances hébergeant des gateways IA.
* Supprimer les fichiers .git et désactiver les routes actuator/administration sur les déploiements exposés.
* Mettre en place une authentification forte et un filtrage egress sur les endpoints MCP et les proxys LLM.
* Stocker les clés API dans un coffre-fort de secrets avec rotation régulière et cloisonnement des rôles IAM.
* Surveiller les requêtes vers /.git/config, /actuator/env, les tentatives de SSRF vers les métadonnées cloud et les connexions sortantes vers des ports non standards.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser tous les gateways IA exposés (LiteLLM, proxys LLM, serveurs MCP) et leurs points d'entrée accessibles depuis Internet.
* Imposer IMDSv2 et désactiver IMDSv1 sur les instances cloud hébergeant des gateways IA.
* Cloisonner les rôles IAM des instances de gateway et limiter les droits des clés API de fournisseurs d'IA.
* Désactiver ou restreindre les routes d'administration et de diagnostic (actuator, setup, health) et supprimer les fichiers .git des déploiements.
* Mettre en place un filtrage des sorties réseau (egress) et une authentification forte sur les endpoints MCP.

#### Phase 2 — Détection et analyse

* Alerter sur les requêtes vers /actuator/env, /actuator/*, /.git/config et les routes de gestion de clés.
* Détecter les tentatives de SSRF vers l'adresse de métadonnées cloud (169.254.169.254) depuis le gateway.
* Surveiller les injections de code Python dans les paramètres des outils MCP et les injections SQL dans l'en-tête HTTP Authorization.
* Détecter les pics de requêtes, les cadences automatisées (toutes les 6 à 8 heures) et les user-agents ou identifiants de session anormaux (client MCP « mooncrack »).
* Surveiller les connexions sortantes inhabituelles depuis le gateway, notamment vers des ports non standards (ex. 9999).

#### Phase 3 — Confinement, éradication et récupération

* Bloquer l'adresse IP source identifiée et les plages associées au niveau du pare-feu et du WAF.
* Révoquer et faire tourner l'ensemble des clés API (fournisseurs d'IA, cloud, base de données) et la clé maître du proxy.
* Isoler le gateway compromis et préserver les journaux, la mémoire et les configurations avant remédiation.
* Vérifier l'absence d'accès persistants dans les comptes cloud (clés d'accès, rôles, sessions) et les révoquer.
* Retirer les fichiers .git et les secrets embarqués des dépôts déployés sur les serveurs exposés.

#### Phase 4 — Activités post-incident

* Auditer les journaux du gateway et du cloud pour déterminer si des secrets ont été exfiltrés ou utilisés.
* Revoir l'architecture du gateway IA : exposition, authentification, cloisonnement des rôles et gestion des secrets.
* Mettre à jour les règles de détection et les signatures avec les motifs de requêtes observés.
* Renforcer la politique de rotation des clés et le recours à un coffre-fort de secrets.
* Documenter les leçons apprises et ajuster la procédure de réponse à incident.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher l'adresse 192.255.229[.]92 dans les journaux des gateways IA, proxys et pare-feu.
* Chasser les requêtes vers /.git/config, /actuator/env et les routes de gestion de clés sur l'ensemble des déploiements.
* Rechercher les sessions MCP identifiées par le client « mooncrack » et les tentatives d'injection Python ou SQL.
* Analyser les journaux de sortie réseau pour identifier des connexions vers le port 9999 ou des destinations inconnues.
* Vérifier l'usage de jetons par défaut ou faibles sur les routes de gestion de clés des gateways IA.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| IP | `192.255.229[.]92` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1595** | Active Scanning — sondage des points d'entrée du gateway IA et des routes d'administration |
| **T1190** | Exploit Public-Facing Application — exploitation des interfaces LiteLLM et MCP exposées |
| **T1552.005** | Cloud Instance Metadata API — SSRF contre le service de métadonnées d'instance AWS |
| **T1059.006** | Command and Scripting Interpreter: Python — injection de code Python via les endpoints d'outils MCP |
| **T1552.001** | Credentials In Files — recherche de /.git/config et de jetons d'accès embarqués |

---

### Sources

* [https://www.security.com/threat-intelligence/mooncrack-ai-gateway-credential-theft](https://www.security.com/threat-intelligence/mooncrack-ai-gateway-credential-theft)


---

<div id="americana-kfc-par-takeover"></div>

## Americana (KFC) par takeover

### Résumé

Le site de fuite du groupe rançongiciel Takeover référence « Americana (KFC) » parmi ses victimes. La page du groupe sur RansomLook indique un état « 0/1 offline », c'est-à-dire qu'aucune pièce publiée n'est actuellement accessible. La source ne fournit aucun détail sur le mode d'intrusion, la nature ou le volume des données dérobées, ni sur une éventuelle demande de rançon.

---

### Analyse opérationnelle

Une revendication sur un site de fuite doit être traitée comme une compromission avérée jusqu'à preuve du contraire. Le statut « offline » peut refléter une négociation en cours, un retrait de la page ou une instabilité de l'infrastructure du groupe : il ne signale en aucun cas la fin de la menace. Les équipes SOC doivent prioriser la vérification des accès distants (VPN, RDP, SSO), des comptes de service et de l'intégrité des sauvegardes, puis lancer une chasse sur les TTP de double extorsion (exfiltration préalable, chiffrement, suppression des clichés instantanés). La surface d'attaque est élargie par le réseau de franchises et les systèmes de caisse/ERP, souvent moins supervisés que le SI central.

---

### Implications stratégiques

La restauration rapide cumule les facteurs de risque : volumétrie élevée de données clients (programmes de fidélité, paiement), systèmes critiques pour la continuité d'exploitation des points de vente et écosystème de franchisés hétérogène. Pour une enseigne comme KFC/Americana, l'enjeu dépasse l'IT : arrêt d'exploitation, conformité RGPD et PCI-DSS, réputation de marque et risque de contentieux. La multiplication des revendications contre des enseignes grand public confirme la tendance à la monétisation de données clients et à la pression opérationnelle comme levier de négociation.

---

### Recommandations

* Confirmer ou infirmer la compromission par une investigation forensique indépendante avant toute communication externe.
* Imposer le MFA sur tous les accès distants et administrateurs, et inventorier les comptes de service dormants.
* Vérifier l'isolement et l'immuabilité des sauvegardes, et réaliser un test de restauration complet.
* Segmenter les systèmes de caisse/ERP des franchises du SI central et appliquer une politique de moindre privilège.
* Préparer un dispositif de notification RGPD et un plan de communication de crise prêt à l'emploi.
* Surveiller en continu les sites de fuite et les places de marché pour détecter la mise en vente de données de l'enseigne.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir une cartographie à jour des actifs exposés et des données sensibles par entité (siège, franchises, systèmes de caisse, programmes de fidélité).
* Vérifier la couverture EDR/SIEM sur les serveurs de fichiers, les sauvegardes et les ERP/points de vente.
* Tester la restauration des sauvegardes hors ligne ou immuables et documenter les RTO/RPO.
* Préparer un modèle de communication de crise et la liste des contacts (direction, DPO, CNIL, assureur cyber, CSIRT sectoriel).
* Former les équipes à la détection des accès initiaux : phishing, VPN non patché, comptes de service à privilèges.

#### Phase 2 — Détection et analyse

* Surveiller les sites de fuite (RansomLook et équivalents) pour toute mention de l'enseigne ou de ses filiales.
* Corréler les alertes EDR : chiffrement massif, suppression des clichés instantanés, arrêt des services de sauvegarde.
* Détecter les connexions VPN/RDP anormales, la création de comptes et les élévations de privilèges.
* Surveiller les volumes sortants inhabituels et les accès massifs aux partages de fichiers (exfiltration).
* Alerter sur les identifiants compromis (journaux d'infostealers, credential stuffing) liés aux comptes de l'enseigne.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes compromis du réseau et révoquer les sessions et jetons actifs.
* Désactiver les comptes compromis, réinitialiser les mots de passe et faire tourner les secrets (clés API, comptes de service).
* Bloquer les IOC identifiés aux frontières (proxy, DNS, pare-feu) et restreindre les accès distants.
* Préserver les preuves (images disque, journaux, mémoire) avant toute remédiation.
* Activer la cellule de crise et notifier la direction, le DPO et les autorités compétentes (CNIL sous 72 h en cas de données personnelles).

#### Phase 4 — Activités post-incident

* Restaurer les systèmes à partir de sauvegardes saines et valider l'intégrité avant remise en production.
* Réaliser un retour d'expérience (RCA) et mettre à jour la matrice de risques et les procédures.
* Renforcer la segmentation réseau, le MFA sur tous les accès distants et la gestion des privilèges.
* Documenter la décision de ne pas payer la rançon et les mesures de protection des personnes concernées.
* Communiquer de manière transparente auprès des clients, des franchisés et des autorités.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP du groupe Takeover dans les journaux historiques (90 jours minimum).
* Chasser les mécanismes de persistance : tâches planifiées, services, clés Run, comptes créés.
* Rechercher des indicateurs d'exfiltration (archives volumineuses, outils de transfert type rclone, accès cloud).
* Vérifier l'absence de mouvement latéral via SMB/RDP/WinRM et de réutilisation de credentials.
* Alimenter le renseignement interne avec les IOC du groupe et surveiller les futures publications.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Data Encrypted for Impact |
| **T1657** | Financial Theft |
| **T1567** | Exfiltration Over Web Service |

---

### Sources

* [https://www.ransomlook.io//group/takeover](https://www.ransomlook.io//group/takeover)


---

<div id="bakazac-by-bavacai"></div>

## bakazac By bavacai

### Résumé

Le groupe Bavacai revendique la victime « bakazac » sur son site de fuite ; la page du groupe est indiquée « 1/1 up », c'est-à-dire active. La source ne précise ni le secteur d'activité, ni le volume de données, ni le vecteur d'intrusion, ni le montant d'une éventuelle rançon.

---

### Analyse opérationnelle

L'identifiant « bakazac » est ambigu et ne permet pas, en l'état, d'attribuer la revendication à une entité précise : la première action consiste à confirmer l'identité de la victime (nom de domaine, entité juridique, filiale) avant d'engager des mesures coûteuses. Le groupe Bavacai étant peu documenté, la valeur opérationnelle de cette entrée réside surtout dans la détection précoce : surveillance des accès distants, des comptes de service et des sauvegardes, et recherche d'indicateurs d'exfiltration. Une page active (« up ») suggère que le groupe exploite son infrastructure et pourrait publier des échantillons de données à court terme.

---

### Implications stratégiques

Les groupes émergents ou de faible notoriété constituent un angle mort de la veille : ils ciblent souvent des organisations peu médiatisées, avec des moyens de sécurité limités, et monétisent rapidement les données. Pour les organisations, l'enjeu est de ne pas calibrer la réponse sur la notoriété de l'attaquant mais sur la criticité des actifs exposés. Cette revendication illustre la fragmentation persistante de l'écosystème rançongiciel, où de nouveaux affiliés réutilisent des outils et des modes opératoires éprouvés.

---

### Recommandations

* Confirmer l'identité exacte de l'entité désignée par « bakazac » avant toute action de réponse.
* Vérifier l'absence d'accès distants non autorisés et l'activation du MFA sur les comptes à privilèges.
* Contrôler l'intégrité et l'isolement des sauvegardes, et réaliser un test de restauration.
* Surveiller l'apparition d'échantillons de données sur le site de fuite et les canaux du groupe.
* Enrichir la veille CTI avec les IOC publiés par Bavacai et les groupes affiliés.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Tenir à jour l'inventaire des actifs exposés et des données sensibles par entité juridique.
* Vérifier la couverture EDR/SIEM et l'horodatage centralisé des journaux (rétention ≥ 90 jours).
* Tester les sauvegardes hors ligne/immuables et documenter les procédures de restauration.
* Préparer les contacts de crise (direction, DPO, CNIL, assureur cyber, CSIRT).

#### Phase 2 — Détection et analyse

* Surveiller les sites de fuite et agrégateurs (RansomLook) pour toute mention de l'organisation ou de ses entités liées.
* Corréler les alertes EDR : chiffrement massif, suppression des clichés instantanés, désactivation des services de sauvegarde.
* Détecter les accès distants anormaux (VPN/RDP), créations de comptes et élévations de privilèges.
* Surveiller les transferts sortants volumineux et les accès inhabituels aux partages de fichiers.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes suspects et révoquer sessions, jetons et clés d'accès.
* Désactiver les comptes compromis et faire tourner les secrets associés.
* Bloquer les IOC confirmés aux frontières réseau et restreindre temporairement les accès distants.
* Préserver les preuves (journaux, images disque, mémoire) avant remédiation.
* Activer la cellule de crise et évaluer les obligations de notification (CNIL sous 72 h si données personnelles).

#### Phase 4 — Activités post-incident

* Restaurer depuis des sauvegardes saines et valider l'intégrité des systèmes avant remise en production.
* Conduire un retour d'expérience et mettre à jour la matrice de risques et les procédures.
* Renforcer le MFA, la segmentation réseau et la gestion des privilèges.
* Documenter la décision relative à une éventuelle rançon et les mesures de protection des personnes concernées.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP du groupe Bavacai dans les journaux historiques.
* Chasser les mécanismes de persistance (tâches planifiées, services, clés Run, comptes créés).
* Rechercher des indicateurs d'exfiltration (archives volumineuses, outils de transfert, accès cloud).
* Vérifier l'absence de mouvement latéral et de réutilisation de credentials.
* Enrichir le renseignement interne avec les IOC publiés par le groupe.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Data Encrypted for Impact |
| **T1657** | Financial Theft |

---

### Sources

* [https://www.ransomlook.io//group/bavacai](https://www.ransomlook.io//group/bavacai)


---

<div id="bain-capital-par-emperador"></div>

## Bain Capital par emperador

### Résumé

Le groupe Emperador revendique Bain Capital comme victime sur son site de fuite ; la page du groupe est indiquée « 2/2 up », c'est-à-dire active. La source ne précise ni le mode d'intrusion, ni la nature des données concernées, ni le montant d'une éventuelle rançon.

---

### Analyse opérationnelle

Une société de capital-investissement constitue une cible à très forte valeur : elle concentre des données de due diligence, des informations financières non publiques sur ses participations et des données personnelles de dirigeants et d'investisseurs. Une compromission peut donc se propager aux sociétés du portefeuille par les canaux de partage documentaire et les data rooms. Les équipes doivent vérifier en priorité les accès aux espaces collaboratifs, les délégations OAuth, les comptes de service et l'intégrité des sauvegardes, puis lancer une chasse sur l'exfiltration préalable. La mention « 2/2 up » indique une infrastructure de fuite opérationnelle, avec un risque de publication à court terme.

---

### Implications stratégiques

Le ciblage d'un acteur du capital-investissement crée un risque systémique : les données dérobées peuvent concerner des dizaines de participations et déclencher une cascade d'obligations réglementaires et contractuelles. Les enjeux dépassent la seule continuité d'activité : secret des affaires, conformité RGPD et réglementation financière, confiance des investisseurs et réputation sur le marché des levées de fonds. Cette revendication confirme la tendance des attaquants à viser les détenteurs d'information financière concentrée plutôt que leurs participations individuelles.

---

### Recommandations

* Confirmer l'authenticité de la revendication et identifier précisément les données et entités potentiellement exposées.
* Auditer les accès aux data rooms et espaces de partage, et révoquer les délégations et comptes obsolètes.
* Imposer le MFA et une authentification renforcée sur les plateformes d'investissement et de reporting.
* Évaluer l'exposition des sociétés du portefeuille via les canaux de partage documentaire et les informer.
* Préparer un dispositif de notification RGPD et une communication vers les investisseurs et régulateurs.
* Surveiller les publications du groupe Emperador et les places de marché pour détecter la mise en vente de données.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les données sensibles de due diligence, les données de portefeuille et les informations personnelles des dirigeants.
* Appliquer le MFA sur tous les accès distants, messageries et plateformes de partage de documents.
* Tester les sauvegardes immuables et les plans de continuité des équipes d'investissement.
* Préparer les contacts de crise (direction, juridique, DPO, régulateurs, assureur cyber, CSIRT).

#### Phase 2 — Détection et analyse

* Surveiller les sites de fuite et agrégateurs pour toute mention de la société ou de ses participations.
* Détecter les accès anormaux aux espaces de partage de documents et aux data rooms.
* Corréler les alertes EDR : chiffrement massif, suppression des clichés instantanés, arrêt des services de sauvegarde.
* Surveiller les transferts sortants volumineux et les connexions inhabituelles depuis des localisations à risque.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes compromis et révoquer sessions, jetons et délégations OAuth.
* Désactiver les comptes compromis et faire tourner les secrets (clés API, comptes de service, accès data room).
* Bloquer les IOC confirmés et restreindre temporairement les accès distants.
* Préserver les preuves avant remédiation et documenter la chronologie.
* Activer la cellule de crise et évaluer les obligations de notification (RGPD, régulateurs financiers, autorités).

#### Phase 4 — Activités post-incident

* Restaurer depuis des sauvegardes saines et valider l'intégrité des données de portefeuille.
* Conduire un retour d'expérience et renforcer les contrôles sur les data rooms et les tiers.
* Renforcer la segmentation, le MFA et la gestion des privilèges sur les systèmes financiers.
* Documenter la décision relative à une éventuelle rançon et les mesures de protection des personnes concernées.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP du groupe Emperador dans les journaux historiques (90 jours minimum).
* Chasser les mécanismes de persistance et les comptes créés hors procédure.
* Rechercher des indicateurs d'exfiltration (archives volumineuses, outils de transfert, accès cloud).
* Vérifier l'absence de mouvement latéral vers les systèmes de portefeuille et de reporting financier.
* Enrichir le renseignement interne avec les IOC du groupe et surveiller les futures publications.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Data Encrypted for Impact |
| **T1657** | Financial Theft |
| **T1567** | Exfiltration Over Web Service |

---

### Sources

* [https://www.ransomlook.io//group/emperador](https://www.ransomlook.io//group/emperador)


---

<div id="gesbac-cyberattack-and-data-leak-affecting-french-local-authorities-dieppe-maritime-interco-normandie-sud-eure-le-mans-multimedia-libraries"></div>

## GESBAC cyberattack and data leak affecting French local authorities (Dieppe-Maritime, Interco Normandie Sud Eure, Le Mans multimedia libraries)

### Résumé

Plusieurs collectivités françaises ont publié des alertes après une cyberattaque survenue chez leur prestataire informatique commun GESBAC : Dieppe-Maritime, Interco Normandie Sud Eure et les médiathèques du Mans. Une alerte distincte fait état d'une fuite de données touchant 49 collectivités locales via GESBAC. Les collectivités concernées invitent leurs usagers à la vigilance ; les sources ne précisent ni le vecteur d'intrusion, ni le volume exact des données exposées.

---

### Analyse opérationnelle

Il s'agit d'un incident de compromission d'un prestataire tiers (supply chain) : un seul opérateur mutualisé expose simultanément des dizaines de collectivités. Les données potentiellement concernées sont celles confiées au prestataire (état civil, inscriptions scolaires et périscolaires, abonnés des médiathèques, coordonnées, éventuelles données de paiement). Les équipes IT des collectivités doivent considérer ces données comme exposées, recenser les traitements hébergés chez GESBAC, révoquer les accès et comptes partagés, activer le MFA, vérifier l'intégrité des sauvegardes et exiger un rapport d'incident écrit. La compromission de sites (médiathèques du Mans) impose également une recherche de webshells et une vérification d'intégrité des publications web.

---

### Implications stratégiques

La mutualisation informatique des collectivités concentre le risque : un prestataire unique peut exposer plusieurs dizaines de communes et des dizaines de milliers d'administrés. Les enjeux sont réglementaires (notification CNIL sous 72 h, information des personnes, responsabilité du responsable de traitement), politiques (confiance citoyenne, continuité des services publics de proximité) et structurels (dépendance à des opérateurs de petite taille aux moyens de sécurité limités). Cette affaire confirme la tendance des attaquants à cibler les prestataires plutôt que les collectivités elles-mêmes, et plaide pour une exigence renforcée de sécurité dans les marchés publics numériques.

---

### Recommandations

* Recenser immédiatement les données et traitements hébergés chez GESBAC et qualifier le risque pour chaque collectivité.
* Révoquer les comptes et accès partagés avec le prestataire, imposer le MFA et réinitialiser les secrets.
* Exiger du prestataire un rapport d'incident détaillé (cause racine, périmètre, mesures correctives) et un point de situation régulier.
* Notifier la CNIL sous 72 h si des données personnelles sont concernées et préparer l'information des usagers.
* Vérifier l'intégrité des sites et portails web (recherche de webshells, contrôle des fichiers modifiés).
* Intégrer des clauses de sécurité, d'audit et de notification d'incident dans les contrats de sous-traitance et les marchés publics.
* Surveiller le dark web et les places de marché pour détecter la mise en vente de données des collectivités concernées.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser précisément les données hébergées ou traitées par le prestataire tiers (état civil, inscriptions scolaires et périscolaires, abonnés médiathèques, coordonnées, données de paiement).
* Formaliser les clauses de sécurité et de notification d'incident dans les contrats de sous-traitance (RGPD art. 28).
* Vérifier l'existence d'un plan de continuité pour les services rendus par le prestataire (portails usagers, messagerie, applications métier).
* Préparer les contacts de crise : direction générale, DPO, CNIL, ANSSI/CSIRT régional, assureur cyber, prestataire.
* Former les agents à la reconnaissance du phishing et au signalement des anomalies sur les portails usagers.

#### Phase 2 — Détection et analyse

* Surveiller les alertes publiées par le prestataire et les communications officielles des collectivités concernées.
* Détecter les modifications non autorisées des sites et portails (défiguration, contenus injectés, redirections).
* Surveiller les connexions anormales aux applications métier et les exports massifs de données d'usagers.
* Corréler les journaux du prestataire et ceux de la collectivité (accès VPN, comptes de service, partages).
* Surveiller le dark web et les places de marché pour détecter la mise en vente de données de collectivités.

#### Phase 3 — Confinement, éradication et récupération

* Suspendre ou restreindre les accès accordés au prestataire et révoquer les comptes et clés partagés.
* Réinitialiser les mots de passe des agents et des comptes d'administration, activer le MFA.
* Isoler les systèmes impactés et bloquer les indicateurs confirmés aux frontières réseau.
* Préserver les preuves (journaux du prestataire, captures, chronologie) et exiger un rapport d'incident écrit.
* Activer la cellule de crise et notifier la CNIL sous 72 h si des données personnelles sont concernées, puis informer les usagers.

#### Phase 4 — Activités post-incident

* Obtenir du prestataire un rapport d'incident détaillé (cause racine, périmètre des données, mesures correctives).
* Informer individuellement les usagers concernés et mettre en place un dispositif de réponse aux questions.
* Réévaluer la relation contractuelle : audit de sécurité, clauses de notification, localisation et chiffrement des données.
* Renforcer la segmentation, la journalisation et la supervision des accès tiers.
* Mettre à jour le registre des traitements, l'analyse d'impact et le plan de continuité.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux du prestataire et de la collectivité les accès inhabituels et les exports massifs.
* Chasser les comptes créés ou modifiés hors procédure et les élévations de privilèges.
* Rechercher des indicateurs de compromission web (webshells, fichiers modifiés, tâches planifiées).
* Vérifier l'absence de réutilisation des identifiants d'usagers sur d'autres services.
* Surveiller en continu les publications de données et les revendications liées au prestataire.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1530** | Data from Information Repositories |
| **T1567** | Exfiltration Over Web Service |
| **T1078** | Valid Accounts |

---

### Sources

* [https://frenchbreaches.com/en/alertes/dieppe-maritime-cyberattack-gesbac-mxs6b615ve99vt988je](https://frenchbreaches.com/en/alertes/dieppe-maritime-cyberattack-gesbac-mxs6b615ve99vt988je)
* [https://frenchbreaches.com/en/alertes/interco-normandie-sud-eure-cyberattack-gesbac-mxs64l1zsuba6or85t](https://frenchbreaches.com/en/alertes/interco-normandie-sud-eure-cyberattack-gesbac-mxs64l1zsuba6or85t)
* [https://frenchbreaches.com/en/alertes/gesbac-cyberattack-data-leak-49-local-authorities-mxs5uf7bxnsbaxvtps](https://frenchbreaches.com/en/alertes/gesbac-cyberattack-data-leak-49-local-authorities-mxs5uf7bxnsbaxvtps)
* [https://frenchbreaches.com/en/alertes/le-mans-multimedia-libraries-cyberattack-website-hacked-mxs5rrekx7yqjnvzka](https://frenchbreaches.com/en/alertes/le-mans-multimedia-libraries-cyberattack-website-hacked-mxs5rrekx7yqjnvzka)


---

<div id="possible-phishing-on-hxxpsdesktop-ledgrecdnwixstudiocomweb-en-analysis-at-httpsurldnaioscan6b23905c3b77500002b95e37-cybersecurity-phishing-infosec-urldna-scam-infosec"></div>

## Possible Phishing 🎣  on: ⚠️hxxps[:]//desktop-ledgrecdn[.]wixstudio[.]com/web-en  🧬 Analysis at: https://urldna.io/scan/6b23905c3b77500002b95e37 #cybersecurity #phishing #infosec #urldna #scam #infosec

### Résumé

Le service URLDNA a publié le rapport d'analyse d'une URL suspecte, hxxps[:]//desktop-ledgrecdn[.]wixstudio[.]com/web-en, signalée comme une possible page de phishing. L'URL est hébergée sur un sous-domaine de la plateforme Wix Studio (wixstudio[.]com), avec le chemin /web-en. Le contenu détaillé du rapport de scan n'est pas fourni dans la source au-delà du titre et du lien vers la page d'analyse.

---

### Analyse opérationnelle

L'abus de plateformes d'hébergement légitimes (Wix Studio) est un vecteur courant : le domaine parent bénéficie d'une réputation neutre voire favorable, ce qui contourne les filtrages naïfs basés sur la réputation de domaine. Les équipes SOC doivent détecter les requêtes vers des sous-domaines wixstudio[.]com non répertoriés, en particulier avec des chemins génériques de type /web-en, /login ou /verify. La priorité est la collecte des journaux proxy/DNS, le blocage de l'URL exacte et du sous-domaine, la purge des messages et la réinitialisation des identifiants pour tout utilisateur ayant soumis des données. Une analyse du rapport URLDNA (capture, redirections, formulaire) permet d'extraire des indicateurs complémentaires (hash de page, domaines de collecte).

---

### Implications stratégiques

La généralisation de l'abus de services SaaS d'hébergement web déplace le risque du domaine malveillant vers le contenu hébergé, ce qui fragilise les modèles de blocage par réputation et impose une détection comportementale et contextuelle. Pour les organisations, cela implique de repenser les politiques de filtrage web (inspection TLS, catégorisation dynamique) et de renforcer la sensibilisation des utilisateurs, car ces pages sont souvent indissociables visuellement de services légitimes.

---

### Recommandations

* Bloquer hxxps[:]//desktop-ledgrecdn[.]wixstudio[.]com/web-en et le sous-domaine associé au niveau proxy, DNS et messagerie.
* Rechercher dans les journaux proxy/DNS les accès à ce sous-domaine et aux chemins génériques sur *.wixstudio[.]com.
* Réinitialiser les identifiants et révoquer les sessions des utilisateurs ayant soumis des données sur la page.
* Ajouter une règle de détection sur les soumissions de formulaires vers des domaines d'hébergement grand public non validés.
* Sensibiliser les utilisateurs au signalement des liens suspects et vérifier les domaines avant saisie d'identifiants.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Vérifier que les passerelles web et le DNS filtrant bloquent ou signalent les domaines de type *.wixstudio[.]com non validés par l'entreprise.
* Maintenir une liste blanche/revue des plateformes d'hébergement légitimes (Wix, Netlify, Vercel, Cloudflare Pages) pour détecter les abus.
* S'assurer que la journalisation proxy/DNS (FQDN, URI, code de réponse) est active et conservée au moins 90 jours.
* Former les utilisateurs au signalement des liens suspects via le bouton de phishing reporting.

#### Phase 2 — Détection et analyse

* Rechercher dans les journaux proxy/DNS les requêtes vers desktop-ledgrecdn[.]wixstudio[.]com et le chemin /web-en.
* Analyser les soumissions utilisateur (mail gateway, phishing report) contenant des URL wixstudio[.]com avec des chemins génériques (web-en, login, verify).
* Corréler avec les données de threat intelligence URL (URLDNA, VirusTotal) et surveiller les nouveaux sous-domaines de la même campagne.
* Détecter les soumissions de formulaires contenant des identifiants vers des domaines d'hébergement grand public.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer le domaine et l'URL au niveau du proxy, du DNS et de la passerelle de messagerie.
* Isoler les postes ayant soumis des identifiants sur la page suspecte et réinitialiser les mots de passe concernés.
* Révoquer les sessions actives et vérifier les connexions MFA anormales pour les comptes exposés.
* Supprimer les messages contenant l'URL des boîtes de réception (purge de messages).

#### Phase 4 — Activités post-incident

* Documenter l'incident, les comptes impactés et les actions de remédiation dans le registre des incidents.
* Mettre à jour les règles de détection et la liste de blocage avec les nouveaux indicateurs de la campagne.
* Évaluer l'efficacité du filtrage des plateformes d'hébergement abusées et ajuster les politiques.
* Communiquer aux utilisateurs concernés les recommandations de vigilance et de réinitialisation.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher rétrospectivement sur 30 jours toute résolution DNS vers *.wixstudio[.]com corrélée à des clics utilisateurs.
* Chasser les motifs d'URI récurrents (/web-en, /login, /verify) sur les domaines d'hébergement légitime.
* Identifier les comptes ayant eu une authentification réussie depuis une géolocalisation inhabituelle après un clic sur lien.
* Rechercher d'autres sous-domaines de la même campagne via les données de scan URL et les certificats TLS.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| URL | `hxxps[:]//desktop-ledgrecdn[.]wixstudio[.]com/web-en` | Medium |
| DOMAIN | `desktop-ledgrecdn[.]wixstudio[.]com` | Medium |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566.002** | Phishing: Spearphishing Link — envoi de liens vers une page hébergée sur un service d'hébergement web légitime |
| **T1583.006** | Acquire Infrastructure: Web Services — utilisation de Wix Studio comme infrastructure d'hébergement abusive |

---

### Sources

* [https://urldna.io/scan/6b23905c3b77500002b95e37](https://urldna.io/scan/6b23905c3b77500002b95e37)
* [https://infosec.exchange/@urldna/117804251383795401](https://infosec.exchange/@urldna/117804251383795401)


---

<div id="la-suisse-a-inculpe-deux-ressortissants-russes-dans-le-cadre-de-lenquete-sur-le-rancongiciel-8base-ils-ont-admis-leurs-crimes"></div>

## La Suisse a inculpé deux ressortissants russes dans le cadre de l'enquête sur le rançongiciel 8Base ; ils ont admis leurs crimes

### Résumé

Selon DataBreaches.net, la Suisse a inculpé deux ressortissants russes dans le cadre d'une enquête portant sur le groupe de rançongiciel 8Base. Les deux individus auraient admis les faits qui leur sont reprochés. L'article ne fournit pas de détail sur les chefs d'accusation exacts, les dates d'arrestation ni le périmètre des victimes.

---

### Analyse opérationnelle

L'action judiciaire contre des membres de 8Base ne réduit pas nécessairement la capacité opérationnelle du groupe, qui fonctionne sur un modèle de type rançongiciel-as-a-service avec double extorsion. Les équipes SOC doivent maintenir une vigilance élevée sur les vecteurs d'accès initiaux typiques (accès RDP/VPN exposés, identifiants faibles, vulnérabilités non corrigées) et sur les phases de pré-chiffrement (suppression de sauvegardes, mouvements latéraux, exfiltration). La connaissance de l'attribution à des acteurs basés en Russie oriente la chasse vers les infrastructures et les modes opératoires déjà documentés pour 8Base, sans pour autant permettre de baisser la garde.

---

### Implications stratégiques

Cette inculpation illustre la pression croissante exercée par les autorités européennes sur les écosystèmes de rançongiciels, y compris via des poursuites contre des ressortissants étrangers. Pour les organisations, elle rappelle que la coopération judiciaire internationale progresse mais que la dissuasion reste partielle : la résilience opérationnelle (sauvegardes, segmentation, détection) demeure la principale ligne de défense. Les assureurs et les régulateurs suivent ces développements pour évaluer les exigences de notification et les politiques de paiement.

---

### Recommandations

* Vérifier l'exposition des services RDP/VPN et imposer la MFA sur tous les accès distants.
* Contrôler l'intégrité et l'immuabilité des sauvegardes, et tester les restaurations.
* Surveiller les revendications de 8Base sur les sites de fuite et les canaux de discussion.
* Mettre à jour les règles de détection EDR sur les comportements de chiffrement massif et de suppression de clichés.
* Documenter les procédures de notification en cas de fuite de données, en lien avec les autorités compétentes.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir des sauvegardes hors ligne, immuables et testées, avec procédure de restauration documentée.
* Segmenter le réseau et appliquer le principe du moindre privilège sur les comptes d'administration.
* Déployer une protection EDR avec détection des comportements de chiffrement massif et des suppressions de clichés instantanés.
* Préparer un plan de crise incluant la communication, les obligations légales de notification et le contact des autorités.

#### Phase 2 — Détection et analyse

* Surveiller les indicateurs de pré-chiffrement : suppression des sauvegardes locales, désactivation des journaux, mouvements latéraux SMB/RDP.
* Détecter les notes de rançon et les extensions de fichiers anormales sur les partages réseau.
* Surveiller les accès volumineux et les exfiltrations (transferts sortants inhabituels, outils de partage cloud).
* Corréler avec les renseignements sur 8Base : revendications sur les sites de fuite, mentions de la victime dans les canaux de discussion.

#### Phase 3 — Confinement, éradication et récupération

* Isoler immédiatement les hôtes compromis du réseau et désactiver les comptes impliqués.
* Bloquer les indicateurs connus (IP, domaines, hashes) au niveau pare-feu, proxy et EDR.
* Préserver les preuves (images mémoire, journaux) avant toute remédiation.
* Ne pas payer la rançon ; activer la cellule de crise et notifier les autorités compétentes.

#### Phase 4 — Activités post-incident

* Restaurer les systèmes à partir de sauvegardes saines après vérification d'intégrité.
* Réaliser une analyse post-incident (vecteur initial, durée de présence, données exfiltrées).
* Renforcer les contrôles d'accès, la MFA sur les accès distants et la surveillance des comptes à privilèges.
* Mettre à jour le plan de réponse et les procédures de notification réglementaire.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP de 8Base : accès RDP/VPN exposés, exploitation de vulnérabilités non corrigées, usage d'outils de transfert de fichiers.
* Chasser les créations de comptes non autorisés et les élévations de privilèges récentes.
* Analyser les journaux d'authentification pour détecter des connexions depuis des plages géographiques inhabituelles.
* Rechercher des artefacts de chiffrement ou de préparation (scripts, binaires signés détournés) sur les partages et serveurs.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Data Encrypted for Impact — chiffrement des données des victimes par le rançongiciel 8Base |
| **T1657** | Financial Theft — extorsion financière via la double extorsion (chiffrement + fuite de données) |

---

### Sources

* [https://databreaches.net/2026/12/17/switzerland-indicted-two-russian-nationals-in-8base-ransomware-investigation-they-admitted-to-crimes/](https://databreaches.net/2026/12/17/switzerland-indicted-two-russian-nationals-in-8base-ransomware-investigation-they-admitted-to-crimes/)


---

<div id="le-gouvernement-de-lalberta-touche-par-une-cyberattaque-des-donnees-personnelles-consultees-ministre"></div>

## Le gouvernement de l'Alberta touché par une cyberattaque, des données personnelles consultées : ministre

### Résumé

Le ministre de la Technologie et de l'Innovation de l'Alberta, Nate Glubish, a annoncé sur X que le gouvernement provincial enquête sur une cyberattaque ayant touché ses systèmes de technologies de l'information. Le ministre a indiqué que le périmètre et l'impact complet de l'incident étaient en cours d'évaluation et que des informations personnelles d'Albertains avaient été consultées. Le gouvernement prévoit de contacter les personnes dont les données ont été compromises pour leur communiquer les prochaines étapes.

---

### Analyse opérationnelle

L'incident implique une compromission avérée de données personnelles dans un environnement gouvernemental, ce qui impose une réponse structurée : confinement des systèmes touchés, analyse forensique pour délimiter les données consultées, et notification des personnes concernées. Les équipes SOC doivent surveiller les accès anormaux aux bases de données et aux applications métier, les exfiltrations volumineuses et les connexions administratives inhabituelles. La priorité est de déterminer le vecteur initial, de révoquer les accès compromis et de renforcer la journalisation sur les systèmes contenant des données personnelles.

---

### Implications stratégiques

Les attaques contre les gouvernements provinciaux ciblent des données sensibles de citoyens et exposent les organisations publiques à des risques de réputation, de conformité (lois sur la protection des données personnelles) et de recours. Cet incident s'inscrit dans une tendance de fond de ciblage du secteur public, souvent moins doté en moyens de cybersécurité que le secteur privé. Les décideurs doivent considérer la résilience des services publics et la protection des données citoyennes comme des enjeux de gouvernance prioritaires.

---

### Recommandations

* Engager une analyse forensique pour identifier le vecteur initial et le périmètre exact des données consultées.
* Révoquer les accès compromis et imposer la MFA sur les comptes administratifs.
* Notifier les personnes concernées conformément aux obligations légales applicables.
* Renforcer la surveillance SIEM sur les accès aux bases de données contenant des données personnelles.
* Réaliser un exercice de crise et mettre à jour le plan de continuité du secteur public.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les systèmes TI gouvernementaux contenant des données personnelles et identifier les propriétaires de données.
* Mettre en place une journalisation centralisée (SIEM) couvrant les accès aux bases de données et aux applications métier.
* Préparer les procédures de notification aux personnes concernées et aux autorités de protection des données.
* Réaliser des exercices de crise incluant la communication publique et la coordination interministérielle.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases de données et aux répertoires contenant des données personnelles.
* Détecter les exfiltrations volumineuses et les transferts sortants inhabituels.
* Corréler les alertes EDR/SIEM avec les indicateurs d'intrusion connus et les revendications publiques.
* Mettre en place une veille sur les sites de fuite et les canaux de revendication.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes compromis et révoquer les accès suspects.
* Bloquer les indicateurs identifiés et renforcer la surveillance des accès distants.
* Préserver les preuves et engager une analyse forensique pour déterminer le périmètre des données consultées.
* Activer la cellule de crise et coordonner avec les autorités de protection des données.

#### Phase 4 — Activités post-incident

* Notifier les personnes dont les données personnelles ont été consultées, avec les mesures recommandées.
* Renforcer les contrôles d'accès, la MFA et la segmentation des systèmes gouvernementaux.
* Réaliser un retour d'expérience et mettre à jour les plans de continuité et de réponse.
* Évaluer les obligations réglementaires et les risques de recours.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les accès non autorisés aux bases de données et aux applications métier sur les 90 derniers jours.
* Chasser les comptes créés ou modifiés récemment et les élévations de privilèges.
* Analyser les journaux VPN et d'authentification pour détecter des connexions inhabituelles.
* Rechercher des artefacts de persistance sur les serveurs et postes administratifs.

---

### Sources

* [https://databreaches.net/2026/12/17/alberta-government-hit-by-cyberattack-personal-data-accessed-minister/](https://databreaches.net/2026/12/17/alberta-government-hit-by-cyberattack-personal-data-accessed-minister/)


---

<div id="oh-la-ville-de-moraine-enquete-sur-une-cyberattaque-revendiquee"></div>

## OH : la ville de Moraine enquête sur une cyberattaque revendiquée

### Résumé

La ville de Moraine, dans l'Ohio, enquête sur une cyberattaque revendiquée, selon DataBreaches.net. Lors de la collecte, la page de l'article était inaccessible (protection Cloudflare), de sorte qu'aucun détail sur le périmètre, le vecteur ou l'auteur de l'attaque n'était disponible dans la source.

---

### Analyse opérationnelle

En l'absence de détails techniques, la priorité pour les équipes de défense est de vérifier la réalité et l'ampleur de la revendication via les canaux officiels de la collectivité et la surveillance des sites de fuite. Il convient de contrôler l'exposition des services municipaux sur Internet, de revoir les journaux d'authentification et d'accès distants, et de préparer une procédure de confinement en cas de confirmation. La communication publique doit rester factuelle et coordonnée avec l'enquête.

---

### Implications stratégiques

Les collectivités locales sont des cibles récurrentes en raison de leurs ressources limitées et de la sensibilité des données citoyennes. La multiplication des revendications, parfois non confirmées, crée un risque de désinformation et de pression réputationnelle. Les décideurs publics doivent anticiper ces scénarios par des plans de continuité et une capacité de vérification rapide des allégations.

---

### Recommandations

* Vérifier la revendication auprès des canaux officiels et surveiller les sites de fuite.
* Contrôler l'exposition Internet des services municipaux et fermer les ports inutiles.
* Analyser les journaux d'authentification et d'accès distants sur les 30 derniers jours.
* Préparer un plan de communication factuel en cas de confirmation de l'incident.
* Renforcer la MFA et la segmentation des systèmes critiques.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les systèmes critiques de la collectivité et mettre en place une journalisation centralisée.
* Préparer un plan de continuité pour les services aux citoyens en cas d'indisponibilité.
* Définir une procédure de vérification des revendications d'attaques et de communication publique.
* Former les agents à la détection des tentatives de phishing et d'accès distants.

#### Phase 2 — Détection et analyse

* Surveiller les revendications publiques sur les sites de fuite et les canaux de discussion.
* Détecter les accès anormaux aux systèmes municipaux et les tentatives d'authentification échouées.
* Corréler les alertes avec les indicateurs d'intrusion connus et les campagnes en cours.
* Vérifier l'intégrité des services exposés sur Internet.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes potentiellement compromis et révoquer les accès suspects.
* Bloquer les indicateurs identifiés et renforcer la surveillance des accès distants.
* Préserver les preuves et engager une analyse forensique si la compromission est confirmée.
* Communiquer de manière factuelle sur l'état de l'investigation.

#### Phase 4 — Activités post-incident

* Documenter l'incident et les actions de remédiation.
* Renforcer les contrôles d'accès et la segmentation des systèmes municipaux.
* Mettre à jour le plan de réponse et les procédures de notification.
* Évaluer les obligations de notification envers les citoyens et les autorités.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les accès non autorisés et les mouvements latéraux sur les systèmes municipaux.
* Chasser les comptes créés ou modifiés récemment et les élévations de privilèges.
* Analyser les journaux VPN et d'authentification pour détecter des connexions inhabituelles.
* Rechercher des artefacts de persistance sur les serveurs exposés.

---

### Sources

* [https://databreaches.net/2026/12/17/oh-city-of-moraine-investigating-claimed-cyberattack/](https://databreaches.net/2026/12/17/oh-city-of-moraine-investigating-claimed-cyberattack/)


---

<div id="le-departement-detat-americain-met-ses-systemes-hors-ligne-apres-un-incident-de-securite-potentiel"></div>

## Le département d'État américain met ses systèmes hors ligne après un incident de sécurité potentiel

### Résumé

Selon un résumé relayé par Hacker News Digest, Reuters rapporte que le département d'État américain a mis hors ligne certains de ses systèmes après un incident de sécurité potentiel. Le corps de l'article n'était pas accessible lors de la collecte ; le périmètre, la cause et l'attribution de l'incident restent donc inconnus. Le fil de discussion associé évoque principalement des mesures d'isolation de systèmes personnels et l'usage de VPN (WireGuard, Tailscale) plutôt que l'incident gouvernemental lui-même.

---

### Analyse opérationnelle

La mise hors ligne de systèmes gouvernementaux est une mesure de confinement radicale qui suggère une compromission potentielle ou une menace imminente. Les équipes de défense doivent surveiller les annonces officielles, vérifier l'exposition des services publics et renforcer la surveillance des accès distants. En l'absence de détails techniques, la priorité est la collecte d'indicateurs via les canaux officiels et la préparation de procédures de confinement et de continuité.

---

### Implications stratégiques

Un incident touchant le département d'État américain aurait des implications de sécurité nationale et diplomatique majeures, ainsi qu'un impact sur la confiance dans les infrastructures gouvernementales. Cet événement s'inscrit dans un contexte de ciblage accru des entités gouvernementales et de tension géopolitique. Les décideurs doivent considérer la résilience des systèmes critiques et la coordination interagences comme des priorités stratégiques.

---

### Recommandations

* Surveiller les annonces officielles et les mises à jour des autorités américaines.
* Vérifier l'exposition Internet des services critiques et appliquer le principe du moindre privilège.
* Renforcer la surveillance des accès distants et imposer la MFA.
* Préparer des procédures de mise hors ligne d'urgence et de continuité des services.
* Coordonner avec les CERT nationaux et les partenaires sectoriels.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les systèmes critiques et les procédures de mise hors ligne d'urgence.
* Maintenir une journalisation centralisée et une segmentation des réseaux gouvernementaux.
* Préparer des plans de continuité pour les services diplomatiques essentiels.
* Définir une chaîne de commandement pour les incidents de sécurité nationale.

#### Phase 2 — Détection et analyse

* Surveiller les anomalies d'accès aux systèmes gouvernementaux et les exfiltrations potentielles.
* Corréler les alertes EDR/SIEM avec les renseignements sur les campagnes en cours.
* Détecter les accès distants inhabituels et les tentatives d'authentification échouées.
* Surveiller les communications officielles et les annonces de mise hors ligne.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes concernés et révoquer les accès suspects.
* Bloquer les indicateurs identifiés et renforcer la surveillance des accès distants.
* Préserver les preuves et engager une analyse forensique.
* Coordonner avec les autorités nationales de cybersécurité.

#### Phase 4 — Activités post-incident

* Documenter l'incident et les actions de remédiation.
* Renforcer les contrôles d'accès, la MFA et la segmentation.
* Mettre à jour les plans de continuité et de réponse.
* Évaluer les impacts sur les services diplomatiques et la communication publique.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les accès non autorisés et les mouvements latéraux sur les systèmes gouvernementaux.
* Chasser les comptes créés ou modifiés récemment et les élévations de privilèges.
* Analyser les journaux VPN et d'authentification pour détecter des connexions inhabituelles.
* Rechercher des artefacts de persistance sur les serveurs et postes administratifs.

---

### Sources

* [https://welley.social/g/hndigest/@best/posts/pt_01ma321mh8en0rehsewfqyhav8](https://welley.social/g/hndigest/@best/posts/pt_01ma321mh8en0rehsewfqyhav8)


---

<div id="les-sharp-boys-du-kenya-ces-escrocs-en-ligne-qui-etendent-leur-toile-jusquaux-etats-unis"></div>

## Les « sharp boys » du Kenya, ces escrocs en ligne qui étendent leur toile jusqu’aux Etats-Unis

### Résumé

Le Monde consacre un article aux « sharp boys » du Kenya, des escrocs en ligne qui étendent leurs activités frauduleuses jusqu'aux États-Unis. Le contenu détaillé de l'article n'était pas accessible lors de la collecte (page de vérification navigateur), de sorte que les modes opératoires précis, les montants et les victimes ne sont pas documentés dans la source.

---

### Analyse opérationnelle

Les réseaux criminels kényans de fraude en ligne opèrent principalement par ingénierie sociale : fausses relations, fausses offres d'emploi, fraudes sentimentales et financières, souvent avec des comptes de mules. Les équipes de détection de fraude doivent surveiller les transactions inhabituelles, les demandes de paiement urgentes et les communications non sollicitées. La coopération avec les banques et les autorités est essentielle pour geler les fonds et identifier les comptes de mules.

---

### Implications stratégiques

L'expansion transnationale de ces réseaux illustre la professionnalisation de la cybercriminalité financière et la porosité des frontières numériques. Pour les institutions financières et les entreprises, cela impose des contrôles KYC renforcés, une surveillance transactionnelle continue et une coopération internationale. Le phénomène pèse également sur l'image des pays d'origine et sur les politiques de coopération judiciaire.

---

### Recommandations

* Renforcer les contrôles de détection de fraude sur les virements et les changements de coordonnées bancaires.
* Former les collaborateurs aux schémas d'ingénierie sociale et aux fausses offres d'emploi.
* Mettre en place des procédures de vérification des demandes de paiement urgentes.
* Coopérer avec les banques et les autorités pour geler les fonds et identifier les comptes de mules.
* Maintenir une veille sur les modes opératoires des réseaux criminels transnationaux.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Mettre en place des contrôles de détection de fraude sur les transactions et les virements.
* Former les collaborateurs aux schémas d'ingénierie sociale (fausses relations, fausses offres d'emploi, fraude sentimentale).
* Définir des procédures de vérification des demandes de paiement et de changement de coordonnées bancaires.
* Maintenir une veille sur les réseaux criminels et les modes opératoires de fraude en ligne.

#### Phase 2 — Détection et analyse

* Surveiller les transactions inhabituelles et les virements vers des comptes de mules financières.
* Détecter les communications frauduleuses (fausses offres, demandes urgentes de paiement).
* Corréler les signalements internes avec les indicateurs de fraude connus.
* Analyser les comptes et adresses IP associés aux tentatives de fraude.

#### Phase 3 — Confinement, éradication et récupération

* Geler les transactions suspectes et alerter les équipes de fraude et les banques partenaires.
* Bloquer les comptes et canaux de communication identifiés.
* Préserver les preuves et documenter les tentatives de fraude.
* Informer les victimes potentielles et les autorités compétentes.

#### Phase 4 — Activités post-incident

* Documenter l'incident et les pertes éventuelles.
* Renforcer les contrôles de vérification des paiements et des identités.
* Mettre à jour les règles de détection de fraude et les formations.
* Évaluer les obligations de déclaration aux autorités financières.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les transactions et communications liées aux schémas de fraude connus.
* Analyser les journaux de messagerie pour détecter des campagnes d'ingénierie sociale.
* Identifier les comptes de mules financières et les adresses IP associées.
* Surveiller les forums et canaux criminels pour détecter de nouvelles campagnes.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566** | Phishing — campagnes d'ingénierie sociale et de fraude en ligne |
| **T1657** | Financial Theft — fraude financière et escroquerie en ligne |

---

### Sources

* [https://www.lemonde.fr/afrique/article/2026/12/17/les-sharp-boys-du-kenya-ces-escrocs-en-ligne-qui-etendent-leur-toile-jusqu-aux-etats-unis_6822573_3212.html](https://www.lemonde.fr/afrique/article/2026/12/17/les-sharp-boys-du-kenya-ces-escrocs-en-ligne-qui-etendent-leur-toile-jusqu-aux-etats-unis_6822573_3212.html)


---

<div id="ardian-la-societe-de-gestion-victime-dune-cyberattaque-qualifiee-d-incident-majeur"></div>

## Ardian : la société de gestion victime d’une cyberattaque, qualifiée d’« incident majeur »

### Résumé

Selon Le Monde (17 décembre 2026), la société de gestion d'actifs Ardian a été victime d'une cyberattaque. L'événement a été qualifié d'« incident majeur ». Le détail des systèmes touchés, le vecteur d'intrusion, l'éventuelle exfiltration de données et les mesures prises ne sont pas précisés dans la source.

---

### Analyse opérationnelle

La qualification d'« incident majeur » par une société de gestion d'actifs implique un impact potentiel sur la continuité des opérations financières et sur la confidentialité des données confiées par les investisseurs et les contreparties. Pour un SOC, ce type d'événement impose une priorité maximale : identification rapide du périmètre (postes, serveurs de gestion, partages documentaires, messagerie), recherche d'exfiltration de données et vérification de l'intégrité des sauvegardes avant toute restauration. Les vecteurs les plus probables dans ce secteur restent l'hameçonnage ciblé, l'exploitation de services exposés (VPN, portails) et la compromission d'un prestataire tiers ; la détection doit donc couvrir les accès distants, les authentifications anormales et les mouvements latéraux vers les zones de données sensibles. En l'absence d'indicateurs publiés, la chasse doit s'appuyer sur les comportements et non sur des IOC.

---

### Implications stratégiques

Une cyberattaque qualifiée d'incident majeur chez un acteur de premier plan de la gestion d'actifs touche directement la confiance des investisseurs et des régulateurs. Le secteur financier est soumis à des exigences accrues de résilience opérationnelle (DORA en Europe, NIS2 pour les entités concernées), avec des obligations de notification et de continuité d'activité. L'événement rappelle que les sociétés de gestion, souvent dépendantes de prestataires et d'outils SaaS, constituent une cible de choix pour les acteurs cherchant un effet de levier financier ou réputationnel. Les conséquences décisionnelles attendues portent sur le renforcement de la gouvernance du risque cyber au niveau du conseil, l'audit des tiers critiques et la révision des plans de continuité et de communication de crise.

---

### Recommandations

* Activer immédiatement la cellule de crise et confirmer le périmètre technique de l'incident avant toute communication externe.
* Vérifier l'intégrité des sauvegardes hors ligne/immuables et préparer un plan de restauration priorisé par criticité métier.
* Renforcer la surveillance des accès distants et des comptes à privilèges, avec réauthentification MFA forcée.
* Recenser les données clients et investisseurs potentiellement exposées pour anticiper les obligations de notification.
* Auditer les accès et la posture de sécurité des prestataires tiers connectés aux systèmes de gestion.
* Préparer un dispositif de communication encadré vers clients, contreparties et régulateurs, en coordination avec le juridique.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Vérifier l'existence et l'actualité du plan de réponse à incident (PRI) pour les actifs critiques de la société de gestion (ERP, plateformes de gestion de portefeuille, messagerie, partages de fichiers).
* Cartographier les actifs exposés à Internet (portails investisseurs, VPN, passerelles MFA, services cloud) et confirmer les inventaires et propriétaires.
* Valider les canaux de crise hors bande (téléphonie, messagerie chiffrée, salle de crise physique) et la liste d'appel direction / RSSI / DPO / juridique / communication.
* Préparer les contacts réglementaires et externes : autorité de tutelle, CERT sectoriel, prestataires forensiques, assureur cyber, conseil juridique.
* Tester les sauvegardes hors ligne et immuables des données de gestion et des systèmes de reporting client.

#### Phase 2 — Détection et analyse

* Corréler les alertes EDR/SIEM sur les postes et serveurs : exécution inhabituelle de PowerShell, WMI, outils d'administration à distance, création de comptes ou d'élévation de privilèges.
* Surveiller les accès anormaux aux partages de fichiers et aux données clients/investisseurs (volumes de lecture/écriture, exfiltration, archivage massif).
* Analyser les journaux d'authentification : échecs répétés, connexions depuis des géographies inhabituelles, contournement MFA, utilisation de sessions valides détournées.
* Rechercher les signes de compromission de la chaîne d'approvisionnement (prestataires de gestion, éditeurs, cabinets tiers) et les accès distants sortants.
* Qualifier l'incident selon la grille de gravité interne et déclencher la qualification « incident majeur » si les seuils de continuité d'activité ou d'impact client sont atteints.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les hôtes et comptes compromis (isolation réseau via EDR, désactivation des sessions et réinitialisation des secrets).
* Révoquer les jetons d'accès, clés API et certificats potentiellement exposés ; imposer une réauthentification MFA globale.
* Bloquer les indicateurs identifiés (adresses IP, domaines, hachages) au niveau pare-feu, proxy et DNS.
* Segmenter les réseaux pour empêcher la propagation latérale entre environnements bureautiques, serveurs de gestion et zones de données clients.
* Activer le plan de continuité d'activité : bascule sur procédures dégradées, gel des opérations sensibles non essentielles, communication encadrée avec les clients et contreparties.

#### Phase 4 — Activités post-incident

* Réaliser une analyse forensique complète pour établir le vecteur initial, la chronologie, le périmètre des données et systèmes touchés.
* Évaluer les obligations de notification (autorité de tutelle, CNIL/DPO si données personnelles, clients, contreparties) et documenter les décisions.
* Restaurer les systèmes à partir de sauvegardes saines après validation d'intégrité, puis surveiller renforcé pendant la période de retour à la normale.
* Mettre à jour l'analyse de risque, les scénarios de crise et le registre des incidents ; tirer les enseignements (RETEX) avec les parties prenantes.
* Renforcer les contrôles identifiés comme défaillants (MFA, cloisonnement, gestion des privilèges, supervision des tiers) et planifier les investissements correctifs.

#### Phase 5 — Threat Hunting (proactif)

* Chasser les TTP d'accès initial et de mouvement latéral sur l'ensemble du parc : création de services, tâches planifiées, délégations Kerberos, accès aux bases de données de gestion.
* Rechercher des artefacts de persistance (comptes inactifs réactivés, clés SSH autorisées, web shells, extensions de messagerie malveillantes).
* Analyser rétrospectivement 90 jours de journaux proxy/DNS/VPN pour identifier des balises C2 ou des transferts de données anormaux.
* Contrôler l'intégrité des sauvegardes et des dépôts de code/scripts utilisés par les équipes de gestion et de reporting.
* Partager les indicateurs et TTP confirmés avec le CERT sectoriel et les pairs du secteur financier.

---

### Sources

* [https://www.lemonde.fr/pixels/article/2026/12/17/ardian-la-societe-de-gestion-victime-d-une-cyberattaque-qualifiee-d-incident-majeur_6822552_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/17/ardian-la-societe-de-gestion-victime-d-une-cyberattaque-qualifiee-d-incident-majeur_6822552_4408996.html)
