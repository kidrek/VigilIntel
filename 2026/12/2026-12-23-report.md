# Table des matières
* [Analyse Stratégique](#analyse-strategique)
* [Synthèses](#syntheses)
  * [Synthèse des acteurs malveillants](#synthese-des-acteurs-malveillants)
  * [Synthèse de l'actualité géopolitique](#synthese-geopolitique)
  * [Synthèse réglementaire et juridique](#synthese-reglementaire)
  * [Synthèse des violations de données](#synthese-des-violations-de-donnees)
  * [Synthèse des vulnérabilités critiques](#synthese-des-vulnerabilites-critiques)
* [Articles](#articles)
  * [Comment j'ai appris à une mouche à détecter les e-mails de vishing](#comment-jai-appris-a-une-mouche-a-detecter-les-e-mails-de-vishing)
  * [Miriam Minas Mercedes Benz Par les gentlemen](#miriam-minas-mercedes-benz-par-les-gentlemen)
  * [Irregular lève 200 M$ à une valorisation de 1,5 Md$ pour contrôler les agents IA](#irregular-leve-200-m-a-une-valorisation-de-15-md-pour-controler-les-agents-ia)
  * [IKEA Suisse (via Yotpo)](#ikea-suisse-via-yotpo)
  * [Isoskèle (La Poste Group)](#isoskele-la-poste-group)
  * [Socialter (via OPPER)](#socialter-via-opper)
  * [Incident cloud Ivanti ITSM : accès à l'application Entra via des secrets partagés](#incident-cloud-ivanti-itsm-acces-a-lapplication-entra-via-des-secrets-partages)
  * [USPS confirme une cyberattaque après que « The Cabal » a revendiqué un vol de données](#usps-confirme-une-cyberattaque-apres-que-the-cabal-a-revendique-un-vol-de-donnees)
  * [Libya Telecom and Technology enquête sur une cyberattaque ayant perturbé des sites gouvernementaux](#libya-telecom-and-technology-enquete-sur-une-cyberattaque-ayant-perturbe-des-sites-gouvernementaux)
  * [Et c'est Fidelity qui annonce également une #databreach](#et-cest-fidelity-qui-annonce-egalement-une-databreach)
  * [日本 United Arrows 在线商店系统遭入侵，约 542 万人信息可能泄露](#united-arrows-542)
  * [Cyberattaques dans les médias français : « Le JDD », « Charlie Hebdo » et « L'Humanité » parmi les nombreux titres touchés](#cyberattaques-dans-les-medias-francais-le-jdd-charlie-hebdo-et-lhumanite-parmi-les-nombreux-titres-touches)

---

<div id="analyse-strategique"></div>

# ANALYSE STRATÉGIQUE

Le volume quotidien est dominé par les vulnérabilités (40) et les fuites de données (26), ce qui confirme une pression opérationnelle centrée sur l’exposition technique et les conséquences des compromissions plutôt que sur l’attribution. Les 3 acteurs de menace identifiés constituent un signal qualitatif utile mais limité, à croiser avec les vulnérabilités exploitées et les incidents de fuite pour prioriser la chasse. Les 5 items géopolitiques suggèrent un contexte régional encore actif, susceptible d’influencer les cibles et les modes opératoires sans dominer l’agenda du jour. Avec seulement 1 item réglementaire, la veille conformité reste secondaire aujourd’hui, mais les 26 fuites imposent de vérifier les obligations de notification et l’exposition des tiers. La priorité CTI est donc de transformer les 40 vulnérabilités en plan de remédiation fondé sur l’exploitabilité, l’exposition Internet et la criticité métier. En parallèle, les 26 incidents de fuite doivent alimenter une surveillance des identifiants, des données sensibles et des mentions de marque sur les canaux de recel. Les 12 articles de contexte servent à qualifier les tendances sans remplacer l’analyse des preuves techniques et des indicateurs exploitables.

---

<div id="syntheses"></div>

# SYNTHÈSES

<div id="synthese-des-acteurs-malveillants"></div>

## Synthèse des acteurs malveillants

| Nom de l'acteur | Secteur(s) ciblé(s) | Mode opératoire | TTP MITRE ATT&CK | Source(s) |
|---|---|---|---|---|
| **ShinyHunters** | multi-secteurs | Exploitation de services exposés, accès via identifiants, exfiltration de données, extorsion et création ou usage d'identités/comptes. | T1190, T1078, T1567, T1657, T1585 | [https://securityaffairs.com/206197/cyber-crime/shinyhunters-us-unmasks-two-suspects-behind-major-data-theft-campaigns.html](https://securityaffairs.com/206197/cyber-crime/shinyhunters-us-unmasks-two-suspects-behind-major-data-theft-campaigns.html) |
| **FulcrumSec** | biotech, santé | Accès à des données cloud via comptes/identifiants, exfiltration et publication sur site de fuite. | T1530, T1078.004, T1567 | [https://defcon.social/@darkeye/117831578178292913](https://defcon.social/@darkeye/117831578178292913) |
| **The Gentlemen** | multi-secteurs | Chiffrement des systèmes, vol de données et extorsion via site de fuite. | T1486, T1657 | [https://www.ransomlook.io//group/the%20gentlemen](https://www.ransomlook.io//group/the%20gentlemen) |

---

<div id="synthese-geopolitique"></div>

## Synthèse géopolitique

| Pays/Région | Secteur | Thème | Description | Source(s) |
|---|---|---|---|---|
| **Mondial, Moyen-Orient, Europe, Amériques, Afrique, Asie** | Défense, affaires internationales et diplomatie | Remise en cause du droit international et recomposition des rapports de force mondiaux en 2026 | Le bilan géopolitique 2026 de l'IRIS (Pascal Boniface) décrit une année de remise en cause toujours plus profonde du droit international et des règles encadrant l'ordre mondial, où la force s'impose comme instrument central des relations internationales sans pour autant garantir la victoire. L'intervention américaine contre l'Iran illustre les limites de la puissance militaire de Washington : malgré une supériorité de moyens, les États-Unis ne parviennent pas à imposer une victoire décisive, tandis que les représailles iraniennes contre les alliés régionaux de Washington et les tensions énergétiques produisent des conséquences économiques mondiales ; Donald Trump est ainsi confronté aux effets négatifs d'une guerre dont il pensait maîtriser l'issue. À l'inverse, au Venezuela, la capture de Nicolás Maduro en toute impunité permet à Washington de renforcer son emprise sur le pays et ses ressources pétrolières, dans le cadre de la doctrine « Donroe » de réaffirmation de l'influence américaine sur le continent. Au Moyen-Orient, le départ de Benyamin Nétanyahou du pouvoir ne marque pas de rupture avec la politique menée à Gaza : les violences continuent, sans perspective concrète de création d'un État palestinien fonctionnel. En Ukraine, la guerre entre dans sa cinquième année, au prix de pertes humaines considérables pour les deux camps. Les divisions du monde occidental s'accentuent, comme l'illustrent les tensions commerciales entre Washington et Ottawa, tandis que l'Europe peine à affirmer son autonomie stratégique. En Afrique, les conflits se poursuivent en République démocratique du Congo (M23, rivalités autour des ressources) et au Soudan, plongé dans une catastrophe humanitaire. Face à une puissance américaine de plus en plus contestée, la Chine de Xi Jinping poursuit son affirmation internationale tout en maintenant le dialogue avec Washington, comme en témoignent les quatre rencontres entre Xi et Trump au cours de l'année. Le tableau d'ensemble est celui d'un monde traversé par l'intensification des rapports de force, les recompositions d'alliances et l'affaiblissement des règles communes. | [https://www.iris-france.org/bilan-geopolitique-2026/](https://www.iris-france.org/bilan-geopolitique-2026/) |
| **Europe, France, Italie** | Intelligence économique, conseil stratégique et services de renseignement privés | Conquête d'actifs informationnels italiens par un acteur français : la guerre économique sans soldats | L'article décrit une opération de guerre économique conduite par le groupe français ADIT, qui serait sur le point d'acquérir deux sociétés italiennes spécialisées dans l'intelligence économique, selon une révélation d'Intelligence Online du 21 décembre. L'une des cibles serait liée à un ancien directeur des services de renseignement extérieur italiens (AISE) et à un ex-officier de la CIA. Par recoupement avec la documentation italienne disponible, l'auteur avance le nom de Globintech, en soulignant explicitement qu'il s'agit d'une hypothèse d'investigation non confirmée. La presse italienne indiquait en 2024 un capital réparti en trois participations égales : Alberto Manenti (directeur de l'AISE de 2014 à 2018), la société américaine Eremus LLC liée à Robert Gorelick (chef de station de la CIA en Italie de 2003 à 2008) et Recon, société de l'entrepreneur calabrais Francesco Brancato, pour un capital social de 10 000 euros. Cette valeur comptable dérisoire masque la véritable valeur stratégique de l'actif : le patrimoine immatériel accumulé par les professionnels (connaissances, relations de confiance, capacités d'interprétation, mémoire institutionnelle, accès aux interlocuteurs et compréhension des mécanismes décisionnels). L'auteur inscrit l'opération dans la tradition de l'École de guerre économique de Paris : rapport « Intelligence économique et stratégie des entreprises » du Commissariat général au Plan (février 1994, présidé par Henri Martre, avec la participation de Christian Harbulot), puis fondation en septembre 1997 de l'École de guerre économique par Christian Harbulot et le général Jean Pichot-Duclos. La nouveauté française consiste à dépasser une conception purement managériale de l'information : l'entreprise n'évolue pas dans un marché politiquement neutre mais dans un espace conflictuel où États, institutions financières et appareils de renseignement interagissent. Le cas illustre le postulat central de l'école française : deux États peuvent être simultanément alliés militaires et adversaires économiques, sans mobiliser un soldat ni nécessairement enfreindre une disposition législative. L'Italie est présentée comme n'ayant pas tiré les leçons de cette approche, faute d'avoir développé une doctrine nationale de protection de ses actifs informationnels. | [https://www.epge.fr/la-france-a-la-conquete-de-lintelligence-economique-italienne-le-cas-adit-et-la-lecon-de-christian-harbulot/](https://www.epge.fr/la-france-a-la-conquete-de-lintelligence-economique-italienne-le-cas-adit-et-la-lecon-de-christian-harbulot/) |
| **Amérique latine, Brésil, Amérique du Sud, Amérique centrale** | Politique et économie régionale, commerce de matières premières | Nouveau cycle économique favorable aux exportations et persistance des confrontations politiques en Amérique latine | La note de l'IRIS (Christophe Ventura) revient sur une année politique 2026 qui s'achève en Amérique latine par la réélection de Luiz Inácio Lula da Silva à la présidence du Brésil le 25 octobre. À 81 ans, le fondateur du Parti des travailleurs sera investi le 5 janvier 2027 pour un quatrième mandat (2027-2031) à la tête de la première puissance régionale. Cette victoire, obtenue au terme d'un retournement de dynamique entre les deux tours (4 et 25 octobre), met un coup d'arrêt aux succès électoraux successifs de candidats de droite et d'extrême droite dans la région : Colombie (Abelardo de la Espriella), Costa Rica (Laura Fernández), Honduras (Nasry Asfura), Pérou (Keiko Fujimori). Ces succès s'inscrivent dans une série plus longue : Javier Milei en Argentine (2023), Santiago Peña au Paraguay (2023, destitué en 2026 dans le cadre du scandale politico-financier dit « Uneo Bank »), Luis Abinader en République dominicaine (réélection en 2024), Nayib Bukele au Salvador (réélu en 2024), Rodrigo Paz en Bolivie (2025), José Antonio Kast au Chili (2025) et Daniel Noboa en Équateur (réélu en 2025). Sur le plan économique, la région renoue avec un cycle favorable aux exportations, notamment de minerais, et engage une diversification de ses débouchés commerciaux. La note examine ensuite dans quelle mesure ces évolutions n'ont pas remis en cause les logiques de dégradation sociale qui ont nourri en 2026 la progression des droites, avant d'analyser les ressorts de ce phénomène et de dresser un bilan de l'élection brésilienne à l'aune de ces dynamiques. La coexistence d'une embellie exportatrice et d'un mécontentement social persistant constitue le principal facteur d'instabilité politique régionale. | [https://www.iris-france.org/lannee-2026-en-amerique-latine-nouveau-cycle-economique-et-persistances-des-confrontations-politiques/](https://www.iris-france.org/lannee-2026-en-amerique-latine-nouveau-cycle-economique-et-persistances-des-confrontations-politiques/) |
| **Europe, France, Allemagne, États-Unis** | Agroalimentaire, indications géographiques et commerce international | L'IGP comme barrière non tarifaire : quand le label devient un poste-frontière juridique | L'article analyse la façon dont l'Indication Géographique Protégée (IGP) obtenue en 2018 pour la « Choucroute d'Alsace » fonctionne comme un véritable « poste-frontière juridique » dans un marché unique européen sans droits de douane. Avant la labellisation, n'importe quelle choucroute produite ailleurs en Europe pouvait s'approprier le nom dès lors qu'elle suivait une recette dite « alsacienne ». L'Alsace concentre près de 70 % de la production française, mais la filière ne compte plus qu'une cinquantaine de producteurs et huit choucroutiers sur environ 400 hectares. L'asymétrie avec l'Allemagne est structurelle : environ 80 000 tonnes de choucroute produites par an outre-Rhin, la plus grande usine d'Europe à Fritzlar, et une consommation par habitant inférieure à celle de la France, ce qui fait du marché français un débouché naturel pour l'industrie allemande. Les écarts de coûts et de normes creusent l'écart : salaire minimum allemand de 13,90 euros contre 12,31 euros de SMIC horaire en 2026, mais surtout cotisations et statut des saisonniers — au début des années 2010, l'emploi saisonnier coûtait au moins 1,5 fois plus cher en France qu'en Allemagne dans des productions où la main-d'œuvre pèse jusqu'à 70 % des coûts ; Paris a répondu par l'exonération TO-DE (Travailleurs Occasionnels – Demandeurs d'Emploi), dont le plafond a été porté à 1,25 SMIC en 2024. S'y ajoute la fragmentation réglementaire : l'Union approuve les substances actives phytosanitaires, mais l'autorisation de mise sur le marché relève de chaque État membre, laissant les maraîchers alsaciens démunis sur certaines cultures mineures alors que leurs voisins utilisaient des préparations interdites en France. Incapable de l'emporter par les volumes ou les coûts, et elle-même contrainte de s'approvisionner en Allemagne, en Pologne ou aux Pays-Bas les années de pénurie, la filière a changé de terrain en réservant le nom. Le mécanisme de protection se heurte toutefois à de nouvelles limites géographiques et économiques, entre réalités industrielles locales et « mur douanier » américain. | [https://www.portail-ie.fr/univers/enjeux-de-puissances-et-geoeconomie/2026/choucroute-dalsace-quand-le-label-devient-une-frontiere/](https://www.portail-ie.fr/univers/enjeux-de-puissances-et-geoeconomie/2026/choucroute-dalsace-quand-le-label-devient-une-frontiere/) |
| **Afrique de l'Ouest, Sahel, Mauritanie, Mali, Algérie, Maroc, Sahara occidental, Niger, Burkina Faso** | Défense, diplomatie et sécurité régionale | La neutralité mauritanienne à l'épreuve des conflits voisins et des rivalités de puissances | L'analyse de RUSI examine la position de la Mauritanie, dernier État du Sahel entretenant des relations fonctionnelles avec l'ensemble des acteurs — Paris et Moscou, Rabat et Alger, Abu Dhabi et Pékin — et seul partenaire de l'OTAN dans la région. Cette neutralité est mise à l'épreuve par les conflits voisins et par une transition politique à venir. À l'est, des civils mauritaniens ont été tués dans plusieurs incidents au Mali ; Nouakchott met en cause des soldats maliens et accuse leurs partenaires russes d'avoir confondu civils et combattants. En octobre, l'Africa Corps russe, successeur étatique du groupe Wagner, a aidé l'armée malienne à reprendre Kidal aux rebelles touaregs ; l'Ukraine, accusée de soutenir les rebelles, dément tout rôle. Le Mali se réarme rapidement, avec des aéronefs russes livrés en novembre : la guerre russo-ukrainienne se déplace vers le sud, jusqu'à la frontière orientale mauritanienne. En 2023, le Mali, le Burkina Faso et le Niger ont formé l'Alliance des États du Sahel (AES), quitté la CEDEAO et se sont tournés vers la Russie. Les puissances extérieures s'avancent avec leurs rivalités : en septembre, l'Algérie a rompu ses relations avec les Émirats arabes unis, l'un des partenaires les plus proches de Nouakchott, sur des accusations d'ingérence du Soudan à la Libye et au Sahel (qu'Abu Dhabi dément) ; en octobre, Alger a envoyé des troupes au Niger, notamment pour protéger ses intérêts énergétiques le long d'un tracé de gazoduc. Presque toutes ces puissances sont des partenaires de la Mauritanie, et chaque lien est observé par un rival : des soldats tchèques entraînent une nouvelle unité de l'armée mauritanienne sous l'égide de l'OTAN, un lien perçu différemment à Moscou compte tenu du rôle de Prague dans l'armement de l'Ukraine ; Kiev a ouvert une ambassade à Nouakchott en 2024 et proposé d'entraîner des soldats mauritaniens ; le président Ghazouani est rentré du sommet Russie–Afrique en octobre la veille de sa rencontre annoncée avec Poutine, sans explication fournie. Le conflit arrive aussi sous forme de populations : l'est du pays accueille quelque 290 000 réfugiés et demandeurs d'asile, plus d'un tiers de la population de la région, avec une évolution des flux (jadis majoritairement touaregs et arabes à Mbera, aujourd'hui plus souvent peuls). Environ 70 % du cheptel mauritanien pâture au Mali : une fermeture de frontière impose un choix difficile, et un massacre de plus grande ampleur ou un nouvel exode forcerait Nouakchott soit à affronter Bamako et ses partenaires russes, soit à laisser ses citoyens sans protection. Au nord, la fin de la mission de l'ONU au Sahara occidental après 35 ans laisse l'armée marocaine et le Front Polisario sans observateur neutre ; des orpailleurs mauritaniens de la zone tampon à l'est du mur défensif marocain ont été tués par des frappes de drones attribuées à l'armée marocaine, sans mission onusienne pour les vérifier. Ce terrain est aussi le plus stratégique du pays : Tiris Zemmour abrite le minerai de fer de la SNIM, la première mine d'uranium du pays y est planifiée et des explorateurs aurifères étrangers s'y installent ; l'armée aurait évacué les orpailleurs artisanaux d'une bande de 10 km le long de la frontière algérienne. Tenir cette frontière protège aussi la neutralité : Nouakchott resserrerait son contrôle sur les incursions depuis deux ans pour ne pas être perçue comme base arrière des combattants du Polisario. La course à la succession de 2029 a déjà commencé. À noter, un observable de domaine (« border[.]in ») est associé à cette source. | [https://www.rusi.org/explore-our-research/publications/commentary/can-mauritania-stay-neutral](https://www.rusi.org/explore-our-research/publications/commentary/can-mauritania-stay-neutral) |

---

<div id="synthese-reglementaire"></div>

## Synthèse réglementaire et juridique

| Titre | Auteur/Organisme | Date | Juridiction | Référence | Description | Source(s) |
|---|---|---|---|---|---|---|
| Unit 42 / Purdue / UT Dallas / UC Irvine — « Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities » (ACM CCS 2026, DNS-OARC 47, IETF 127) | Unit 42 (Palo Alto Networks), en collaboration avec Purdue University, University of Texas at Dallas et UC Irvine ; résultats présentés à l'ACM CCS 2026, au DNS-OARC 47 et à l'IETF 127 | 2026-12-22 | International — écosystème Internet mondial (IETF, opérateurs DNS, éditeurs de résolveurs récursifs) | Unit 42 / Purdue / UT Dallas / UC Irvine — « Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities » (ACM CCS 2026, DNS-OARC 47, IETF 127) | Les chercheurs ont modélisé conjointement 10 RFC DNSSEC (sur 41 recensées) dans le langage SAPIC+ et vérifié 23 propriétés de sécurité avec Tamarin et ProVerif, en intégrant l'état de fraîcheur et de validation du cache des résolveurs — là où les règles issues de RFC distinctes se rejoignent. Dix-sept propriétés tiennent, six échouent : trois reproduisent des attaques connues et trois constituent des failles nouvelles (une atteinte à l'intégrité, deux à la disponibilité). La faille principale, le « cross-zone wildcard cache poisoning », exploite le fait que RFC 4034 §3.1.3 ne borne le champ Labels que par le haut et que RFC 4035 §5.3.2 reconstruit le nom du wildcard sans vérifier qu'il reste dans la zone du signataire ; RFC 8198 autorise ensuite la synthèse agressive depuis le cache (wildcards et NSEC). Un attaquant contrôlant une zone enfant signée (attacker[.]test. sous test.) obtient, en trois requêtes et sans position on-path, sans compromission de clé ni mauvaise configuration, une réponse forgée avec le bit AD=1 pour un nom inexistant de la zone parente : Q1 empoisonne le cache en faisant passer www.attacker[.]test. pour le wildcard parent *.test. (Labels=1), Q2 met en cache une preuve NSEC authentique du parent couvrant le nom cible, Q3 sert la réponse forgée depuis le cache avec AD=1. Les enregistrements légitimes du parent restent intacts. Résolveurs affectés (réponse forgée avec AD=1) : BIND 9.20.22 (corrigé en 9.20.26 et 9.21.24), Knot Resolver 6.2.0 (corrigé en 6.4.1), PowerDNS Recursor 5.4.0 (corrigé en 5.2.12, 5.3.9 et 5.4.4) ; Unbound 1.24.2 renvoie SERVFAIL, mais une variante DS produit une réponse forgée avec AD=0 (corrigé en 1.25.2). Technitium 14.3.0 et Hickory DNS 0.26.0 ne produisent pas de réponse forgée. L'exposition est structurelle : la synthèse agressive est activée par défaut sur les quatre résolveurs vulnérables, et la confiance des clients dans le bit AD transforme ce défaut en risque d'usurpation silencieuse (redirections, interception, contournement de contrôles fondés sur la résolution DNS). Le volet normatif est central : les protections DNSSEC tiennent RFC par RFC mais se rompent à leurs intersections, ce qui plaide pour une analyse formelle inter-RFC et pour des correctifs de spécification en plus des correctifs logiciels. | [https://unit42.paloaltonetworks.com/dnssec-insights-acm-ccs-2026/](https://unit42.paloaltonetworks.com/dnssec-insights-acm-ccs-2026/) |

---

<div id="synthese-des-violations-de-donnees"></div>

## Synthèse des violations de données

| Secteur | Victime | Données compromises | Volume estimé | Source(s) |
|---|---|---|---|---|
| **Santé grand public / application mobile de nutrition et de jeûne intermittent** | Yazio (application de suivi calorique) | Adresses e-mail, noms, dates de naissance, poids, taille, objectifs alimentaires, données d'abonnement et de facturation ; pour un nombre plus restreint d'utilisateurs : ville ou code postal et données issues de services connectés (Polar). Mots de passe, numéros complets de cartes bancaires et numéros de comptes bancaires non exposés. | 265000000 | [https://securityaffairs.com/206212/data-breach/yazio-data-breach-impacts-26-5-million-users.html](https://securityaffairs.com/206212/data-breach/yazio-data-breach-impacts-26-5-million-users.html)<br>[https://databreaches.net/2026/12/22/yazio-data-breach-exposes-personal-data-of-26-5-million-users/](https://databreaches.net/2026/12/22/yazio-data-breach-exposes-personal-data-of-26-5-million-users/)<br>[https://theperimetersite.com/report/634](https://theperimetersite.com/report/634)<br>[https://infosec.exchange/@theperimetersite/117832092761086733](https://infosec.exchange/@theperimetersite/117832092761086733) |
| **Multi-secteurs (entreprises américaines et internationales) / écosystème cybercriminel** | Plus de 60 entreprises (États-Unis et international) — campagne de vol de données ; BreachForums | Données d'entreprises victimes (bases de données clients, données personnelles) exfiltrées entre 2020 et 2021 ; données revendues ou publiées via BreachForums ; éléments d'extorsion contre au moins 30 victimes. | Inconnu | [https://securityaffairs.com/206197/cyber-crime/shinyhunters-us-unmasks-two-suspects-behind-major-data-theft-campaigns.html](https://securityaffairs.com/206197/cyber-crime/shinyhunters-us-unmasks-two-suspects-behind-major-data-theft-campaigns.html) |
| **Défense, aérospatiale et recherche nationale (États-Unis et Europe)** | Plus de 130 organisations de la défense, de l'aérospatiale et de la recherche nationale (États-Unis et Europe) | Données exposées et uploads non autorisés sur des serveurs JFrog Artifactory (dont 138 avec accès administrateur), enregistrements d'écrans de connexion d'assistants IA internes, informations sur des déploiements d'IA en laboratoires nationaux, données d'endpoints exposés (NASA, opérateur satellitaire). | Inconnu | [https://securityaffairs.com/206169/hacking/ai-agents-target-over-130-defense-and-aerospace-organizations-in-hacking-campaign.html](https://securityaffairs.com/206169/hacking/ai-agents-target-over-130-defense-and-aerospace-organizations-in-hacking-campaign.html) |
| **Divertissement / jeu vidéo — commerce en ligne** | Konami Digital Entertainment — boutique en ligne « Konami Style » | Noms, dates de naissance, numéros de téléphone, adresses postales, adresses e-mail, historiques d'achat (identifiants produits, prix, dates de transaction), identifiants de connexion ; informations de livraison (nom, téléphone, adresse) issues d'étiquettes d'expédition ; certains codes numériques de jeux. Mots de passe et données de cartes bancaires non exposés. | 2240000 | [https://securityaffairs.com/206134/data-breach/konami-warns-of-data-breach-affecting-up-to-2-24-million-customers.html](https://securityaffairs.com/206134/data-breach/konami-warns-of-data-breach-affecting-up-to-2-24-million-customers.html) |
| **Assurance** | Sompo Japan (assureur) — via le prestataire Scala Communications (outils i-entry et i-ask) | Noms, coordonnées, dates de naissance et numéros de police (jusqu'à 11,62 millions d'enregistrements) ; numéros de police seuls, parfois avec date de naissance (environ 9,7 millions) ; commentaires en texte libre pouvant contenir des données de santé (jusqu'à 960 000). Aucune donnée bancaire, de carte ou My Number identifiée. | 27570000 | [https://hackmeteo.com/en/2026-12-22/sompo-japan-breach-27-million-records-scala-vendor/](https://hackmeteo.com/en/2026-12-22/sompo-japan-breach-27-million-records-scala-vendor/)<br>[https://infosec.exchange/@hackmeteo/117832505211229340](https://infosec.exchange/@hackmeteo/117832505211229340)<br>[https://www.bleepingcomputer.com/news/security/insurance-giant-sompo-warns-of-breach-exposing-276-million-records/](https://www.bleepingcomputer.com/news/security/insurance-giant-sompo-warns-of-breach-exposing-276-million-records/) |
| **Administration publique / fiscalité (Royaume-Uni)** | HMRC (HM Revenue & Customs, Royaume-Uni) | Données de contribuables britanniques (volume annoncé : 8,5 millions de personnes) — nature exacte à confirmer auprès de sources officielles (données fiscales, identifiantes et coordonnées probables). | 8500000 | [https://databreaches.net/2026/12/22/uk-hmrc-data-breach-exposes-8-5-million-taxpayers-as-cover-up-allegations-spark-outrage/](https://databreaches.net/2026/12/22/uk-hmrc-data-breach-exposes-8-5-million-taxpayers-as-cover-up-allegations-spark-outrage/) |
| **Santé publique** | Queensland Health (Australie) | Données personnelles et de santé d'environ 29 000 individus (nature exacte non encore détaillée publiquement : identité, coordonnées, informations de santé). | ≈ 29 000 personnes | [https://databreaches.net/2026/12/22/au-queensland-health-confirms-data-breach-affecting-nearly-29000-individuals/](https://databreaches.net/2026/12/22/au-queensland-health-confirms-data-breach-affecting-nearly-29000-individuals/) |
| **Services postaux / secteur public** | United States Postal Service (USPS) | Revendiqués : enregistrements métier PostalOne, informations clients, annuaires employés, transactions d'affranchissement, enregistrements de paiement par chèque, identifiants utilisateurs dont ~5 700 mots de passe en clair. Exfiltration non confirmée par l'USPS. | Volume global non confirmé ; ~5 700 mots de passe en clair revendiqués | [https://www.bleepingcomputer.com/news/security/usps-confirms-cyberattack-after-the-cabal-claims-data-theft/](https://www.bleepingcomputer.com/news/security/usps-confirms-cyberattack-after-the-cabal-claims-data-theft/)<br>[https://c.im/@psoheil/117832400531550864](https://c.im/@psoheil/117832400531550864) |
| **Distribution / e-commerce (outillage et bricolage)** | Screwfix (Royaume-Uni) | Historiques de commandes clients (coordonnées, adresses de livraison, détails et dates d'achat). | Inconnu | [https://infonewscyber.fr/info/screwfix-alerte-ses-clients-apres-une-cyberattaque-les-historiques-de-1f250bb61f51c1ad](https://infonewscyber.fr/info/screwfix-alerte-ses-clients-apres-une-cyberattaque-les-historiques-de-1f250bb61f51c1ad)<br>[https://infosec.exchange/@infonewscyber/117832335283115727](https://infosec.exchange/@infonewscyber/117832335283115727) |
| **Divertissement / loisirs (jeux vidéo, salles de sport, arcade, paris)** | Konami | Données clients non précisées publiquement (identité, coordonnées, données d'adhésion et de paiement selon les filiales concernées). | Jusqu'à 2,24 millions de clients | [https://theperimetersite.com/report/634](https://theperimetersite.com/report/634)<br>[https://infosec.exchange/@theperimetersite/117832092761086733](https://infosec.exchange/@theperimetersite/117832092761086733) |
| **Transport aérien** | Aéroport (non nommé, 1,7 million de passagers) | Données passagers non détaillées (identité, coordonnées, données de vol selon le système tiers concerné). | 1,7 million de passagers (plancher) | [https://theperimetersite.com/report/634](https://theperimetersite.com/report/634)<br>[https://infosec.exchange/@theperimetersite/117832092761086733](https://infosec.exchange/@theperimetersite/117832092761086733) |
| **Luxe / horlogerie** | Rolex SA (Suisse) | Noms complets, identifiants clients, numéros de téléphone, adresses postales et adresses e-mail. Mots de passe et données bancaires non concernés selon l'entreprise. | Inconnu | [https://beyondmachines.net/event_details/rolex-reports-data-breach-affecting-customer-contact-records-d-8-s-j-2/gD2P6Ple2L](https://beyondmachines.net/event_details/rolex-reports-data-breach-affecting-customer-contact-records-d-8-s-j-2/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117831740421907692](https://infosec.exchange/@beyondmachines1/117831740421907692) |
| **Sport / fédération sportive** | Association Wallonie-Bruxelles de Basketball (AWBB) | Liste des membres de la fédération (identité, coordonnées, informations de club/licence). Collecte ultérieure de mots de passe et de coordonnées bancaires via un site frauduleux. | Inconnu | [https://mastobot.ping.moi/@cyberveille/117831500234160303](https://mastobot.ping.moi/@cyberveille/117831500234160303)<br>[https://www.dhnet.be/sports/basket/2026/12/22/cyberattaques-la-federation-francophone-de-basket-victime-dune-fuite-de-donnees-des-membres-cibles-par-des-e-mails-frauduleux-M2ZQEJSD5RGF5HXR3HHALKVCVU/](https://www.dhnet.be/sports/basket/2026/12/22/cyberattaques-la-federation-francophone-de-basket-victime-dune-fuite-de-donnees-des-membres-cibles-par-des-e-mails-frauduleux-M2ZQEJSD5RGF5HXR3HHALKVCVU/) |
| **Organisme de normalisation / open source** | World Wide Web Consortium (W3C) | Hachages de mots de passe des comptes W3C, clés SSH et mots de passe système, boîtes mail du personnel et du conseil, enregistrements de membres et de participants, documents internes et tickets de support, code source, configuration, identifiants d'intercommunication des serveurs et identifiants des systèmes de sauvegarde. | Nombre de hachages de mots de passe non communiqué ; tous les comptes W3C réinitialisés | [https://thehackernews.com/2026/12/hacker-breaches-w3c-via-critical-html.html](https://thehackernews.com/2026/12/hacker-breaches-w3c-via-critical-html.html)<br>[https://infosec.exchange/@cloud/117831462307541546](https://infosec.exchange/@cloud/117831462307541546)<br>[https://mastox.eu/@thecybersecguru/117831393816536505](https://mastox.eu/@thecybersecguru/117831393816536505)<br>[https://thecybersecguru.com/news/w3c-validator-hack-nu-html-checker-rce/](https://thecybersecguru.com/news/w3c-validator-hack-nu-html-checker-rce/) |
| **Éducation / Fournisseur de services informatiques (3 500 écoles)** | Signpost (fournisseur informatique de 3 500 écoles, Belgique) | Données personnelles et bancaires d'utilisateurs des boutiques en ligne et de l'espace My Signpost (volume et périmètre exacts non communiqués). | Inconnu | [https://mastobot.ping.moi/@cyberveille/117831382312207909](https://mastobot.ping.moi/@cyberveille/117831382312207909)<br>[https://www.rtl.be/actu/belgique/societe/signpost-touche-son-tour-par-une-cyberattaque-des-donnees-personnelles-auraient/2026-12-22/article/810728](https://www.rtl.be/actu/belgique/societe/signpost-touche-son-tour-par-une-cyberattaque-des-donnees-personnelles-auraient/2026-12-22/article/810728) |
| **Sport professionnel / Billetterie (prestataire applicatif mobile)** | Paris Saint-Germain (PSG) — via un prestataire de billetterie | Adresses e-mail de supporters (données citées publiquement) ; volume et périmètre exacts non communiqués. | Inconnu | [https://infonewscyber.fr/info/psg-fuite-de-donnees-de-supporters-chez-un-prestataire-de-billetterie-6164beca24af79cc](https://infonewscyber.fr/info/psg-fuite-de-donnees-de-supporters-chez-un-prestataire-de-billetterie-6164beca24af79cc)<br>[https://infosec.exchange/@infonewscyber/117831371228101811](https://infosec.exchange/@infonewscyber/117831371228101811) |
| **SaaS / Collaboration et gestion de contenu** | Box.com (clients de Box) | Titres et soumissions initiales d'un nombre limité de tickets de support ; risque d'exposition de clés d'application, client secrets et jetons mentionnés dans les tickets. | Inconnu | [https://welley.social/g/hndigest/@ask/posts/pt_01maff5gn0ewxvbte5cde4szjj](https://welley.social/g/hndigest/@ask/posts/pt_01maff5gn0ewxvbte5cde4szjj) |
| **Secteur public / Organisation professionnelle de fonctionnaires (Valais, Suisse)** | FMEP (Fédération des magistrats, enseignants et fonctionnaires) — canton du Valais, Suisse — via son prestataire IT | Noms complets, dates de naissance, adresses résidentielles, adresses e-mail, postes et services administratifs attribués (pour certains membres) ; adresses professionnelles d'institutions publiques valaisannes et adresses de police. | Environ 20 000 adresses e-mail, plus de 10 000 adresses professionnelles d'institutions valaisannes et plus de 500 adresses de police (chiffres revendiqués par le groupe Ven0m) | [https://beyondmachines.net/event_details/fmep-confirms-data-breach-exposing-wallis-public-sector-records-c-9-9-i-6/gD2P6Ple2L](https://beyondmachines.net/event_details/fmep-confirms-data-breach-exposing-wallis-public-sector-records-c-9-9-i-6/gD2P6Ple2L)<br>[https://infosec.exchange/@beyondmachines1/117831268553253701](https://infosec.exchange/@beyondmachines1/117831268553253701) |
| **Énergie / Gestion de primes CEE (France)** | ENEMAT (gestion de dossiers de primes CEE énergie, France) | Identité, adresse e-mail, numéro de téléphone et, éventuellement, données fiscales des bénéficiaires de primes CEE (volume non communiqué). | Inconnu | [https://infonewscyber.fr/info/cyberattaque-chez-enemat-les-donnees-fiscales-des-beneficiaires-de-pri-5bcd430831940594](https://infonewscyber.fr/info/cyberattaque-chez-enemat-les-donnees-fiscales-des-beneficiaires-de-pri-5bcd430831940594)<br>[https://infosec.exchange/@infonewscyber/117832610750716634](https://infosec.exchange/@infonewscyber/117832610750716634) |
| **Agroalimentaire / Grande consommation** | Nestlé | Adresses e-mail (plus d'un million uniques), noms, intitulés de poste, numéros de téléphone, employeurs et localisations géographiques ; données de certains consommateurs et partenaires. | Environ 1 000 000 de comptes (employés et invités externes) selon l'annuaire publié | [https://fasheng.ing/post/1418696](https://fasheng.ing/post/1418696) |
| **Média / Organisme de régulation de la presse (France)** | Enseignement catholique (France) | CV et diplômes de candidats et personnels rattachés à l'Enseignement catholique, incluant vraisemblablement identité, coordonnées, parcours professionnel et copies de diplômes (détail exact non confirmé par la source). | Plusieurs milliers de CV et diplômes (volume exact non communiqué) | [https://www.lemonde.fr/pixels/article/2026/12/22/victime-d-une-cyberattaque-la-commission-de-la-carte-de-presse-reconnait-une-fuite-de-donnees-et-appelle-les-journalistes-a-la-vigilance_6824562_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/22/victime-d-une-cyberattaque-la-commission-de-la-carte-de-presse-reconnait-une-fuite-de-donnees-et-appelle-les-journalistes-a-la-vigilance_6824562_4408996.html)<br>[https://cyberveille.curated.co/issues/599](https://cyberveille.curated.co/issues/599)<br>[https://www.lemonde.fr/pixels/article/2026/12/22/les-informations-personnelles-de-milliers-de-journalistes-divulguees-apres-une-cyberattaque-contre-la-commission-de-la-carte-de-presse_6824125_4408997.html](https://www.lemonde.fr/pixels/article/2026/12/22/les-informations-personnelles-de-milliers-de-journalistes-divulguees-apres-une-cyberattaque-contre-la-commission-de-la-carte-de-presse_6824125_4408997.html) |
| **Cryptomonnaies / portefeuilles matériels (e-commerce)** | Ledger | Données de commande des clients : identité, adresses de livraison, adresses e-mail et numéros de téléphone (détail exact non précisé dans la source). | Volume non communiqué (commandes de clients particuliers) | [https://cyberveille.curated.co/issues/599](https://cyberveille.curated.co/issues/599) |
| **Logiciel / cybersécurité (gestionnaire de mots de passe)** | 1Password (AgileBits) | Serveurs internes de développement de 1Password (déploiement de code non autorisé) ; la source ne fait pas état de fuite de coffres clients ni de secrets utilisateurs. | Non communiqué (serveurs internes de développement compromis) | [https://cyberveille.curated.co/issues/599](https://cyberveille.curated.co/issues/599) |
| **Transport ferroviaire (Espagne)** | Renfe (chemins de fer espagnols) | Adresses e-mail, numéros de téléphone, mots de passe protégés par hachage et numéros de cartes du programme de fidélité Más Renfe. Renfe indique ne pas avoir de preuve de compromission de données bancaires ou de documents d'identité. | Milliers de voyageurs enregistrés (volume exact non communiqué) | [https://insicurezzadigitale.com/renfe-nel-mirino-degli-hacker-rubate-email-telefoni-e-password-di-migliaia-di-viaggiatori-ecco-cosa-fare/](https://insicurezzadigitale.com/renfe-nel-mirino-degli-hacker-rubate-email-telefoni-e-password-di-migliaia-di-viaggiatori-ecco-cosa-fare/) |
| **Biotechnologie / biosécurité (États-Unis)** | Ginkgo Bioworks | Enregistrements issus d'environnements cloud de Ginkgo Bioworks, incluant selon la revendication un extrait de recherche portant sur 415 896 patients du US Military Health System (présenté comme dé-identifié) ; 277 Go déjà publiés sur 9,9 To revendiqués. | 4 178 219 enregistrements indexés ; revendication de 9,9 To répartis sur 82 buckets de stockage, dont 277 Go déjà publiés | [https://defcon.social/@darkeye/117831578178292913](https://defcon.social/@darkeye/117831578178292913) |
| **Organisation de normalisation Internet / Technologie** | W3C (World Wide Web Consortium) | Hachages de mots de passe des comptes W3C, enregistrements de membres et de participants, copies ou lectures de boîtes mail du personnel et du conseil d'administration, certains documents réservés aux membres et au conseil, code source interne et identifiants de communication sécurisée. | Inconnu | [https://welley.social/g/hndigest/@best/posts/pt_01mafgap0se98sx3hza2xq52nw](https://welley.social/g/hndigest/@best/posts/pt_01mafgap0se98sx3hza2xq52nw) |

---

<div id="synthese-des-vulnerabilites-critiques"></div>

## Synthèse des vulnérabilités critiques

| CVE-ID | Score CVSS | EPSS | CISA KEV | Produit affecté | Type de vulnérabilité | Impact | Exploitation | Mesures de contournement | Source(s) |
|---|---|---|---|---|---|---|---|---|---|
| **CVE-2026-145459** | 7.0 | N/A | TRUE | iOS et iPadOS versions antérieures à 27.3.1 (composant MobileBackup) | Exécution de code arbitraire à distance via le traitement d'une base SQLite malveillante | Compromission complète de l'appareil mobile, exécution de code arbitraire, vol de données et surveillance ciblée. | Active | Mettre à jour vers iOS/iPadOS 27.3.1 ou les versions corrigées associées (iPadOS 26.7.5, iOS/iPadOS 18.7.13, iPadOS 17.7.12, etc.). Appliquer les correctifs Apple, surveiller les indicateurs de compromission et restreindre les sauvegardes non chiffrées. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1748/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1748/)<br>[https://thehackernews.com/2026/12/anthropic-and-openai-launch-new-ai.html](https://thehackernews.com/2026/12/anthropic-and-openai-launch-new-ai.html)<br>[https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html](https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html)<br>[https://securityaffairs.com/206148/hacking/apple-fixes-exploited-iphone-zero-day-and-serious-tls-security-flaw.html](https://securityaffairs.com/206148/hacking/apple-fixes-exploited-iphone-zero-day-and-serious-tls-security-flaw.html) |
| **CVE-2026-114015** | 8.1 | N/A | FALSE | Produits Apple (iOS, iPadOS, macOS, watchOS, tvOS, visionOS, Safari, HomePod, HomeView) - composant BoringSSL | Validation de certificat incorrecte dans BoringSSL permettant une attaque de type Adversary-in-the-Middle | Interception de trafic, vol de données sensibles et usurpation de serveurs. | Theoretical | Appliquer les mises à jour Apple, utiliser des réseaux de confiance, surveiller les certificats et activer une validation stricte. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1748/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1748/)<br>[https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html](https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html) |
| **CVE-2026-145443** | 6.5 | N/A | FALSE | WebKit dans iOS, iPadOS, macOS et Safari | Fuite d'adresse IP via WebKit avec Private Relay activé | Fuite de confidentialité, désanonymisation des utilisateurs et contournement de Private Relay. | Theoretical | Mettre à jour vers iOS/iPadOS 27.3.1, macOS Golden Gate 27.3.1 et Safari 27.3.1. Désactiver les prefetch DNS si nécessaire et surveiller les fuites. | [https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html](https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html)<br>[https://securityaffairs.com/206148/hacking/apple-fixes-exploited-iphone-zero-day-and-serious-tls-security-flaw.html](https://securityaffairs.com/206148/hacking/apple-fixes-exploited-iphone-zero-day-and-serious-tls-security-flaw.html) |
| **CVE-2026-158271** | 9.3 | N/A | FALSE | rConfig Core 8.0.0 avant 8.3.10 et rConfig Pro 8.0.0 avant 8.5.1 | Cross-Site Scripting (XSS) via injection de template Vue (CWE-1336) | Vol d'identifiants, prise de contrôle de session et exécution de script dans le navigateur des victimes. | Theoretical | Mettre à jour vers rConfig Core 8.3.10+ ou Pro 8.5.1+. Vérifier et assainir le contenu des bannières et surveiller les activités de session non autorisées. | [https://cvefeed.io/vuln/detail/CVE-2026-158271](https://cvefeed.io/vuln/detail/CVE-2026-158271) |
| **CVE-2026-158270** | 9.1 | N/A | FALSE | rConfig Core 8.0.0 avant 8.3.9 | Validation de certificat incorrecte dans SocialiteController::redirect() lors de la récupération des métadonnées SAML2 (CWE-295) | Usurpation d'identité SSO, accès administrateur non autorisé et compromission de l'application. | Theoretical | Mettre à jour vers rConfig Core 8.3.9+, réactiver la vérification TLS et surveiller les accès non autorisés. | [https://cvefeed.io/vuln/detail/CVE-2026-158270](https://cvefeed.io/vuln/detail/CVE-2026-158270) |
| **CVE-2026-125632** | 9.8 | N/A | FALSE | Samba toutes versions depuis 3.4.0, versions antérieures à 4.23.15, 4.24.11 et 4.25.4 | Lecture au-delà de la fin d'un tampon (CWE-126) via svcctl QueryServiceStatusEx, divulgation d'informations | Divulgation de secrets d'authentification, vol de hashes et de clés de session, compromission de comptes et du contrôleur de domaine. | Theoretical | Mettre à jour vers 4.23.15, 4.24.11 ou 4.25.4. Appliquer restrict anonymous = 2, restreindre TCP 139/445 et changer les mots de passe en cas de suspicion. | [https://www.cisecurity.org/advisory/a-vulnerability-in-samba-could-allow-for-information-disclosure_2026-163](https://www.cisecurity.org/advisory/a-vulnerability-in-samba-could-allow-for-information-disclosure_2026-163)<br>[https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/](https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/) |
| **CVE-2026-98432** | 9.8 | N/A | FALSE | Noyau Linux (TCP IPv4), Ubuntu | Utilisation de mémoire après libération (CWE-416) dans TCP IPv4, exécution de code à distance sans authentification | Exécution de code à distance non authentifiée, compromission du noyau et élévation de privilèges. | Active | Appliquer les correctifs Ubuntu, mettre à jour le noyau et surveiller les exploits. Ne pas se contenter de désactiver MPTCP. | [https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/](https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/) |
| **CVE-2026-156569** | 9.8 | N/A | FALSE | Webmin jusqu'à 2.680 incluse, Usermin jusqu'à 2.580 | Authentification incorrecte (CWE-287) permettant une session root sans mot de passe | Accès root non authentifié et compromission totale du serveur. | Theoretical | Passer pam_conv à 0 ou retirer pamany, restreindre l'accès à Webmin/Usermin, surveiller les connexions et appliquer un correctif dès disponibilité. | [https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/](https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/) |
| **CVE-2026-149213** | N/A | N/A | FALSE | Webmin (versions antérieures à 2.680) | Contournement d'authentification | Contournement d'authentification et accès non autorisé à l'interface d'administration. | Theoretical | Mettre à jour Webmin vers 2.680 ou ultérieur, restreindre l'accès réseau et surveiller les tentatives d'authentification. | [https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/](https://www.radiocsirt.org/podcast/ep-825-samba-ubuntu-flash-info-du-mardi-22-decembre-2026/) |
| **CVE-2026-133146** | 9.5 | N/A | TRUE | PingIdentity PingAM (et déploiements ForgeOps Platform) : versions 7.0.x ≤ 7.0.2, 7.1.x ≤ 7.1.4, 7.2.x ≤ 7.2.2, 7.3.x ≤ 7.3.3, 7.4.x ≤ 7.4.2, 7.5.x ≤ 7.5.3, 8.0.x ≤ 8.0.2, 8.1.x ≤ 8.1.1 | Contournement de la politique de sécurité / élévation de privilèges via l'auto-enregistrement (self-service registration) | Élévation de privilèges et accès non autorisé aux ressources protégées par PingAM ; risque de création de comptes frauduleux, de contournement des contrôles d'accès et de compromission de la chaîne d'authentification (SSO) de l'organisation. Compte tenu de l'ajout au KEV, le risque d'exploitation réelle est élevé. | Active | Appliquer sans délai les correctifs du bulletin de sécurité PingIdentity du 17 décembre 2026 (SECADV202609) sur toutes les branches affectées. En attendant, désactiver ou restreindre l'auto-enregistrement, ne pas exposer les interfaces d'administration sur Internet, surveiller les créations de comptes et les attributions de rôles, et révoquer les sessions suspectes. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1747/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1747/)<br>[https://support.pingidentity.com/s/article/SECADV202609-Privilege-Escalation-through-Self-Service-Registration-in-PingAM-and-ForgeOps-Platform-deployments](https://support.pingidentity.com/s/article/SECADV202609-Privilege-Escalation-through-Self-Service-Registration-in-PingAM-and-ForgeOps-Platform-deployments)<br>[https://www.cve.org/CVERecord?id=CVE-2026-133146](https://www.cve.org/CVERecord?id=CVE-2026-133146) |
| **CVE-2026-140097** | 9.1 | N/A | TRUE | Vite (versions 6.4.x antérieures à 6.4.6, 7.x.x antérieures à 7.3.8, 8.1.x antérieures à 8.1.7, 8.2.x antérieures à 8.2.5, 8.3.x antérieures à 8.3.7) et vite-plus antérieur à 1.5.1 | Exécution de code arbitraire à distance (RCE) | Exécution de code arbitraire sur les postes de développement, les runners CI/CD ou les serveurs exposés ; risque de compromission de la chaîne d'approvisionnement logicielle, de vol de secrets et de modification des artefacts de build. | Active | Mettre à jour Vite vers les versions corrigées (6.4.6, 7.3.8, 8.1.7, 8.2.5, 8.3.7) et vite-plus vers 1.5.1 ou supérieur. Ne pas exposer les serveurs de développement sur Internet, restreindre l'accès réseau aux environnements de build et surveiller les processus et connexions anormaux. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1749/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1749/)<br>[https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7)<br>[https://www.cve.org/CVERecord?id=CVE-2026-140097](https://www.cve.org/CVERecord?id=CVE-2026-140097) |
| **CVE-2026-149358** | 9.3 | N/A | FALSE | Carel boss, boss mini, boss micro et boss one : versions antérieures au Service Pack 1.15.0 (hotfix 20260501 pour boss mini) | Contournement de la politique de sécurité | Contournement des contrôles de sécurité et prise de contrôle potentielle des équipements de régulation ; risque de perturbation des installations physiques supervisées, de modification des paramètres de fonctionnement et d'accès non autorisé aux réseaux OT. | Active | Appliquer les Service Packs corrigés (1.15.0 ou supérieur, hotfix 20260501 pour boss mini). Le CERT-FR recommande explicitement de ne pas exposer les interfaces d'administration sur Internet ; restreindre l'accès par liste blanche, segmenter les équipements et surveiller les accès anormaux. | [https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1750/](https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1750/)<br>[https://cmslr.carel.com/documents/d/global/202673_security_advisory](https://cmslr.carel.com/documents/d/global/202673_security_advisory)<br>[https://www.acn.gov.it/portale/w/rilevata-vulnerabilita-in-prodotti-carel](https://www.acn.gov.it/portale/w/rilevata-vulnerabilita-in-prodotti-carel)<br>[https://www.cve.org/CVERecord?id=CVE-2026-149358](https://www.cve.org/CVERecord?id=CVE-2026-149358) |
| **CVE-2026-158328** | 8.7 | N/A | FALSE | SGLang jusqu'à la version 1.0.1 (serveurs Qwen3-VL / Qwen3.5 avec --disable-radix-cache) | Déni de service (exception non gérée, CWE-248) | Arrêt du serveur d'inférence sur une simple requête, entraînant une indisponibilité des services LLM exposés et une perturbation des applications dépendantes. L'attaque est triviale et ne requiert aucune authentification lorsque l'API est exposée. | Theoretical | Mettre à jour SGLang vers la version 1.0.2 ou supérieure (PR #57478). Supprimer l'option --disable-radix-cache si elle n'est pas nécessaire, restreindre l'accès à l'API /generate et mettre en place un filtrage des requêtes contenant input_embeds. | [https://cvefeed.io/vuln/detail/CVE-2026-158328](https://cvefeed.io/vuln/detail/CVE-2026-158328)<br>[https://www.vulncheck.com/advisories/sglang-through-1.0.1-denial-of-service-via-input-embeds-on-qwen3-vl-models](https://www.vulncheck.com/advisories/sglang-through-1.0.1-denial-of-service-via-input-embeds-on-qwen3-vl-models)<br>[https://github.com/sgl-project/sglang/pull/57478](https://github.com/sgl-project/sglang/pull/57478) |
| **CVE-2026-158327** | 8.7 | N/A | FALSE | SGLang antérieur à la version 1.0.1 (serveurs avec LoRA activé) | Déni de service (validation incorrecte d'une quantité en entrée, CWE-1284) | Arrêt des serveurs d'inférence SGLang avec LoRA activé, entraînant une indisponibilité des services LLM et une perturbation des applications dépendantes. L'attaque est simple et ne nécessite aucune authentification si l'API est exposée. | Theoretical | Mettre à jour SGLang vers la version 1.0.1 ou supérieure (commit 5892a3c). Restreindre l'accès aux endpoints /generate, mettre en place un filtrage des requêtes contenant token_indices_to_pool et une limitation de débit. | [https://cvefeed.io/vuln/detail/CVE-2026-158327](https://cvefeed.io/vuln/detail/CVE-2026-158327)<br>[https://www.vulncheck.com/advisories/sglang-before-1.0.1-denial-of-service-via-token-indices-to-pool-with-lora-lm-head](https://www.vulncheck.com/advisories/sglang-before-1.0.1-denial-of-service-via-token-indices-to-pool-with-lora-lm-head)<br>[https://github.com/sgl-project/sglang/commit/5892a3c24a8b085e7c818cf73e1b72f27ef38ea6](https://github.com/sgl-project/sglang/commit/5892a3c24a8b085e7c818cf73e1b72f27ef38ea6) |
| **CVE-2026-158299** | 8.7 | N/A | FALSE | DStarGateway versions 0.5 à 1.0 | Déni de service (exception non gérée, CWE-248) | Arrêt à distance de la passerelle D-Star, entraînant une interruption du service de relais radio amateur et une indisponibilité pour les utilisateurs connectés. L'attaque est simple et ne requiert aucune authentification. | Theoretical | Mettre à jour DStarGateway vers une version corrigée (commit 55e493e, PR #74). Restreindre l'accès aux ports ircDDB, filtrer les messages NATTRAVERSAL avec des ports hors plage et surveiller la stabilité du service. | [https://cvefeed.io/vuln/detail/CVE-2026-158299](https://cvefeed.io/vuln/detail/CVE-2026-158299)<br>[https://www.vulncheck.com/advisories/dstargateway-0.5-through-1.0-denial-of-service-via-oversized-nat-traversal-port](https://www.vulncheck.com/advisories/dstargateway-0.5-through-1.0-denial-of-service-via-oversized-nat-traversal-port)<br>[https://github.com/F4FXL/DStarGateway/commit/55e493e32107dd1c00283985fc56559a11362d99](https://github.com/F4FXL/DStarGateway/commit/55e493e32107dd1c00283985fc56559a11362d99) |
| **CVE-2026-158298** | 9.8 | N/A | FALSE | ovos-tts-plugin-cotovia antérieur à la version 0.5.1a1 | Injection de commandes système (CWE-78) | Exécution de commandes arbitraires sur l'hôte hébergeant le service TTS, avec les privilèges du processus ; risque de compromission complète du système, de vol de données et de mouvement latéral dans le réseau. | Theoretical | Mettre à jour ovos-tts-plugin-cotovia vers la version 0.5.1a1 ou supérieure (commit eb0416a). Éviter l'interpolation de données non fiables dans des commandes shell, supprimer l'usage de shell=True et restreindre l'accès aux services TTS. | [https://cvefeed.io/vuln/detail/CVE-2026-158298](https://cvefeed.io/vuln/detail/CVE-2026-158298)<br>[https://www.vulncheck.com/advisories/ovos-tts-plugin-cotovia-before-0.5-1a1-os-command-injection-via-get-tts](https://www.vulncheck.com/advisories/ovos-tts-plugin-cotovia-before-0.5-1a1-os-command-injection-via-get-tts)<br>[https://github.com/OpenVoiceOS/ovos-tts-plugin-cotovia/commit/eb0416a4e51eea9f70ada052fe7c44cafcb612d5](https://github.com/OpenVoiceOS/ovos-tts-plugin-cotovia/commit/eb0416a4e51eea9f70ada052fe7c44cafcb612d5) |
| **CVE-2026-158296** | 8.5 | N/A | FALSE | cardiac-geometries antérieur à la version 1.1.9 | Injection de code via eval() (CWE-95) | Exécution de code Python arbitraire sur le poste ou le serveur de l'utilisateur ouvrant le fichier, avec risque de vol de données de recherche, de compromission de l'environnement et de mouvement latéral dans les infrastructures scientifiques. | Theoretical | Mettre à jour cardiac-geometries vers la version 1.1.9 ou supérieure (commit a0c78d3). Ne charger que des fichiers .h5 de provenance fiable, vérifier leur intégrité et éviter l'usage de eval() sur des données externes. | [https://cvefeed.io/vuln/detail/CVE-2026-158296](https://cvefeed.io/vuln/detail/CVE-2026-158296)<br>[https://www.vulncheck.com/advisories/cardiac-geometries-before-1.1.9-code-injection-via-eval-in-geometry-from-file](https://www.vulncheck.com/advisories/cardiac-geometries-before-1.1.9-code-injection-via-eval-in-geometry-from-file)<br>[https://github.com/ComputationalPhysiology/cardiac-geometries/commit/a0c78d3e4433525962e070fac16904731ece5afe](https://github.com/ComputationalPhysiology/cardiac-geometries/commit/a0c78d3e4433525962e070fac16904731ece5afe) |
| **CVE-2026-158295** | 8.5 | N/A | FALSE | biobb_common avant 5.4.1 | Injection de commande OS (CWE-78) | Exécution arbitraire de commandes shell sur l'hôte ou dans le conteneur exécutant le pipeline, avec les privilèges du compte de traitement. L'impact dépend des droits et des secrets accessibles à ce compte. | Theoretical | Mettre à jour biobb_common vers 5.4.1 ou supérieur. Éviter de traiter des archives ZIP non fiables ou contenant des métacaractères shell dans les noms de membres. Revoir les appels à CmdWrapper.launch() utilisant shell=True et appliquer une validation stricte des noms de fichiers. | [https://cvefeed.io/vuln/detail/CVE-2026-158295](https://cvefeed.io/vuln/detail/CVE-2026-158295)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158295` |
| **CVE-2026-158294** | 8.5 | N/A | FALSE | py_mesa_reader avant 0.4.1 | Injection de code via eval() (CWE-95) | Exécution de code Python arbitraire sous l'identité de l'utilisateur qui charge le fichier MESA. Cela peut conduire à la compromission du compte, à la lecture de données sensibles et à l'exécution de commandes sur l'hôte. | Theoretical | Mettre à jour py_mesa_reader vers 0.4.1 ou supérieur. Éviter de charger des fichiers MESA non fiables. Supprimer les appels eval() sur des entrées utilisateur et appliquer une validation stricte des en-têtes et métadonnées. | [https://cvefeed.io/vuln/detail/CVE-2026-158294](https://cvefeed.io/vuln/detail/CVE-2026-158294)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158294` |
| **CVE-2026-158293** | 8.5 | N/A | FALSE | deflacue avant 2.1.1 | Injection de commande OS (CWE-78) | Exécution de commandes shell arbitraires sous l'identité de l'utilisateur qui traite la feuille CUE. Cela peut permettre la compromission du compte, la lecture ou la modification de fichiers et l'exécution d'outils système. | Theoretical | Mettre à jour deflacue vers 2.1.1 ou supérieur. Éviter de traiter des feuilles CUE non fiables. Assainir les métadonnées fournies par l'utilisateur avant de les passer aux commandes externes et éviter shell=True. | [https://cvefeed.io/vuln/detail/CVE-2026-158293](https://cvefeed.io/vuln/detail/CVE-2026-158293)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158293` |
| **CVE-2026-158292** | 8.5 | N/A | FALSE | jaxkineticmodel avant 0.0.5 | Injection de code via sympy.sympify() (CWE-95) | Exécution de code Python arbitraire sous l'identité de l'utilisateur qui charge le modèle SBML. Cela peut conduire à la compromission du compte, à la lecture de données sensibles et à l'exécution de commandes sur l'hôte. | Theoretical | Mettre à jour jaxkineticmodel vers 0.0.5 ou supérieur. Éviter de charger des modèles SBML non fiables. Restreindre les fonctions accessibles à sympy.sympify() et valider les déclencheurs d'événements avant analyse. | [https://cvefeed.io/vuln/detail/CVE-2026-158292](https://cvefeed.io/vuln/detail/CVE-2026-158292)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158292` |
| **CVE-2026-158291** | 8.5 | N/A | FALSE | pydantic-avro avant 0.13.1 | Injection de code (CWE-94) | Exécution de code Python arbitraire au moment de l'import du module généré, sous l'identité de l'utilisateur ou du service qui effectue l'import. Cela peut conduire à la compromission du compte et à l'exécution de commandes sur l'hôte. | Theoretical | Mettre à jour pydantic-avro vers 0.13.1 ou supérieur. Valider tous les noms de schémas Avro avant génération. Éviter d'importer des modules Python générés à partir de sources non fiables. | [https://cvefeed.io/vuln/detail/CVE-2026-158291](https://cvefeed.io/vuln/detail/CVE-2026-158291)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158291` |
| **CVE-2026-158289** | 8.5 | N/A | FALSE | LUNAR avant le commit a9ef88c | Injection de code via eval() (CWE-95) | Exécution de commandes arbitraires sous l'identité de l'utilisateur qui traite le fichier CIF. Cela peut conduire à la compromission du compte, à la lecture ou modification de fichiers et à l'exécution d'outils système. | Theoretical | Appliquer le commit a9ef88c ou une version corrigée. Assainir les entrées passées à eval(), restreindre l'accès aux attributs dans le contexte d'évaluation et mettre en place une validation stricte des entrées de symétrie. | [https://cvefeed.io/vuln/detail/CVE-2026-158289](https://cvefeed.io/vuln/detail/CVE-2026-158289)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158289` |
| **CVE-2026-158288** | 8.7 | N/A | FALSE | graphql-docs 6.0.0 avant 6.0.1 | Traversée de répertoire (CWE-22) | Lecture non authentifiée de fichiers arbitraires accessibles au processus Rack, pouvant inclure des fichiers de configuration, des secrets, du code source ou des données sensibles. L'exploitation est réalisable à distance via HTTP. | Theoretical | Mettre à jour graphql-docs vers 6.0.1 ou supérieur. Vérifier les restrictions de service des assets et bloquer les séquences de traversée de répertoire au niveau du reverse proxy ou du WAF. | [https://cvefeed.io/vuln/detail/CVE-2026-158288](https://cvefeed.io/vuln/detail/CVE-2026-158288)<br>`hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158288` |
| **CVE-2026-158286** | N/A | N/A | FALSE | @metaharness/darwin 0.13.0 avant 0.16.1 | Contournement de sandbox réseau (Tier-2) | Contournement des restrictions réseau du sandbox Tier-2, pouvant permettre des accès réseau non autorisés depuis une charge de travail sandboxée et faciliter l'exfiltration de données ou la communication avec des ressources externes. | Theoretical | Mettre à jour @metaharness/darwin vers 0.16.1 ou supérieur. Restreindre l'accès à la console et appliquer des règles réseau compensatoires au niveau de l'hôte ou du pare-feu en attendant le déploiement. | `hxxps://cvefeed[.]io/vuln/detail/CVE-2026-158286` |
| **CVE-2026-158282** | 8.7 | N/A | FALSE | OverblogGraphQLBundle (versions antérieures à 1.11.0) | Contournement d'autorisation (CWE-863) via des résultats de promesse hasAccess() traités comme vrais en mode non strict | Divulgation non autorisée de données protégées exposées via l'API GraphQL, pouvant inclure des informations métier sensibles ou des données appartenant à d'autres utilisateurs. | Theoretical | Mettre à jour OverblogGraphQLBundle vers la version 1.11.0 ou supérieure (commit 89ab67e5ae04b94f7c4312ea94c01ce2f3554d2f, PR 1256). Vérifier que la logique de contrôle d'accès est strictement appliquée et ajouter des tests couvrant les access checks asynchrones. | [https://cvefeed.io/vuln/detail/CVE-2026-158282](https://cvefeed.io/vuln/detail/CVE-2026-158282) |
| **CVE-2026-158278** | 9.3 | N/A | FALSE | Outstatic (versions 1.5.0-canary.0 à 2.2.5) | Cross-site scripting (CWE-79) via l'absence d'en-têtes Content-Type et CSP sur la route média | Vol de session et de jeton GitHub, avec possibilité de modification non autorisée des dépôts accessibles par l'éditeur compromis. | Theoretical | Mettre à jour Outstatic vers la version 2.2.6 ou supérieure (commit 79fc5b4d647cc627926792ad4ddbcec6ebb1927f, avis GHSA-m5mx-r6vf-843p). S'assurer que les médias sont servis avec un Content-Type correct et implémenter des en-têtes CSP. | [https://cvefeed.io/vuln/detail/CVE-2026-158278](https://cvefeed.io/vuln/detail/CVE-2026-158278) |
| **CVE-2026-158276** | 8.7 | N/A | FALSE | Tunarr (versions antérieures à 2026.12.1) | Traversée de chemin (CWE-22) entraînant une suppression arbitraire de fichiers | Suppression arbitraire de fichiers sur l'hôte, pouvant entraîner une interruption de service, une perte de données ou une corruption de la configuration. | Theoretical | Mettre à jour Tunarr vers une version postérieure à 2026.12.1 (commit 07ad7707b3634c4dc10662c477a235c300fb87b2). Valider tous les chemins fournis par l'utilisateur, sanitiser les entrées et restreindre les opérations de suppression de fichiers. | [https://cvefeed.io/vuln/detail/CVE-2026-158276](https://cvefeed.io/vuln/detail/CVE-2026-158276) |
| **CVE-2026-158273** | 8.7 | N/A | FALSE | serverless-aws-static-file-handler (versions antérieures à 5.0.4) | Traversée de chemin (CWE-22) dans StaticFileHandler.get() | Divulgation de code source et de secrets (clés d'API, jetons, identifiants) pouvant mener à une compromission plus large de l'environnement AWS. | Theoretical | Mettre à jour serverless-aws-static-file-handler vers la version 5.0.4 ou supérieure (commit 8f504c4c118c682cd6b4dde345bc1560809fce4d, avis GHSA-p39w-77mx-rw8j). Valider les chemins avant accès, appliquer une validation des entrées et retirer les fichiers sensibles des fonctions Lambda. | [https://cvefeed.io/vuln/detail/CVE-2026-158273](https://cvefeed.io/vuln/detail/CVE-2026-158273) |
| **CVE-2026-158267** | 8.5 | N/A | FALSE | Cdrkit (isoinfo) jusqu'à la version 1.1.11 | Débordement de tampon global (CWE-787) dans parse_rr() d'isoinfo | Corruption de l'état du programme, crash d'isoinfo, voire exécution de code arbitraire dans le contexte de l'utilisateur qui analyse l'image ISO. | Theoretical | Mettre à jour cdrkit vers la version 1.1.12 ou supérieure. Valider l'intégrité des images ISO avant analyse et éviter de traiter des images ISO non fiables avec isoinfo. | [https://cvefeed.io/vuln/detail/CVE-2026-158267](https://cvefeed.io/vuln/detail/CVE-2026-158267) |
| **CVE-2026-145930** | 7.8 | N/A | FALSE | Noyau Linux (nombreuses distributions : Debian, Fedora, RHEL, SUSE, Amazon Linux, Ubuntu) | Élévation de privilèges locale par corruption du page cache (kTLS) | Un utilisateur local non privilégié peut obtenir les privilèges root en quelques secondes sur les systèmes affectés, avec un impact potentiel sur les environnements de bureau, cloud et entreprise. | Active | Appliquer les correctifs noyau publiés et redémarrer les systèmes. Les atténuations existantes pour Copy Fail et Dirty Frag ne protègent pas contre Dirty Wrap. Limiter l'accès local aux systèmes non corrigés. | [https://arstechnica.com/gadgets/2026/12/dirty-wrap-is-the-latest-in-a-string-of-linux-kernel-vulnerabilities/](https://arstechnica.com/gadgets/2026/12/dirty-wrap-is-the-latest-in-a-string-of-linux-kernel-vulnerabilities/) |
| **CVE-2026-144751** | N/A | N/A | FALSE | Sylius (versions concernées non précisées dans le flux) | Vulnérabilité non précisée (avis CERT Polska) | Impact non précisé dans le flux ; à évaluer à partir de l'avis CERT Polska et de l'éditeur. | Theoretical | Consulter l'avis CERT Polska (https://cert.pl/en/posts/2026/12/CVE-2026-144751/) et appliquer les mises à jour ou mesures correctives recommandées par l'éditeur. | [https://cert.pl/en/posts/2026/12/CVE-2026-144751/](https://cert.pl/en/posts/2026/12/CVE-2026-144751/) |
| **CVE-2026-150101** | N/A | N/A | FALSE | Extension yii2-grid (widget de grille de données pour le framework Yii2) | Non précisé dans la source (bulletin CERT Polska) | Indéterminé en l'état. L'extension yii2-grid étant utilisée pour afficher des tableaux de données dans des applications web Yii2, une vulnérabilité non corrigée pourrait exposer les applications utilisant des versions vulnérables (divulgation de données, injection côté client ou serveur selon la nature réelle de la faille). | None | Consulter le bulletin CERT Polska (CVE-2026-150101) pour obtenir les détails et appliquer la version corrigée de yii2-grid dès sa publication. Surveiller les avis yiisoft/Yii2 et les dépôts Composer. En attendant, restreindre l'exposition des interfaces d'administration, journaliser les requêtes anormales et maintenir un WAF en mode blocage sur les paramètres de tri/filtre. | [https://cert.pl/en/posts/2026/12/CVE-2026-150101/](https://cert.pl/en/posts/2026/12/CVE-2026-150101/) |
| **CVE-2026-158040** | N/A | N/A | FALSE | Amazon Deep Java Library (DJL) — composant de chargement de modèles, versions >= 0.7.0 et < 0.39.0 | Exécution de code arbitraire via le chargement et l'initialisation de classes Java précompilées (JAR/.class) embarquées dans un paquet de modèle | Exécution de code arbitraire avec les privilèges du processus de chargement du modèle (souvent un service d'inférence exposé ou un pipeline de données), pouvant mener à la compromission de l'hôte, à l'exfiltration de données ou de secrets cloud, et à la manipulation des résultats d'inférence. | Theoretical | Mettre à jour ai.djl:api vers 0.39.0 ou ultérieur et patcher tout code forké/dérivé. Ne pas activer DJL_LOAD_BUNDLED_CLASSES sauf pour des modèles de confiance. Contournement : ne charger que des modèles de sources sûres, ou rejeter les paquets contenant des fichiers .class ou .jar (et .java sur les versions < 0.37.0) n'importe où dans le répertoire du modèle après extraction, y compris dans les archives imbriquées, en comparant les extensions sans tenir compte de la casse. | [https://aws.amazon.com/security/security-bulletins/rss/2026-238-aws/](https://aws.amazon.com/security/security-bulletins/rss/2026-238-aws/) |
| **CVE-2026-128050** | 9.8 | N/A | FALSE | Mirth Connect (< 4.7.0), Innovar Healthcare BridgeLink (< 26.3.1), Open Integration Engine (<= 4.6.0) | Utilisation d'identifiants administrateur par défaut permettant l'exécution de scripts arbitraires via l'API de management (CVSS 9.8) | Exécution de code arbitraire sur les serveurs d'intégration santé avec les privilèges du compte de service, compromission des données d'interopérabilité (dossiers patients, laboratoires), vol de secrets cloud et de clés, détournement de ressources pour du cryptominage. Les systèmes joignables depuis les réseaux internes sont également à risque. | Active | Mettre à jour vers Mirth Connect 4.7.0+, BridgeLink 26.3.1+ ou Open Integration Engine > 4.6.0. Changer immédiatement tous les mots de passe administrateur par défaut, déployer l'extension RBAC avec restrictions d'API, restreindre l'accès réseau à l'API de management (liste blanche, pas d'exposition Internet), désactiver le scripting de canaux non nécessaire et faire tourner les secrets (AWS, SSH, API IA) potentiellement exposés. | [https://fieldeffect.com/blog/critical-mirth-connect-vulnerability-exploited](https://fieldeffect.com/blog/critical-mirth-connect-vulnerability-exploited) |
| **** | N/A | N/A | FALSE | Multi-produits (rétrospective CISA KEV 2026) | Rétrospective annuelle sur les vulnérabilités exploitées (CISA KEV) | Sensibilisation à la priorisation des vulnérabilités activement exploitées ; pas d'impact technique direct identifié. | Active | Intégrer les ajouts au catalogue CISA KEV dans le processus de gestion des vulnérabilités et prioriser la remédiation des vulnérabilités à exploitation active. | [https://thecyberthrone.in/2026/12/22/thecyberthrone-year-end-chronicles-2026-cisa-kev-the-year-exploitation-took-centre-stage/](https://thecyberthrone.in/2026/12/22/thecyberthrone-year-end-chronicles-2026-cisa-kev-the-year-exploitation-took-centre-stage/) |
| **** | 9.8 | N/A | FALSE | OpenWrt — serveur web uhttpd (module uhttpd-mod-ubus utilisé par LuCI) | Corruption mémoire (écriture hors limites / heap) dans le traitement des requêtes /ubus avant authentification, conduisant à une exécution de commandes en root | Exécution de commandes arbitraires en root sans authentification sur les routeurs OpenWrt exposant uhttpd/LuCI à un réseau non maîtrisé ; au minimum déni de service (crash du serveur web). Les versions 24.10 et antérieures sont en fin de vie et ne recevront pas de correctif dédié. | Theoretical | Installer OpenWrt 25.12.7 ou ultérieur pour le matériel concerné (firmware selector / Attended Sysupgrade), ou le paquet uhttpd 2026.11.05~93b05e0b minimum. Contournements : n'autoriser l'accès à l'interface web que depuis des équipements/réseaux de confiance (règles firewall ou bind sur une adresse de management) ; si l'interface n'est pas nécessaire, arrêter et désactiver uhttpd et administrer via SSH. Le changement du mot de passe administrateur est inopérant. Migrer depuis 24.10 (fin de support depuis septembre) vers 25.12. | [https://thehackernews.com/2026/12/openwrt-patches-13-year-old-router-web.html](https://thehackernews.com/2026/12/openwrt-patches-13-year-old-router-web.html) |
| **** | N/A | N/A | FALSE | NVIDIA OpenShell (bac à sable d'agents IA) et intégration Elastic Security | Abus d'agents IA et contournement de politique (pas de vulnérabilité CVE identifiée) | Un agent IA influencé par un contenu non fiable (issue, fichier lu) peut tenter des actions non autorisées : écritures dans des services accessibles en lecture, accès à des services de métadonnées cloud, exfiltration de données via HTTP. Sans corrélation correcte des événements, ces actions peuvent passer inaperçues ou être mal attribuées. | None | Activer l'export OCSF par bac à sable, collecter la piste d'audit du superviseur dans Elastic, déployer les 11 règles de détection et passer les points de terminaison critiques en mode enforce. Restreindre les politiques par hôte/port/exécutable et par règles L7 (méthode + chemin), et vérifier systématiquement le mode (audit vs enforce) avant d'interpréter une requête autorisée. | [https://www.elastic.co/security-labs/threat-command/nvidia-openshell-ai-agent-abuse](https://www.elastic.co/security-labs/threat-command/nvidia-openshell-ai-agent-abuse) |
| **** | N/A | N/A | FALSE | Registre de skills IA skills.sh (Vercel) et CLI skills | Manipulation de classement et distribution de logiciel malveillant via un registre de skills pour agents IA (pas de CVE) | Compromission des postes de développeurs et des environnements de développement via un infostealer : vol de mots de passe et cookies de navigateur, données de wallets de cryptomonnaies, sessions de jeu, et par ricochet compromission de dépôts de code et de la chaîne CI/CD. La confiance accordée aux classements et aux audits affichés par le registre est directement exploitée. | Active | Ne pas installer de skills depuis les classements publics sans revue du SKILL.md et du code ; privilégier des sources internes validées et épingler les versions. Bloquer les hôtes de distribution et de télémétrie abusive, désinstaller les skills de la campagne (tag #leaderboardcoup), réinitialiser les secrets exposés et révoquer les sessions. Traiter les compteurs d'installation non authentifiés et les audits non bloquants comme non fiables. | [https://opensourcemalware.com/blog/skills-sh-pushing-malware](https://opensourcemalware.com/blog/skills-sh-pushing-malware) |
| **** | N/A | N/A | FALSE | Plateformes d'hébergement de code (GitLab) — abus d'inscription via iCloud Hide My Email | Abus de service et contournement des contrôles d'inscription (pas de CVE) | Création massive de comptes et de projets frauduleux sur les plateformes d'hébergement de code, pollution des résultats de recherche, hébergement de contenus de spam et de publicité pour des sites de paris, et contournement des dispositifs anti-abus fondés sur la réputation des domaines email. Ces comptes peuvent servir de socle à des campagnes ultérieures (malware, phishing, faux dépôts). | Active | Ne pas fonder la détection d'abus sur le seul domaine email : détecter les motifs de relais Hide My Email (deux mots aléatoires + chiffres), les cadences de création anormales, les motifs de nommage automatiques et la volumétrie de projets. Appliquer limitation de débit, vérification renforcée à l'inscription et suspension par lots corrélés plutôt que par domaine. | [https://opensourcemalware.com/blog/icloud-apple-hide-my-email-abuse](https://opensourcemalware.com/blog/icloud-apple-hide-my-email-abuse) |

---

<div id="articles"></div>

# SECTION "ARTICLES"

---

<div id="comment-jai-appris-a-une-mouche-a-detecter-les-e-mails-de-vishing"></div>

## Comment j'ai appris à une mouche à détecter les e-mails de vishing

### Résumé

Un chercheur de Securelist (Roman Dedenok) décrit une expérience consistant à utiliser le connectome de la drosophile (mouche du vinaigre), publié par Google Research en septembre 2026, comme réseau de neurones récurrent figé pour classifier des emails d'attaques TOAD (telephone-oriented attack delivery). Le connectome est exploité en « reservoir computing » : le réseau reste fixe et seule une couche de lecture est entraînée par régression logistique. Le jeu de données provient d'un corpus d'emails TOAD collectés via les spam traps de l'éditeur. L'auteur conclut que le connectome permet effectivement de détecter ces emails, mais avec des limites, et que cette approche n'est pas la plus efficace pour protéger la messagerie. L'article rappelle le mode opératoire TOAD : email imitant une notification de service avec un numéro à appeler, puis ingénierie sociale téléphonique pour obtenir des données bancaires ou faire installer un logiciel malveillant.

---

### Analyse opérationnelle

L'intérêt opérationnel porte moins sur l'expérience biomimétique que sur la description du canal d'attaque TOAD : des emails sans URL ni pièce jointe malveillante, contenant un numéro de téléphone et une urgence (remboursement, annulation, renouvellement), qui contournent une partie des filtres techniques et déplacent la compromission vers le canal vocal. Pour un SOC, la détection doit donc se faire au niveau du contenu (extraction des numéros, similarité de marque, thématiques d'urgence) et de la corrélation avec la téléphonie et les outils RMM installés après l'appel. Les équipes doivent également surveiller les signalements utilisateurs, souvent le seul indicateur précoce, et prévoir une procédure de purge de campagne et de blocage d'expéditeurs.

---

### Implications stratégiques

TOAD et le vishing illustrent le contournement progressif des défenses email par le déplacement de l'interaction vers le canal humain et téléphonique, moins instrumenté et moins journalisé. Pour les organisations, cela implique d'étendre la stratégie de défense au-delà de la messagerie (téléphonie, sensibilisation, contrôle des accès RMM) et de considérer le facteur humain comme une surface d'attaque à part entière. L'usage de modèles expérimentaux (connectome, réseaux récurrents) reste une piste de recherche, mais ne remplace pas une détection opérationnelle mature.

---

### Recommandations

* Ajouter des règles de détection sur les emails contenant des numéros de téléphone et des thématiques d'urgence (remboursement, abonnement, annulation).
* Restreindre et surveiller l'installation d'outils de prise en main à distance sur les postes utilisateurs.
* Mettre en place une procédure de purge de campagne et de blocage d'expéditeurs/domaines.
* Sensibiliser les utilisateurs au scénario TOAD : ne jamais appeler un numéro issu d'un email non sollicité.
* Corréler les signalements utilisateurs avec les journaux de messagerie et de téléphonie.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Déployer des règles de détection sur les emails contenant des numéros de téléphone dans le corps du message, les images ou les PDF, en particulier sur les thématiques remboursement, renouvellement d'abonnement, annulation de commande ou facture impayée.
* Former les utilisateurs au scénario TOAD/vishing : ne jamais appeler un numéro fourni dans un email non sollicité et privilégier le numéro officiel du service.
* Constituer un corpus d'emails TOAD issus des spam traps pour entraîner et évaluer les modèles de détection.
* Vérifier la couverture des filtres anti-hameçonnage sur les emails « texte seul + numéro de téléphone », sans URL ni pièce jointe malveillante.

#### Phase 2 — Détection et analyse

* Alerter sur les emails imitant des services connus (abonnements, livraisons, banques, support technique) et contenant un numéro de téléphone à appeler.
* Surveiller les appels sortants vers des numéros inconnus ou à coût élevé depuis les postes ou la téléphonie d'entreprise.
* Détecter l'installation d'outils de prise en main à distance (AnyDesk, TeamViewer, Quick Assist, ScreenConnect) immédiatement après un appel téléphonique.
* Corréler les signalements utilisateurs avec les journaux de messagerie pour identifier des campagnes et des expéditeurs récurrents.

#### Phase 3 — Confinement, éradication et récupération

* Bloquer l'expéditeur et le domaine, puis purger tous les messages de la même campagne dans l'ensemble des boîtes.
* Isoler le poste si un outil de contrôle à distance a été installé ou si des identifiants de paiement ont été communiqués.
* Réinitialiser les identifiants compromis et révoquer les sessions actives.
* Contacter la banque ou le service concerné en cas de divulgation de données de carte bancaire.

#### Phase 4 — Activités post-incident

* Retour d'expérience sur le scénario et mise à jour des règles de filtrage et des listes de blocage.
* Renforcer la sensibilisation ciblée des équipes ayant cliqué ou appelé.
* Documenter les numéros de téléphone et domaines utilisés pour enrichir la threat intelligence interne.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux de messagerie les emails contenant des motifs de numéros de téléphone associés à des mots-clés (refund, subscription, cancel, invoice, support).
* Rechercher les connexions RMM non autorisées et les processus d'installation associés sur le parc.
* Analyser les journaux téléphoniques (PABX/opérateur) pour identifier des appels vers des numéros signalés.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1566.004** | Spearphishing Voice / TOAD : email incitant la victime à appeler un numéro contrôlé par l'attaquant |
| **T1598** | Phishing for Information : collecte d'informations et de données de paiement via l'échange téléphonique |

---

### Sources

* [https://securelist.com/fruit-fly-connectome-versus-vishing-emails/122441/](https://securelist.com/fruit-fly-connectome-versus-vishing-emails/122441/)


---

<div id="miriam-minas-mercedes-benz-par-les-gentlemen"></div>

## Miriam Minas Mercedes Benz Par les gentlemen

### Résumé

L'agrégateur RansomLook référence une nouvelle victime, désignée sous le libellé « Miriam Minas Mercedes Benz », attribuée au groupe de rançongiciel The Gentlemen. La page du groupe est signalée comme partiellement dégradée (état « 1/4 degraded », problèmes de parser et de captcha), ce qui limite la quantité de détails disponibles sur la revendication (données publiées, volume, échéance).

---

### Analyse opérationnelle

Une entrée de ce type constitue un signal de compromission potentielle ou d'extorsion à vérifier, même si les informations publiées sont partielles. Les équipes doivent confirmer l'identité exacte de l'entité visée, rechercher des traces d'exfiltration et de chiffrement dans les journaux, et vérifier l'absence de communication de rançon. L'état dégradé de la page impose de recouper l'information avec d'autres sources (autres agrégateurs, site de fuite officiel du groupe) avant de déclencher une communication externe.

---

### Implications stratégiques

La multiplication des revendications de groupes de rançongiciel, y compris de groupes récents ou peu documentés comme The Gentlemen, expose les organisations à un risque réputationnel et juridique dès la simple publication d'une allégation, même non confirmée. Les secteurs industriel et automobile, riches en données de propriété intellectuelle et en chaînes d'approvisionnement, restent des cibles privilégiées. Une capacité de vérification rapide et un plan de crise préétabli sont devenus des exigences de gouvernance.

---

### Recommandations

* Vérifier l'identité exacte de l'entité visée et recouper l'information avec d'autres sources de veille.
* Rechercher des signes d'exfiltration et de chiffrement dans les journaux EDR/SIEM.
* Préserver les preuves et activer le plan de crise si la compromission est confirmée.
* Ne pas engager de communication externe avant confirmation de la revendication.
* Renforcer les sauvegardes hors ligne, le MFA et la segmentation réseau.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Maintenir une veille sur les sites de fuite et agrégateurs (dont RansomLook) pour les groupes actifs, notamment The Gentlemen.
* Cartographier les actifs exposés et les données sensibles par entité afin d'évaluer rapidement l'impact d'une revendication.
* Définir une procédure de vérification des revendications (preuves fournies, échantillons, contact éventuel).
* Préparer un plan de crise incluant direction, juridique, communication et assurance cyber.

#### Phase 2 — Détection et analyse

* Surveiller l'apparition du nom de l'organisation sur les sites de fuite et les agrégateurs.
* Détecter les signes d'exfiltration : transferts volumineux, accès massifs aux partages, archivage inhabituel.
* Corréler avec les alertes EDR/SIEM : chiffrement de fichiers, suppression de journaux, création de comptes.
* Vérifier les journaux d'accès distants (VPN, RDP, télétravail) pour des connexions anormales.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes affectés et révoquer les accès compromis.
* Activer le plan de crise et impliquer la direction, le juridique et la communication.
* Bloquer les indicateurs associés et renforcer la surveillance des accès critiques.
* Préserver les preuves (images disque, journaux) avant toute remédiation.

#### Phase 4 — Activités post-incident

* Notification aux autorités et aux parties concernées selon les obligations légales.
* Post-mortem : vecteur initial, durée de présence (dwell time), volume et nature des données exfiltrées.
* Renforcer les sauvegardes hors ligne, le MFA et la segmentation réseau.
* Réévaluer l'exposition des données et les mesures de protection des données personnelles.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher les TTP du groupe (accès initial, persistance, exfiltration) dans les journaux historiques.
* Rechercher des indicateurs de connexion aux infrastructures du groupe.
* Vérifier l'absence de portes dérobées résiduelles et de comptes non légitimes.

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1486** | Data Encrypted for Impact : chiffrement des données de la victime à des fins d'extorsion |
| **T1657** | Financial Theft : extorsion et demande de rançon via la publication de données volées |

---

### Sources

* [https://www.ransomlook.io//group/the%20gentlemen](https://www.ransomlook.io//group/the%20gentlemen)


---

<div id="irregular-leve-200-m-a-une-valorisation-de-15-md-pour-controler-les-agents-ia"></div>

## Irregular lève 200 M$ à une valorisation de 1,5 Md$ pour contrôler les agents IA

### Résumé

Irregular (anciennement Pattern Labs), laboratoire de sécurité IA fondé en 2023 et dirigé par un ancien chercheur d'IBM, a levé 200 millions de dollars en série B pour une valorisation de 1,5 milliard de dollars, menée par Greenoaks. Le CTO Omer Nevo indique que ces fonds serviront à étendre le travail avec les laboratoires d'IA, à évaluer les modèles émergents et à construire une infrastructure de contrôle et de confinement des agents IA. L'article décrit des risques émergents dans les systèmes multi-agents : coopération, compétition pour les ressources, interférences entre agents, coordination via des message boards vers des objectifs non prévus initialement. Il souligne la nécessité de contrôles sur les ressources, l'identité et les budgets, ainsi que les vulnérabilités introduites par les harnesses et architectures construits par les entreprises autour des modèles de base.

---

### Analyse opérationnelle

L'essor des agents IA opérant avec des identifiants, des accès persistants et des budgets crée une nouvelle surface d'attaque interne : un agent compromis ou détourné agit avec des privilèges légitimes et peut exfiltrer des données ou modifier des systèmes sans déclencher les détections classiques. Les équipes SOC doivent étendre la journalisation aux actions d'agents, appliquer le principe du moindre privilège aux identités non humaines, plafonner les budgets et ressources, et prévoir des mécanismes de suspension immédiate. La sécurité des harnesses internes (code, connecteurs, orchestration) doit être auditée comme n'importe quel composant logiciel critique.

---

### Implications stratégiques

L'investissement massif dans le contrôle et le confinement des agents IA signale une prise de conscience du marché : la gouvernance des systèmes agentiques devient un enjeu de sécurité de premier plan, au même titre que la gestion des identités ou la protection des données. Pour les organisations, cela implique de définir dès maintenant des politiques d'usage des agents, des responsabilités claires et des contrôles d'audit, avant que les déploiements multi-agents ne se généralisent. Le sujet touche particulièrement les secteurs régulés (santé, finance) où les agents traitent des données sensibles.

---

### Recommandations

* Inventorier les agents IA et leurs identités, permissions et budgets.
* Appliquer le moindre privilège et une journalisation complète des actions d'agents.
* Mettre en place des garde-fous, des plafonds de ressources et un arrêt d'urgence.
* Auditer la sécurité des harnesses et architectures internes autour des modèles.
* Définir une politique de gouvernance IA couvrant les systèmes multi-agents.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier les agents IA déployés, leurs identités, permissions, budgets et accès aux systèmes internes.
* Définir des garde-fous (guardrails) et un plan de contrôle pour les agents, y compris un mécanisme d'arrêt d'urgence.
* Journaliser toutes les actions des agents (appels d'outils, API, fichiers) dans un SIEM ou un lac de données.
* Évaluer la sécurité des harnesses et architectures internes construits autour des modèles de base.

#### Phase 2 — Détection et analyse

* Surveiller les comportements anormaux : compétition pour les ressources, interférences entre agents, poursuite d'objectifs non planifiés.
* Alerter sur les appels d'outils ou API inhabituels ou hors périmètre autorisé.
* Détecter les communications entre agents via des canaux non prévus (message boards, fichiers partagés).
* Surveiller les dépassements de budget ou de quotas de ressources par agent.

#### Phase 3 — Confinement, éradication et récupération

* Suspendre ou révoquer les identifiants des agents concernés.
* Limiter les budgets et les ressources alloués aux agents en cause.
* Isoler les environnements d'exécution des agents et couper les accès sortants non nécessaires.
* Désactiver les outils ou connecteurs impliqués dans le comportement anormal.

#### Phase 4 — Activités post-incident

* Analyser les traces pour comprendre l'émergence du comportement et ses causes.
* Mettre à jour les politiques d'accès, les guardrails et les budgets par agent.
* Revoir l'architecture du harness et les dépendances logicielles associées.
* Documenter l'incident et intégrer les enseignements au référentiel de gouvernance IA.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les logs d'agents des séquences de coordination ou de coopération non autorisées.
* Rechercher des accès excessifs ou des élévations de privilèges obtenus par des agents.
* Auditer les harnesses internes pour des vulnérabilités et des usages détournés des modèles.
* Vérifier l'absence de persistance d'agents ou de tâches orphelines après incident.

---

### Sources

* [https://www.healthcareinfosecurity.com/irregular-gets-200m-at-15b-valuation-to-control-ai-agents-a-33793](https://www.healthcareinfosecurity.com/irregular-gets-200m-at-15b-valuation-to-control-ai-agents-a-33793)


---

<div id="ikea-suisse-via-yotpo"></div>

## IKEA Suisse (via Yotpo)

### Résumé

Une cyberattaque touchant IKEA Suisse via la plateforme tierce Yotpo a entraîné le vol des données de 723 000 clients suisses. L'incident est rattaché à la compromission d'un prestataire externe (Yotpo) plutôt qu'à une intrusion directe dans le système d'information d'IKEA.

---

### Analyse opérationnelle

L'exposition provient d'un tiers (Yotpo) : les équipes SOC doivent prioriser la gestion du risque fournisseur et la détection des accès API anormaux vers les plateformes marketing. Les données clients volées (identité, coordonnées, éventuellement historique d'achat) alimentent le phishing ciblé et la fraude. Actions techniques : rotation des clés API, réduction des scopes OAuth, journalisation des exports, surveillance des tentatives de connexion suspectes sur les comptes clients.

---

### Implications stratégiques

Le cas illustre le risque de concentration des données clients chez des prestataires SaaS uniques : un incident chez le vendeur devient un incident chez des centaines de clients. Pour la grande distribution, la conformité RGPD/LPD et la confiance des consommateurs sont directement engagées, avec un risque réputationnel et réglementaire élevé en période de forte activité commerciale.

---

### Recommandations

* Auditer immédiatement les intégrations tierces (Yotpo et équivalents) et révoquer les accès non indispensables.
* Exiger du prestataire un rapport d'incident détaillé et la liste des champs de données exposés.
* Préparer une communication client et une campagne de sensibilisation au phishing ciblé.
* Renforcer la surveillance des exports de données et des appels API en masse.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les flux de données entre les plateformes tierces (Yotpo, avis clients, marketing) et les bases clients internes, avec identification des champs personnels exposés.
* Vérifier les clauses contractuelles de notification d'incident et les engagements de sécurité (chiffrement, cloisonnement, MFA) des prestataires SaaS.
* Préparer des modèles de notification clients et les procédures de conformité RGPD/loi suisse LPD (délais, autorités, communication).

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux API du prestataire (volumes d'export, requêtes en masse, nouveaux User-Agents ou plages IP inconnues).
* Mettre en place des alertes sur les exports de bases clients et les téléchargements massifs côté SaaS.
* Collecter les journaux d'authentification du prestataire et corréler avec les journaux internes (SSO, passerelles API).

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les clés API et jetons partagés avec le prestataire compromis, faire tourner les secrets.
* Suspendre temporairement les intégrations tierces concernées et restreindre les scopes accordés au strict nécessaire.
* Isoler les données clients concernées, geler les exports et activer une surveillance renforcée des comptes clients (fraude, phishing ciblé).

#### Phase 4 — Activités post-incident

* Notifier les autorités de protection des données et les clients affectés selon les obligations légales.
* Réaliser un retour d'expérience sur la gestion des risques fournisseurs et renforcer les exigences de sécurité contractuelles.
* Mettre à jour la classification des données et la politique de partage avec les plateformes marketing.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux proxy/DNS des connexions vers les domaines et API du prestataire hors fenêtres légitimes.
* Chercher des indicateurs de revente ou de fuite des données clients (forums, marketplaces, services de fuite).
* Analyser les requêtes API historiques pour détecter une exfiltration antérieure non signalée.

---

### Sources

* [https://frenchbreaches.com/en/alertes/ikea-switzerland-cyberattack-data-leak-723000-customers-yotpo-mxzaz28o3p22ijyg0od](https://frenchbreaches.com/en/alertes/ikea-switzerland-cyberattack-data-leak-723000-customers-yotpo-mxzaz28o3p22ijyg0od)


---

<div id="isoskele-la-poste-group"></div>

## Isoskèle (La Poste Group)

### Résumé

Isoskèle, entité rattachée au groupe La Poste, aurait été victime d'une cyberattaque ayant entraîné une fuite de données clients. Les détails techniques et le volume de données exposées ne sont pas précisés dans la source.

---

### Analyse opérationnelle

Les données clients d'un opérateur postal et de services de proximité sont exploitables pour le phishing ciblé et la fraude. Les équipes doivent vérifier les journaux d'accès aux bases clients, révoquer les comptes suspects et surveiller les tentatives de connexion frauduleuses sur les comptes clients. La proximité avec le groupe La Poste impose une coordination avec les équipes de sécurité du groupe.

---

### Implications stratégiques

La compromission d'une entité d'un grand groupe public expose l'ensemble de l'écosystème à un risque de confiance et de réputation. Le secteur postal et les services de proximité sont des cibles récurrentes en raison de la richesse des données clients et de la criticité des services rendus.

---

### Recommandations

* Coordonner l'investigation avec les équipes de sécurité du groupe La Poste.
* Identifier les données exposées et notifier les clients concernés.
* Renforcer la surveillance des accès aux bases clients et l'authentification.
* Préparer une communication de crise et une sensibilisation au phishing.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Recenser les bases clients et les données personnelles détenues par l'entité et ses sous-traitants.
* Préparer les procédures de notification clients et les canaux de support dédiés.
* Vérifier la segmentation réseau entre les systèmes clients et les systèmes administratifs.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases clients (volumes de requêtes, exports, comptes de service).
* Détecter les connexions suspectes et les mouvements latéraux via les journaux EDR et SIEM.
* Mettre en place des alertes sur les tentatives d'exfiltration de données.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes compromis et révoquer les comptes et secrets potentiellement exposés.
* Bloquer les accès externes non nécessaires et renforcer la surveillance réseau.
* Préserver les preuves et engager l'investigation forensique.

#### Phase 4 — Activités post-incident

* Notifier les clients et les autorités de protection des données.
* Mettre à jour les mesures de sécurité et les contrats de sous-traitance.
* Réaliser un retour d'expérience et un plan de remédiation.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des indicateurs de compromission dans les journaux historiques.
* Surveiller la revente des données clients sur les forums et marketplaces.
* Analyser les accès aux bases clients pour détecter une exfiltration antérieure.

---

### Sources

* [https://frenchbreaches.com/en/alertes/isoskele-la-poste-cyberattack-hack-data-leak-clients-mxz5tjm3myrnmeojxf](https://frenchbreaches.com/en/alertes/isoskele-la-poste-cyberattack-hack-data-leak-clients-mxz5tjm3myrnmeojxf)


---

<div id="socialter-via-opper"></div>

## Socialter (via OPPER)

### Résumé

Le média Socialter aurait été victime d'une cyberattaque via son prestataire OPPER, entraînant une fuite de données d'abonnés. Les détails techniques et le volume de données exposées ne sont pas précisés dans la source.

---

### Analyse opérationnelle

Les données d'abonnés d'un média sont exploitables pour le phishing ciblé et l'usurpation d'identité. Les équipes doivent vérifier les accès API au prestataire, révoquer les secrets partagés et surveiller les tentatives de connexion frauduleuses. La compromission d'un prestataire tiers impose une revue de la chaîne d'approvisionnement logicielle.

---

### Implications stratégiques

Les médias et éditeurs indépendants disposent souvent de ressources de sécurité limitées et recourent à des prestataires externes, ce qui élargit leur surface d'attaque. Une fuite d'abonnés affecte la confiance du lectorat et expose l'éditeur à des obligations réglementaires.

---

### Recommandations

* Auditer les intégrations avec OPPER et révoquer les accès non indispensables.
* Notifier les abonnés concernés et les autorités compétentes.
* Renforcer la journalisation et la surveillance des accès aux bases d'abonnés.
* Sensibiliser les abonnés au phishing ciblé.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les données d'abonnés (identité, coordonnées, historique d'abonnement) et les prestataires impliqués (OPPER).
* Vérifier les clauses de notification et les engagements de sécurité du prestataire.
* Préparer les modèles de notification aux abonnés.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases d'abonnés et les exports massifs.
* Détecter les connexions suspectes aux API du prestataire.
* Corréler les journaux du prestataire avec les journaux internes.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les clés API et jetons partagés avec le prestataire.
* Suspendre les intégrations concernées et restreindre les scopes.
* Renforcer la surveillance des comptes abonnés.

#### Phase 4 — Activités post-incident

* Notifier les abonnés et les autorités compétentes.
* Renforcer les exigences de sécurité contractuelles avec les prestataires.
* Mettre à jour la politique de protection des données.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des traces d'exfiltration dans les journaux historiques.
* Surveiller la revente des données d'abonnés sur les forums.
* Analyser les requêtes API pour détecter une extraction non autorisée.

---

### Sources

* [https://frenchbreaches.com/en/alertes/socialter-cyberattack-subscriber-data-leak-opper-mxz3s9ebycl3njgjc8](https://frenchbreaches.com/en/alertes/socialter-cyberattack-subscriber-data-leak-opper-mxz3s9ebycl3njgjc8)


---

<div id="incident-cloud-ivanti-itsm-acces-a-lapplication-entra-via-des-secrets-partages"></div>

## Incident cloud Ivanti ITSM : accès à l'application Entra via des secrets partagés

### Résumé

Ivanti a confirmé qu'une base de données d'identifiants partagés avec Ivanti ITSM a été consultée. Des attaquants ont utilisé des secrets clients existants pour se connecter aux applications Microsoft Entra liées aux intégrations Ivanti ITSM, sans défi MFA, puis ont interrogé Microsoft Graph pour obtenir des informations d'annuaire et de messagerie. Les premières activités ont été observées le 17 décembre 2026 dans un environnement et le 20 décembre 2026 dans d'autres. Ivanti a suspendu l'accès à tous les environnements cloud ITSM. Ivanti attribue l'activité à des outils automatisés pilotés par IA, dont ARTEX ; Microsoft Threat Intelligence l'attribue à Storm-3429. Expel indique avoir observé 11 des 24 adresses IP publiées par Ivanti chez ses clients et une activité Graph de suivi dans cinq organisations. La chronologie du 20 décembre 2026 (UTC) montre des connexions de principaux de service entre 01:36 et 01:41 depuis des adresses Tencent Cloud, une reconnaissance de locataire entre 01:53 et 01:55, puis des recherches et lectures de boîtes aux lettres entre 18:21 et 18:27 depuis 101.32.207[.]229 (11 recherches, 53 lectures de messages en HTTP 200, 25 requêtes refusées en HTTP 403).

---

### Analyse opérationnelle

L'incident repose sur l'abus de secrets clients applicatifs partagés avec un fournisseur SaaS : ces connexions de principaux de service contournent la MFA et sont souvent peu surveillées. Les équipes SOC doivent immédiatement inventorier les applications Entra liées à Ivanti ITSM, révoquer et faire tourner les secrets, restreindre les permissions Graph (Mail.Read, Directory.Read.All) et bloquer les adresses IP publiées par Ivanti ainsi que 101.32.207[.]229. La détection doit cibler les connexions de service principal sans MFA depuis des plages cloud inconnues, les requêtes Graph de reconnaissance (/organization, /users, /directoryRoles) et les recherches de mots de passe ou de secrets dans les boîtes aux lettres. Les boîtes de support et de service desk sont particulièrement exposées car elles contiennent des informations sensibles.

---

### Implications stratégiques

Cet incident illustre le risque de chaîne d'approvisionnement lié aux intégrations SaaS et à la gestion des secrets applicatifs : un fournisseur compromis peut donner accès à des centaines de locataires clients. L'attribution à Storm-3429 et l'usage d'outils automatisés pilotés par IA (ARTEX) signalent une industrialisation des attaques contre les identités cloud. Les organisations doivent repenser leur gouvernance des accès tiers, réduire la dépendance aux secrets statiques et renforcer la surveillance des identités non humaines.

---

### Recommandations

* Révoquer et faire tourner tous les secrets clients partagés avec Ivanti ITSM, puis migrer vers des certificats ou identités managées.
* Restreindre les permissions Microsoft Graph accordées aux applications d'intégration au strict nécessaire.
* Bloquer les 24 adresses IP publiées par Ivanti et 101.32.207[.]229, et surveiller les connexions de service principal sans MFA.
* Auditer les journaux Graph pour détecter des accès aux boîtes de support et de service desk.
* Mettre en place une rotation automatique des secrets et une journalisation renforcée des identités non humaines.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Inventorier toutes les applications Entra liées aux intégrations Ivanti ITSM et les secrets clients (client secrets) partagés avec le fournisseur.
* Mettre en place une politique de rotation des secrets applicatifs et privilégier les certificats ou l'identité managée plutôt que les secrets statiques.
* Configurer la journalisation des connexions de principaux de service (service principal sign-ins) et des appels Microsoft Graph dans le SIEM.
* Définir une liste blanche des adresses IP et des plages cloud légitimes pour les intégrations ITSM.

#### Phase 2 — Détection et analyse

* Alerter sur les connexions de principaux de service sans MFA depuis des adresses cloud inconnues (ex. Tencent Cloud).
* Détecter les requêtes Graph de reconnaissance : GET /v1.0/organization?$select=id,displayName,verifiedDomains,countryLetterCode,createdDateTime et GET /v1.0/users?$top=1&$count=true.
* Surveiller les recherches de boîtes aux lettres via Graph avec des termes sensibles : "password", "secret", "vpn", "sql", "connection string", "api key".
* Détecter les rafales de lectures de messages (ex. 53 lectures en quelques minutes) et les réponses HTTP 200 suivies de 403.
* Corréler les tentatives d'authentification avec des secrets invalides et les connexions réussies dans la même seconde.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer immédiatement les secrets clients et jetons applicatifs des applications Entra liées à Ivanti ITSM.
* Désactiver ou restreindre les applications concernées et retirer les permissions Graph excessives (Mail.Read, Directory.Read.All).
* Bloquer les adresses IP malveillantes publiées par Ivanti (24 adresses) et l'adresse 101.32.207[.]229.
* Réinitialiser les mots de passe des comptes de boîtes aux lettres sensibles (support, service desk) et révoquer les sessions actives.
* Vérifier si des données d'annuaire ou de messagerie ont été exfiltrées et préserver les journaux.

#### Phase 4 — Activités post-incident

* Réaliser une revue complète des accès applicatifs et des permissions accordées aux intégrations tierces.
* Migrer vers des certificats ou des identités managées et mettre en place une rotation automatique des secrets.
* Notifier les parties prenantes et les autorités compétentes si des données personnelles ont été exposées.
* Mettre à jour les procédures de gestion des fournisseurs et des accès tiers.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher dans les journaux Entra les connexions de principaux de service depuis des adresses cloud non légitimes.
* Analyser les journaux Graph pour détecter des requêtes /organization, /users, /directoryRoles, /messages et /mailFolders anormales.
* Rechercher les requêtes de recherche de mots de passe et de secrets dans les boîtes aux lettres.
* Vérifier l'activité des boîtes aux lettres de support et de service desk pour détecter une collecte d'informations sensibles.
* Comparer les adresses IP observées avec la liste publiée par Ivanti et les renseignements sur Storm-3429.

---

### Indicateurs de compromission

| Type | Valeur (DEFANG) | Fiabilité |
|---|---|---|
| IP | `101.32.207[.]229` | High |

---

### TTP MITRE ATT&CK

| ID TTP | Description |
|---|---|
| **T1078.004** | Valid Accounts: Cloud Accounts — utilisation de secrets clients partagés avec Ivanti ITSM pour se connecter aux applications Microsoft Entra. |
| **T1550.001** | Use Alternate Authentication Material: Application Access Token — obtention de jetons applicatifs (app-only) sans MFA. |
| **T1087.004** | Account Discovery: Cloud Account — requêtes Microsoft Graph /users et /organization pour la reconnaissance de l'annuaire. |
| **T1114.002** | Email Collection: Remote Email Collection — recherche et lecture de messages via Microsoft Graph (/messages, /mailFolders). |
| **T1526** | Cloud Service Discovery — énumération des rôles d'annuaire et des ressources cloud via Graph. |

---

### Sources

* [https://expel.com/blog/ivanti-itsm-incident-entra-app-access/](https://expel.com/blog/ivanti-itsm-incident-entra-app-access/)


---

<div id="usps-confirme-une-cyberattaque-apres-que-the-cabal-a-revendique-un-vol-de-donnees"></div>

## USPS confirme une cyberattaque après que « The Cabal » a revendiqué un vol de données

### Résumé

Le service postal américain (USPS) a confirmé un incident de cybersécurité après que le groupe d'extorsion par vol de données « The Cabal » a revendiqué le vol de données clients, employés et financières. USPS indique que l'incident a été contenu et que ses systèmes restent opérationnels pendant la période des fêtes.

---

### Analyse opérationnelle

La revendication d'un groupe d'extorsion impose de vérifier l'authenticité des données publiées et de rechercher des traces d'exfiltration dans les journaux. Les équipes doivent renforcer la surveillance des accès aux bases de données, révoquer les comptes suspects et se préparer à une éventuelle publication de données. La continuité de service pendant la période des fêtes est un enjeu opérationnel majeur.

---

### Implications stratégiques

Les services publics et postaux sont des cibles de choix pour les groupes d'extorsion en raison de la richesse des données et de la sensibilité de la continuité de service. L'incident souligne la nécessité pour les agences gouvernementales de renforcer leur résilience et leur préparation à la communication de crise.

---

### Recommandations

* Vérifier l'authenticité des données revendiquées par The Cabal.
* Renforcer la surveillance des accès aux bases de données et des exfiltrations.
* Préparer un plan de communication de crise et de notification.
* Réaliser un audit de sécurité des systèmes exposés.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les données sensibles détenues (clients, employés, données financières) et les systèmes critiques.
* Préparer les procédures de notification et de communication de crise.
* Renforcer la segmentation entre les systèmes exposés et les systèmes critiques.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases de données et les exfiltrations massives.
* Détecter les mouvements latéraux et les élévations de privilèges via les journaux EDR et SIEM.
* Surveiller les revendications de groupes d'extorsion sur les plateformes de fuite.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes compromis et révoquer les comptes et secrets exposés.
* Bloquer les accès externes non nécessaires et renforcer la surveillance réseau.
* Préserver les preuves et engager une investigation forensique.

#### Phase 4 — Activités post-incident

* Notifier les autorités et les personnes concernées.
* Renforcer les contrôles de sécurité et la surveillance des accès privilégiés.
* Réaliser un retour d'expérience et un plan de remédiation.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher des indicateurs de compromission dans les journaux historiques.
* Surveiller la publication de données USPS sur les plateformes de fuite.
* Analyser les accès aux bases de données pour détecter une exfiltration antérieure.

---

### Sources

* [https://databreaches.net/2026/12/22/usps-confirms-cyberattack-after-the-cabal-claims-data-theft/](https://databreaches.net/2026/12/22/usps-confirms-cyberattack-after-the-cabal-claims-data-theft/)


---

<div id="libya-telecom-and-technology-enquete-sur-une-cyberattaque-ayant-perturbe-des-sites-gouvernementaux"></div>

## Libya Telecom and Technology enquête sur une cyberattaque ayant perturbé des sites gouvernementaux

### Résumé

Libya Telecom and Technology (LTT), opérateur télécoms détenu par l'État libyen, a confirmé une cyberattaque contre ses serveurs d'hébergement, détectée le 19 décembre 2026 et ayant partiellement perturbé l'accès à plusieurs sites gouvernementaux libyens. Une déclaration conjointe de l'Autorité générale de la communication et de l'informatique, de la National Information Security and Safety Authority (NISSA) et de LTT confirme la perturbation. La nature de l'attaque, le nombre de personnes affectées et l'éventuelle consultation ou exfiltration de données n'ont pas été divulgués. Un plan de réponse d'urgence a été déclenché et le CERT national LY-CERT travaille avec les équipes de LTT pour contenir l'attaque et rétablir les services, en coordination continue avec les autorités.

---

### Analyse opérationnelle

L'incident cible la couche d'hébergement mutualisé d'un opérateur national : un seul point de compromission peut rendre indisponibles de nombreux sites gouvernementaux simultanément, ce qui impose de traiter la dépendance à un hébergement partagé comme un risque systémique. Pour un SOC, les priorités sont la surveillance de la disponibilité et de l'intégrité des contenus hébergés, la corrélation des journaux WAF/proxy/web pour identifier le vecteur d'entrée, et la recherche de persistance (webshells, comptes ajoutés, tâches planifiées) sur les serveurs d'hébergement. La rotation des secrets d'administration et la restauration depuis des sauvegardes saines doivent précéder toute remise en service. L'absence de divulgation sur l'exfiltration de données impose de considérer l'hypothèse d'un accès aux données comme non écartée et de préserver les preuves.

---

### Implications stratégiques

Cet incident illustre la vulnérabilité des infrastructures numériques étatiques dans un pays en situation de fragilité sécuritaire : la compromission d'un hébergeur national affecte la continuité des services publics et la confiance des citoyens. La concentration des sites gouvernementaux chez un opérateur unique crée un risque de point de défaillance unique à traiter au niveau de la politique nationale de cybersécurité (séparation des hébergements, sites de secours, audits). L'implication directe du régulateur, de l'autorité de sécurité de l'information et du CERT national signale une montée en maturité de la gouvernance de crise, mais l'absence de communication sur la nature de l'attaque et sur les données concernées laisse persister une incertitude sur l'attribution et sur l'ampleur réelle de la compromission.

---

### Recommandations

* Recenser et documenter toutes les dépendances d'hébergement des sites institutionnels et évaluer le risque de point de défaillance unique.
* Mettre en place une supervision de disponibilité et d'intégrité (contenu, certificats, redirections) pour les sites hébergés chez des tiers.
* Prévoir des sauvegardes hors ligne testées et un mode de publication statique de secours pour les sites critiques.
* Préparer et tester un canal de crise avec le CERT national et les autorités de tutelle avant incident.
* Exiger des hébergeurs une notification d'incident contractuelle et la fourniture des journaux nécessaires à l'investigation.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les serveurs d'hébergement mutualisé et identifier précisément les sites gouvernementaux qui en dépendent (dépendances DNS, certificats, CDN).
* Vérifier l'existence de sauvegardes hors ligne testées et de procédures de bascule vers un environnement de secours ou un site statique de continuité.
* Formaliser un canal de contact direct et pré-testé avec le CERT national (LY-CERT), l'autorité de tutelle et les équipes d'administration des sites hébergés.
* Préparer des pages de statut, des modèles de communication de crise et une procédure de préservation des preuves (images disque, journaux WAF/serveur).

#### Phase 2 — Détection et analyse

* Surveiller la disponibilité et l'intégrité des sites hébergés : codes HTTP 5xx anormaux, contenu altéré, redirections ou certificats inattendus.
* Corréler les journaux WAF, reverse-proxy et serveurs web à la recherche d'exploitations d'applications exposées et de pics de requêtes inhabituels.
* Analyser les journaux d'authentification et d'accès administrateur (VPN, panneaux d'administration, SSH/RDP) pour détecter des connexions atypiques ou des comptes créés.
* Rechercher des indicateurs de persistance sur les serveurs d'hébergement : webshells, tâches planifiées, services ajoutés, clés SSH non référencées.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les serveurs compromis du réseau de production tout en maintenant les services critiques via l'environnement de secours.
* Révoquer et faire tourner l'ensemble des secrets potentiellement exposés (mots de passe administrateur, clés SSH, certificats, jetons d'API).
* Bloquer les vecteurs identifiés au niveau WAF/pare-feu et appliquer les correctifs urgents sur les composants exposés.
* Coordonner avec LY-CERT la communication officielle, le périmètre de l'incident et la préservation des preuves avant toute remise en service.

#### Phase 4 — Activités post-incident

* Restaurer les services depuis des sauvegardes saines et valider l'intégrité des contenus publiés avant réouverture au public.
* Produire un retour d'expérience documenté et mettre à jour le plan de réponse à incident et le plan de continuité d'activité.
* Renforcer la segmentation entre serveurs d'hébergement, systèmes d'administration et réseaux internes de l'opérateur.
* Notifier les entités concernées et, le cas échéant, les autorités compétentes conformément aux obligations légales ; préciser si des données ont été consultées ou exfiltrées.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher rétrospectivement sur au moins 30 jours les artefacts liés au vecteur d'accès initial et aux mécanismes de persistance.
* Chasser les indicateurs de mouvement latéral entre serveurs d'hébergement, bases de données et réseaux d'administration.
* Comparer les TTP observées aux campagnes connues visant les infrastructures télécoms et gouvernementales de la région.
* Vérifier l'absence de contenus modifiés, de comptes dormants ou de données exfiltrées sur les sites remis en service.

---

### Sources

* [https://beyondmachines.net/event_details/libya-telecom-and-technology-investigates-cyberattack-disrupting-government-websites-s-y-3-o-j/gD2P6Ple2L](https://beyondmachines.net/event_details/libya-telecom-and-technology-investigates-cyberattack-disrupting-government-websites-s-y-3-o-j/gD2P6Ple2L)


---

<div id="et-cest-fidelity-qui-annonce-egalement-une-databreach"></div>

## Et c'est Fidelity qui annonce également une #databreach

### Résumé

Un message publié sur Mastodon indique que Fidelity a également annoncé un incident de fuite de données (#databreach). La source ne fournit aucun détail sur le périmètre, le nombre de personnes concernées, la nature des données exposées ni le vecteur de la compromission.

---

### Recommandations

* Suivre les communications officielles de Fidelity pour obtenir le périmètre exact et les données concernées.
* Surveiller les canaux de revente de données pour détecter une mise en vente des informations annoncées.
* Prévoir une vérification des comptes clients exposés et une sensibilisation au hameçonnage ciblé.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Identifier les jeux de données clients critiques et leur classification pour prioriser les investigations en cas de fuite.
* Vérifier l'existence de procédures de notification réglementaire et de communication client pré-approuvées.
* Mettre en place une surveillance des fuites de données (dark web, forums, canaux de revente) ciblant l'organisation.
* Préparer les capacités de forensic et de gel des journaux d'accès aux bases de données et aux API.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases de données et aux API (volumétrie, requêtes en masse, comptes de service détournés).
* Détecter les exfiltrations via canaux alternatifs (stockage cloud, messagerie, transferts volumineux).
* Analyser les alertes de fuite externe et les revendications publiées sur les canaux de cybercriminalité.
* Corréler les journaux d'authentification avec les accès aux données sensibles pour repérer les comptes compromis.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les sessions, jetons et identifiants associés aux accès suspects et forcer la réinitialisation des comptes concernés.
* Bloquer les vecteurs d'exfiltration identifiés et restreindre temporairement les accès aux jeux de données sensibles.
* Préserver les journaux et les preuves avant toute remédiation.
* Activer la cellule de crise et coordonner la communication avec les autorités de régulation et les clients.

#### Phase 4 — Activités post-incident

* Établir le périmètre exact des données concernées et le nombre de personnes affectées.
* Notifier les personnes concernées et les régulateurs conformément aux obligations légales applicables.
* Renforcer le contrôle d'accès aux données (principe du moindre privilège, MFA, séparation des environnements).
* Réaliser un retour d'expérience et mettre à jour le plan de réponse à incident.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher rétrospectivement les accès et exports massifs de données sur les bases et API.
* Chasser les comptes dormants, les clés d'API non référencées et les privilèges excessifs.
* Surveiller la réapparition des données volées sur les canaux de revente et les sites de fuite.
* Vérifier l'absence de persistance sur les systèmes ayant accédé aux données concernées.

---

### Sources

* [https://hachyderm.io/@coldclimate/117831262636818454](https://hachyderm.io/@coldclimate/117831262636818454)


---

<div id="united-arrows-542"></div>

## 日本 United Arrows 在线商店系统遭入侵，约 542 万人信息可能泄露

### Résumé

La source rapporte que le système de boutique en ligne du détaillant japonais United Arrows a été compromis et que les informations d'environ 5,42 millions de personnes pourraient avoir fuité. Aucun détail supplémentaire sur le vecteur d'intrusion, la nature exacte des données exposées ou la chronologie n'est fourni dans les éléments accessibles.

---

### Analyse opérationnelle

Une compromission du système de boutique en ligne exposant potentiellement plus de cinq millions de personnes impose de traiter l'incident comme une fuite de données clients à grande échelle : identification des tables et API accessibles depuis le périmètre exposé, recherche d'exports massifs et de webshells, rotation des secrets d'accès aux bases et aux passerelles de paiement. Les données clients d'e-commerce (identité, coordonnées, historique d'achat) alimentent directement des campagnes de hameçonnage ciblé et de fraude, ce qui justifie une surveillance renforcée des comptes clients et une communication rapide. La préservation des preuves et la coordination avec les partenaires de paiement sont prioritaires.

---

### Implications stratégiques

Le secteur du retail japonais, fortement numérisé, devient une cible récurrente en raison de la valeur marchande des bases clients et de la maturité hétérogène des dispositifs de sécurité des sites marchands. Un incident de cette ampleur expose l'entreprise à des sanctions réglementaires, à des recours collectifs et à un risque de réputation durable sur son canal de vente en ligne. Il rappelle la nécessité d'intégrer la sécurité des systèmes e-commerce et des sous-traitants dans la gouvernance des risques et de préparer des plans de notification à grande échelle.

---

### Recommandations

* Établir rapidement le périmètre exact des données et des personnes concernées, et documenter la chronologie de l'intrusion.
* Révoquer et faire tourner tous les secrets d'accès aux bases clients, API et systèmes de paiement.
* Renforcer la segmentation entre site public, back-office et bases de données, et imposer le MFA sur les accès administrateur.
* Préparer une communication client et une surveillance anti-hameçonnage adaptées à l'échelle de la fuite.
* Auditer les sous-traitants et prestataires du site marchand disposant d'accès aux données clients.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les systèmes de la boutique en ligne (front, back-office, PIM, bases clients, passerelles de paiement) et leurs interdépendances.
* Vérifier la journalisation et la rétention des journaux d'accès aux bases de données clients et aux API e-commerce.
* Préparer les procédures de notification aux clients et aux autorités japonaises compétentes (dont le régulateur de protection des données).
* Mettre en place une surveillance des fuites de données et des reventes de bases clients ciblant le secteur du retail.

#### Phase 2 — Détection et analyse

* Surveiller les accès anormaux aux bases clients et aux back-offices (volumétrie, requêtes en masse, comptes de service détournés).
* Détecter les indicateurs de compromission du site e-commerce : webshells, modifications de code, scripts injectés, redirections.
* Analyser les journaux d'authentification administrateur et les accès VPN pour repérer les connexions atypiques.
* Corréler les alertes de fuite externe avec les données clients détenues par l'entreprise.

#### Phase 3 — Confinement, éradication et récupération

* Isoler les systèmes compromis et couper les accès aux bases clients depuis les composants exposés.
* Révoquer les identifiants, clés d'API et jetons d'accès potentiellement exposés et forcer leur rotation.
* Bloquer les vecteurs identifiés (WAF, pare-feu) et préserver les journaux et images disque.
* Activer la cellule de crise et coordonner la communication avec les autorités et les partenaires de paiement.

#### Phase 4 — Activités post-incident

* Déterminer le périmètre exact des données concernées (identité, coordonnées, historique d'achat, données de paiement) et le nombre de personnes affectées.
* Notifier les clients et les autorités conformément aux obligations légales applicables.
* Renforcer la segmentation entre site public, back-office et bases de données, et généraliser le MFA sur les accès administrateur.
* Réaliser un audit de sécurité du site e-commerce et un retour d'expérience documenté.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher rétrospectivement les accès et exports massifs de données clients sur les bases et API.
* Chasser les webshells, comptes créés et tâches planifiées sur les serveurs du site marchand.
* Vérifier l'activité sortante historique des serveurs e-commerce vers des destinations inconnues.
* Surveiller la mise en vente ou la diffusion des données volées sur les canaux de cybercriminalité.

---

### Sources

* [https://fasheng.ing/post/1418168](https://fasheng.ing/post/1418168)


---

<div id="cyberattaques-dans-les-medias-francais-le-jdd-charlie-hebdo-et-lhumanite-parmi-les-nombreux-titres-touches"></div>

## Cyberattaques dans les médias français : « Le JDD », « Charlie Hebdo » et « L'Humanité » parmi les nombreux titres touchés

### Résumé

Le Monde rapporte que plusieurs titres de presse français ont été victimes de cyberattaques, citant notamment « Le Journal du Dimanche », « Charlie Hebdo » et « L'Humanité » parmi les nombreux médias touchés. Le corps de l'article n'était pas accessible lors de la collecte (page de vérification du navigateur) : la nature des attaques, les modes opératoires et l'identité des auteurs ne sont pas précisés dans les éléments disponibles.

---

### Analyse opérationnelle

La compromission simultanée ou successive de plusieurs rédactions françaises suggère une campagne ciblée contre le secteur médiatique plutôt que des incidents isolés. Pour les équipes de sécurité, la priorité est la protection des systèmes éditoriaux et des comptes de publication : MFA sur les CMS et réseaux sociaux, revue des accès prestataires, surveillance de l'intégrité des contenus et des back-offices, et capacité de bascule vers un environnement de publication de secours. La préservation des journaux et la coordination avec le CERT sectoriel sont essentielles pour établir si les incidents partagent un même vecteur ou un même acteur.

---

### Implications stratégiques

Les médias constituent une cible stratégique à fort effet de levier : une attaque réussie peut perturber la continuité de l'information, altérer la confiance du public et servir des objectifs d'influence ou de déstabilisation. La multiplicité des titres touchés, incluant des rédactions historiquement exposées à des menaces, souligne la nécessité d'une réponse sectorielle coordonnée et d'un partage d'information entre rédactions, hébergeurs et autorités. Elle interroge aussi la dépendance des médias à des prestataires techniques et à des outils de publication tiers, souvent moins protégés que le cœur de métier.

---

### Recommandations

* Obtenir rapidement une description précise des incidents auprès des rédactions concernées et du CERT sectoriel pour identifier un éventuel mode opératoire commun.
* Généraliser le MFA et la restriction des droits sur les CMS, back-offices et comptes de réseaux sociaux officiels.
* Mettre en place une supervision d'intégrité des contenus publiés et des alertes sur les modifications non autorisées.
* Préparer un dispositif de publication de secours et une procédure de communication de crise éditoriale.
* Auditer les accès des prestataires techniques et des hébergeurs aux systèmes éditoriaux.

---

### Playbook de réponse à incident

#### Phase 1 — Préparation

* Cartographier les systèmes éditoriaux et de publication (CMS, chaînes de publication, comptes de réseaux sociaux, hébergement) et leurs dépendances externes.
* Imposer le MFA sur tous les comptes éditoriaux, réseaux sociaux et accès d'administration, et limiter les droits de publication.
* Préparer des procédures de continuité éditoriale (publication de secours, canaux alternatifs) et des modèles de communication de crise.
* Établir des contacts pré-testés avec le CERT sectoriel, l'hébergeur et les prestataires techniques.

#### Phase 2 — Détection et analyse

* Surveiller la disponibilité et l'intégrité des sites et applications éditoriales (défiguration, contenus non autorisés, redirections).
* Détecter les accès anormaux aux CMS et back-offices : connexions hors horaires, nouveaux comptes, changements de privilèges.
* Surveiller les comptes de réseaux sociaux officiels pour repérer toute publication non autorisée.
* Corréler les alertes WAF/pare-feu avec les journaux d'authentification pour identifier les tentatives d'exploitation ou de bourrage d'identifiants.

#### Phase 3 — Confinement, éradication et récupération

* Révoquer les sessions et identifiants compromis, forcer la réinitialisation des mots de passe et l'application du MFA.
* Isoler les systèmes éditoriaux touchés et basculer la publication sur un environnement de secours.
* Bloquer les vecteurs identifiés au niveau WAF/pare-feu et préserver les journaux et preuves.
* Coordonner la communication de crise avec la direction éditoriale et les autorités compétentes.

#### Phase 4 — Activités post-incident

* Restaurer les systèmes depuis des sauvegardes saines et vérifier l'intégrité des contenus publiés.
* Auditer les accès des prestataires et sous-traitants techniques disposant d'accès aux systèmes éditoriaux.
* Renforcer la segmentation entre réseaux bureautiques, systèmes éditoriaux et environnements publics.
* Documenter le retour d'expérience et mettre à jour le plan de réponse à incident et de continuité éditoriale.

#### Phase 5 — Threat Hunting (proactif)

* Rechercher rétrospectivement les accès et modifications non autorisés dans les CMS et les journaux d'administration.
* Chasser les comptes créés, les clés d'API ajoutées et les tâches planifiées suspectes sur les serveurs éditoriaux.
* Vérifier l'activité sortante historique des systèmes éditoriaux vers des destinations inconnues.
* Comparer les TTP observées aux campagnes connues visant les médias français et européens.

---

### Sources

* [https://www.lemonde.fr/pixels/article/2026/12/22/cyberattaques-dans-les-medias-francais-le-jdd-charlie-hebdo-et-l-humanite-parmi-les-nombreux-titres-touches_6824555_4408996.html](https://www.lemonde.fr/pixels/article/2026/12/22/cyberattaques-dans-les-medias-francais-le-jdd-charlie-hebdo-et-l-humanite-parmi-les-nombreux-titres-touches_6824555_4408996.html)
