"""Every sentence that the tool can say, in English and in French."""

from __future__ import annotations

LANGUAGES = ("en", "fr")

# What each signal means, for somebody who does not know the vocabulary.
RULES = {
    "antivirus_off": ("turns the antivirus off", "désactive l'antivirus"),
    "amsi_bypass": (
        "stops Windows from inspecting the scripts that follow",
        "empêche Windows d'inspecter les scripts suivants",
    ),
    "encrypted_code": (
        "contains encrypted code, with its key, that is decrypted and run",
        "contient du code chiffré, avec sa clé, qui est déchiffré puis lancé",
    ),
    "runs_from_excluded_folder": (
        "tells the antivirus to ignore a folder, then runs a program from it",
        "demande à l'antivirus d'ignorer un dossier, puis lance un programme depuis ce dossier",
    ),
    "remote_control": (
        "opens a remote control session on this computer",
        "ouvre une prise de contrôle à distance de l'ordinateur",
    ),
    "page_as_program": (
        "runs a web page as a program with full rights (mshta)",
        "lance une page web comme un programme, avec tous les droits (mshta)",
    ),
    "fake_check": (
        "ends with a message that imitates a human check, as fake captcha pages do",
        "finit par un message qui imite un contrôle « êtes-vous humain ? », comme les fausses pages de captcha",
    ),
    "steals_and_sends": (
        "reads passwords, keys or wallets, and sends data out",
        "lit des mots de passe, des clés ou des portefeuilles, et envoie des données",
    ),
    "adds_source": (
        "adds a source of programs: from now on, the system will trust what it publishes",
        "ajoute une source de logiciels : le système fera désormais confiance à ce qu'elle publie",
    ),
    "destroys_data": (
        "erases a disk, the backups, your documents or a whole system folder",
        "efface un disque, les sauvegardes, vos documents ou un dossier système entier",
    ),
    "moves_data": (
        "copies your documents elsewhere, then erases them from their place",
        "copie vos documents ailleurs, puis les efface de leur place",
    ),
    "writes_disk": (
        "writes over a whole disk: check twice which one",
        "écrit par-dessus un disque entier : vérifiez deux fois lequel",
    ),
    "loads_everywhere": (
        "asks the system to load a library into every program",
        "fait charger une bibliothèque dans tous les programmes",
    ),
    "answer_as_code": (
        "runs what a name server (DNS) or a finger server answers, a way in that nothing watches",
        "exécute la réponse d'un serveur de noms (DNS) ou finger, une entrée que rien ne surveille",
    ),
    "picture_as_code": (
        "runs code hidden in a picture",
        "exécute du code caché dans une image",
    ),
    "runs_in_memory": (
        "loads a program from the internet directly into memory, so that no file can be examined",
        "charge un programme d'internet directement en mémoire, sans fichier à examiner",
    ),
    "fake_address": (
        "the name of the site imitates another one with letters of another alphabet",
        "le nom du site en imite un autre avec les lettres d'un autre alphabet",
    ),
    "hides_itself": (
        "the command itself is written so that you cannot read what it does",
        "la commande elle-même est écrite pour qu'on ne puisse pas lire ce qu'elle fait",
    ),
    "hidden_file": (
        "runs a hidden file from a temporary folder",
        "lance un fichier caché depuis un dossier temporaire",
    ),
    "opens_the_door": (
        "adds a key that lets somebody connect to this computer later",
        "ajoute une clé qui permet à quelqu'un de se connecter plus tard à cet ordinateur",
    ),
    "known_malware": ("is a known malware", "est un logiciel malveillant connu"),
    "antivirus_exclusion": (
        "asks the antivirus to ignore a folder or a file",
        "demande à l'antivirus d'ignorer un dossier ou un fichier",
    ),
    "protection_off": ("turns off a protection of the system", "désactive une protection du système"),
    "quarantine_removed": (
        "removes the mark that makes macOS check a downloaded file",
        "retire la marque qui fait contrôler un fichier téléchargé par macOS",
    ),
    "erases_traces": ("erases traces (history, logs)", "efface des traces (historique, journaux)"),
    "hidden_window": ("runs in a hidden window", "se lance dans une fenêtre cachée"),
    "password_archive": (
        "opens an archive whose password is written in the script, which blinds the antivirus",
        "ouvre une archive dont le mot de passe est dans le script, ce qui aveugle l'antivirus",
    ),
    "different_answer": (
        "the site gives another content to a browser than to this command",
        "le site ne donne pas le même contenu à un navigateur et à cette commande",
    ),
    "encoded_command": ("runs an encoded command", "lance une commande encodée"),
    "encoded_code": ("decodes hidden code", "décode du code caché"),
    "encoded_file": ("decodes a hidden file", "décode un fichier caché"),
    "hidden_code": ("contains hidden code (encoded text)", "contient du code caché (texte encodé)"),
    "disguised_command": (
        "writes the name of a command in a disguised way",
        "écrit le nom d'une commande de façon déguisée",
    ),
    "lookalike_letters": (
        "uses letters from another alphabet that look like ordinary ones",
        "utilise des lettres d'un autre alphabet qui ressemblent aux nôtres",
    ),
    "invisible_text": ("contains invisible characters", "contient des caractères invisibles"),
    "padding": (
        "pushes the rest of the text out of sight with a long blank",
        "repousse la suite du texte hors de vue avec un long blanc",
    ),
    "memory_program": (
        "loads a program directly into memory, where nothing remains on the disk",
        "charge un programme directement en mémoire, sans rien laisser sur le disque",
    ),
    "remote_library": ("runs a library from the internet", "lance une bibliothèque depuis internet"),
    "runs_downloaded_code": (
        "runs code downloaded at that moment",
        "exécute du code téléchargé au moment même",
    ),
    "reads_secrets": (
        "touches passwords, keys or wallets kept on the computer",
        "touche à des mots de passe, des clés ou des portefeuilles gardés sur l'ordinateur",
    ),
    "chat_webhook": (
        "sends messages to a Discord or Telegram channel",
        "envoie des messages à un salon Discord ou Telegram",
    ),
    "takes_screenshot": ("takes a picture of the screen", "prend une photo de l'écran"),
    "records_keys": ("can record the keyboard", "peut enregistrer le clavier"),
    "asks_password": (
        "asks for the password in a fake window",
        "demande le mot de passe dans une fausse fenêtre",
    ),
    "starts_with_computer": (
        "installs itself to start with the computer",
        "s'installe pour démarrer avec l'ordinateur",
    ),
    "raw_address": (
        "comes from a numeric address, without a site name",
        "vient d'une adresse en chiffres, sans nom de site",
    ),
    "file_drop": (
        "comes from a site where anyone can drop a file",
        "vient d'un site où n'importe qui peut déposer un fichier",
    ),
    "owner_without_history": (
        "the GitHub account behind it has no followers and no other project",
        "le compte GitHub qui le publie n'a ni abonné ni autre projet",
    ),
    "new_hand": (
        "was published by an account that had never published a file of this project",
        "a été publié par un compte qui n'avait jamais publié de fichier de ce projet",
    ),
    "detected": (
        "is distrusted by several antivirus engines, and too few of them say what it does: this is no proof",
        "éveille la méfiance de plusieurs antivirus, et trop peu disent ce qu'il fait : ce n'est pas une preuve",
    ),
    "revoked_certificate": (
        "is signed with a certificate that its issuer has taken back",
        "est signé avec un certificat que son émetteur a retiré",
    ),
    "mines_coins": ("mines cryptocurrency", "mine de la cryptomonnaie"),
    "installs_service": ("installs a service", "installe un service"),
    "asks_admin": ("asks for administrator rights", "demande les droits d'administrateur"),
    "sends_data": ("sends data out", "envoie des données"),
    "plain_http": ("travels without encryption (http)", "circule sans chiffrement (http)"),
    "short_link": ("is behind a shortened link", "est derrière un lien raccourci"),
    "page_for_browsers": (
        "the site shows an ordinary page to browsers",
        "le site montre une page ordinaire aux navigateurs",
    ),
    "better_known": (
        "takes the name of a project that is much better known: make sure that this is the one you want",
        "reprend le nom d'un projet bien plus connu : vérifiez que c'est bien celui que vous cherchez",
    ),
    "doubt": ("is reported by one or two antivirus engines", "est signalé par un ou deux antivirus"),
    "never_seen": ("has never been seen by VirusTotal", "n'a jamais été vu par VirusTotal"),
    "disputed_sample": (
        "is in the malware collection of MalwareBazaar, but it is also the very file that winget, the catalogue of "
        "Microsoft, distributes: a mistake, or an honest tool that an attacker used",
        "est dans la collection de malwares de MalwareBazaar, mais c'est aussi exactement le fichier que distribue "
        "winget, le catalogue de Microsoft : une erreur, ou un outil honnête dont un attaquant s'est servi",
    ),
    "other_fingerprint": (
        "is not the file that winget, the catalogue of Microsoft, knows at this address: a new version, or a "
        "file that somebody replaced",
        "n'est pas le fichier que winget, le catalogue de Microsoft, connaît à cette adresse : une nouvelle "
        "version, ou un fichier que quelqu'un a remplacé",
    ),
    "rarely_seen": (
        "almost nobody has sent it to VirusTotal yet, so the silence of the antivirus engines proves nothing",
        "presque personne ne l'a encore envoyé à VirusTotal, donc le silence des antivirus ne prouve rien",
    ),
    "closed_archive": (
        "VirusTotal could not look inside this archive, so the silence of the antivirus engines proves nothing",
        "VirusTotal n'a pas pu regarder dans cette archive, donc le silence des antivirus ne prouve rien",
    ),
}

# Why something could not be read or recognised.
REASONS = {
    "nothing_to_follow": (
        "I found no command and no program to follow here, so I have checked nothing",
        "je n'ai trouvé ici ni commande ni programme à suivre, donc je n'ai rien contrôlé",
    ),
    "unknown_address": (
        "its address is only known when the script runs",
        "son adresse n'est connue qu'au moment où le script tourne",
    ),
    "unknown_origin": (
        "uses a file and I did not see where it comes from",
        "se sert d'un fichier dont je n'ai pas vu l'origine",
    ),
    "unknown_program": (
        "starts a program whose name is only known at that moment",
        "lance un programme dont le nom n'est connu qu'à ce moment-là",
    ),
    "unknown_code": (
        "runs code that is only known at that moment",
        "exécute du code qui n'est connu qu'à ce moment-là",
    ),
    "unknown_language": ("I do not recognise its language", "je ne reconnais pas son langage"),
    "unreadable_part": ("a part could not be read", "une partie n'a pas pu être lue"),
    "too_complex": (
        "is too complex to be followed to the end",
        "est trop complexe pour être suivi jusqu'au bout",
    ),
    "download_not_followed": (
        "a download is written here, but I did not manage to follow it",
        "un téléchargement est écrit ici, mais je n'ai pas réussi à le suivre",
    ),
    "reader_failed": (
        "my reading stopped on an unexpected form",
        "ma lecture s'est arrêtée sur une forme imprévue",
    ),
    "too_long": ("I stopped there: too many steps", "je me suis arrêté là : trop d'étapes"),
    "language_not_followed": (
        "I only searched it for known signs, I do not follow this language",
        "j'y ai seulement cherché des signes connus, je ne suis pas ce langage",
    ),
    "archive_closed": (
        "the archive is protected or of a kind that I do not open",
        "l'archive est protégée, ou d'un genre que je n'ouvre pas",
    ),
    "archive_too_big": (
        "the archive is too big for me to open",
        "l'archive est trop grosse pour que je l'ouvre",
    ),
    "package_not_opened": ("I did not open this package", "je n'ai pas ouvert ce paquet"),
    "page_not_script": (
        "the site answered with a web page instead of a script",
        "le site a répondu par une page web au lieu d'un script",
    ),
    "offline": ("not asked: offline mode", "pas demandé : mode hors ligne"),
    "private_address": (
        "points to the local network, I do not go there",
        "pointe vers le réseau local, je n'y vais pas",
    ),
    "not_a_web_address": ("is not a web address", "n'est pas une adresse web"),
    "no_such_site": ("this site does not exist (any more)", "ce site n'existe pas (ou plus)"),
    "no_answer": ("the site did not answer", "le site n'a pas répondu"),
    "bad_certificate": (
        "the certificate of the site is not valid",
        "le certificat du site n'est pas valable",
    ),
    "too_big": ("the file is too big to be checked", "le fichier est trop gros pour être contrôlé"),
    "too_slow": ("the download was too slow", "le téléchargement était trop lent"),
    "too_many_redirections": ("the site redirects without end", "le site redirige sans fin"),
    "http": ("the site refused to answer ({code})", "le site a refusé de répondre ({code})"),
}

REPUTATION = {
    "malware": ("{malicious}/{engines} on VirusTotal", "{malicious}/{engines} sur VirusTotal"),
    "detected": ("{malicious}/{engines} on VirusTotal", "{malicious}/{engines} sur VirusTotal"),
    "doubt": ("{malicious}/{engines} on VirusTotal", "{malicious}/{engines} sur VirusTotal"),
    "clean": ("0/{engines} on VirusTotal", "0/{engines} sur VirusTotal"),
    "unknown": ("unknown to VirusTotal", "inconnu de VirusTotal"),
}

KINDS = {
    "command": ("command", "commande"),
    "script": ("{language} script", "script {language}"),
    "hidden_script": ("{language} script hidden inside", "script {language} caché à l'intérieur"),
    "program": ("program", "programme"),
    "archive": ("archive", "archive"),
    "repository": ("GitHub repository", "dépôt GitHub"),
    "package": ("package", "paquet"),
    "page": ("web page", "page web"),
    "unknown": ("unknown content", "contenu inconnu"),
}

FLAGS = {
    "admin": ("as administrator", "en administrateur"),
    "hidden": ("in a hidden window", "dans une fenêtre cachée"),
    "installed": ("installed, not run at once", "installé, pas lancé tout de suite"),
}

CONCLUSIONS = {
    "malicious": ("malicious", "malveillant"),
    "dangerous_tool": (
        "a dangerous tool, but an honest one. Install it only if this is what you are looking for",
        "outil dangereux, mais honnête. Ne l'installez que si c'est ce que vous cherchez",
    ),
    "false_alarm": ("a false alarm that can be explained", "fausse alerte, qui s'explique"),
    "undecided": ("I cannot settle this", "je ne peux pas trancher"),
}

FACTS = {
    "sample": (
        "MalwareBazaar, a collection of malware, has this very file{sample}",
        "MalwareBazaar, une collection de malwares, a exactement ce fichier{sample}",
    ),
    "agree": (
        "big antivirus engines that report it: {major} out of 11{family}",
        "grands antivirus qui l'accusent : {major} sur 11{family}",
    ),
    "disagree": (
        "big antivirus engines that report it: only {major} out of 11, and no two companies give it the same name",
        "grands antivirus qui l'accusent : {major} sur 11 seulement, et aucun nom commun à deux entreprises",
    ),
    "own_name": (
        "that name is the one of the project: they recognise the tool, not an intruder",
        "ce nom est celui du projet : ils reconnaissent l'outil, pas un intrus",
    ),
    "sandboxes": (
        "{sandboxes} sandboxes ran it and call it malicious",
        "{sandboxes} bacs à sable l'ont lancé et le jugent malveillant",
    ),
    "same_hand": (
        "the project is established, and the account that published this file had already published older versions",
        "le projet est établi, et le compte qui a publié ce fichier avait déjà publié les versions précédentes",
    ),
    "attested": (
        "the project is established, and GitHub certifies that it built this file from the code of the project",
        "le projet est établi, et GitHub certifie avoir fabriqué ce fichier à partir du code du projet",
    ),
    "origin_unknown": (
        "nothing proves that it comes from the authors of an established project",
        "rien ne prouve qu'il vient des auteurs d'un projet établi",
    ),
    "no_virustotal": (
        "without an answer from VirusTotal, I cannot explain the alarm, so the answer stays the same",
        "sans réponse de VirusTotal, je ne peux pas expliquer l'alerte, donc la réponse ne change pas",
    ),
}

TEXTS = {
    "lifted": (
        "CHECK FIRST. The STOP is lifted: each of its reasons has an explanation.",
        "À VÉRIFIER. Le STOP est levé : chacune de ses raisons a une explication.",
    ),
    "why_stop": ("Why the quick check said STOP", "Pourquoi le mode rapide disait STOP"),
    "closer_look": ("Closer look", "Examen poussé"),
    "closer_limit": (
        "I did not open the program. If the account of the authors was stolen, I cannot see it.",
        "Je n'ai pas ouvert le programme. Si le compte des auteurs a été volé, je ne peux pas le voir.",
    ),
    "try_deep": (
        "Several antivirus engines report it: do not run it as long as you do not know why. "
        "whatwillrun --deep looks for the reason.",
        "Plusieurs antivirus l'accusent : ne le lancez pas tant que vous ne savez pas pourquoi. "
        "whatwillrun --deep cherche la raison.",
    ),
    "reported_unexplained": (
        "Several antivirus engines report it and I found no explanation: do not run it.",
        "Plusieurs antivirus l'accusent et je n'ai pas trouvé d'explication : ne le lancez pas.",
    ),
    "stop": ("STOP. Do not run this.", "STOP. Ne lancez pas ça."),
    "check": ("CHECK FIRST. Something is left to verify.", "À VÉRIFIER. Il reste quelque chose à contrôler."),
    "nothing_found": (
        "NOTHING FOUND. I followed every step and nothing stood out.",
        "RIEN TROUVÉ. J'ai suivi toutes les étapes et rien n'est ressorti.",
    ),
    "chain": ("What will run", "Ce qui va s'exécuter"),
    "why": ("Why", "Pourquoi"),
    "signs": ("Good to know", "Bon à savoir"),
    "origin": ("Where it comes from", "D'où ça vient"),
    "contacts": ("Also contacts", "Contacte aussi"),
    "unchecked": ("Not checked", "Pas vérifié"),
    "advice": ("What to do", "À faire"),
    "your_command": ("your command", "votre commande"),
    "command_line": ("command, line {line} of the README", "commande, ligne {line} du README"),
    "step": ("step {step}", "étape {step}"),
    "step_line": ("step {step}, line {line}", "étape {step}, ligne {line}"),
    "from_step": ("from step {step}", "depuis l'étape {step}"),
    "elsewhere": (
        "{count} more step(s) in code that this command would not reach",
        "{count} étape(s) de plus dans du code que cette commande n'atteindrait pas",
    ),
    "in_archive": ("in {name}", "dans {name}"),
    "project": (
        "{name}: {stars} stars, created in {year}, owner with {followers} followers",
        "{name} : {stars} étoiles, créé en {year}, propriétaire suivi par {followers} personnes",
    ),
    "project_unknown": (
        "{name}: GitHub gave no information",
        "{name} : GitHub n'a donné aucune information",
    ),
    "content_unopened": (
        "I neither opened nor ran it, and nobody vouches for it: https://www.virustotal.com/gui/file/{sha256}",
        "je ne l'ai ni ouvert ni lancé, et rien ne garantit ce qu'il contient : https://www.virustotal.com/gui/file/{sha256}",
    ),
    "content_rare_one": (
        "only 1 person has sent it to VirusTotal, so the silence of the antivirus engines proves nothing: "
        "https://www.virustotal.com/gui/file/{sha256}",
        "une seule personne l'a envoyé à VirusTotal, donc le silence des antivirus ne prouve rien : "
        "https://www.virustotal.com/gui/file/{sha256}",
    ),
    "content_rare": (
        "only {people} people have sent it to VirusTotal, so the silence of the antivirus engines proves nothing: "
        "https://www.virustotal.com/gui/file/{sha256}",
        "seulement {people} personnes l'ont envoyé à VirusTotal, donc le silence des antivirus ne prouve rien : "
        "https://www.virustotal.com/gui/file/{sha256}",
    ),
    "content_closed": (
        "VirusTotal could not look inside this archive, so the silence of the antivirus engines proves nothing: "
        "https://www.virustotal.com/gui/file/{sha256}",
        "VirusTotal n'a pas pu regarder dans cette archive, donc le silence des antivirus ne prouve rien : "
        "https://www.virustotal.com/gui/file/{sha256}",
    ),
    "content_site": (
        "I neither opened nor ran it, and almost nobody has examined it yet. It comes from the place where winget, "
        "the catalogue of Microsoft, takes {package}. If that place was hacked, I cannot see it.",
        "je ne l'ai ni ouvert ni lancé, et presque personne ne l'a encore examiné. Il vient de l'endroit où winget, "
        "le catalogue de Microsoft, prend {package}. Si cet endroit a été piraté, je ne peux pas le voir.",
    ),
    "content_trusted": (
        "{names}: I neither opened nor ran it. I only compared its fingerprint.",
        "{names} : je ne l'ai ni ouvert ni lancé. J'ai seulement comparé son empreinte.",
    ),
    "no_key": (
        "VirusTotal was not asked: set VT_API_KEY (free) to compare fingerprints.",
        "VirusTotal n'a pas été consulté : définissez VT_API_KEY (gratuite) pour comparer les empreintes.",
    ),
    "limited": (
        "VirusTotal limits the number of questions (4 a minute, 500 a day with a free key): try again later.",
        "VirusTotal limite le nombre de questions (4 par minute, 500 par jour avec une clé gratuite) : réessayez plus tard.",
    ),
    "bad_key": ("VirusTotal refused the key.", "VirusTotal a refusé la clé."),
    "bazaar_bad_key": ("MalwareBazaar refused the key.", "MalwareBazaar a refusé la clé."),
    "listed_file": ("the very file of winget ({package})", "exactement le fichier de winget ({package})"),
    "listed_site": ("from the same place as winget ({package})", "du même endroit que winget ({package})"),
    "in_bazaar": ("known to MalwareBazaar", "connu de MalwareBazaar"),
    "github_limited": (
        "GitHub limits the number of questions: set GITHUB_TOKEN or try again in an hour.",
        "GitHub limite le nombre de questions : définissez GITHUB_TOKEN ou réessayez dans une heure.",
    ),
    "advice_stop": (
        "Close the page that gave you this. Already ran it? Type: whatwillrun --infected",
        "Fermez la page qui vous a donné ça. Déjà lancé ? Tapez : whatwillrun --infected",
    ),
    "advice_check": (
        "Read the points above. If you cannot settle them, get the program from the site of its author.",
        "Lisez les points ci-dessus. Si vous ne pouvez pas trancher, prenez le programme sur le site de son auteur.",
    ),
    "advice_nothing_found": (
        "This is not a guarantee: check that the address is the one of the project that you want.",
        "Ce n'est pas une garantie : vérifiez que l'adresse est bien celle du projet que vous voulez.",
    ),
    "notice": (
        "Reading the addresses found here. Their owners can see that somebody is looking (--offline to avoid it).",
        "Lecture des adresses trouvées. Leurs propriétaires peuvent voir que quelqu'un regarde "
        "(--offline pour l'éviter).",
    ),
    "paste": (
        "Paste the command, then press Enter on an empty line. It will be read, never run.",
        "Collez la commande, puis appuyez sur Entrée sur une ligne vide. Elle sera lue, jamais lancée.",
    ),
    "quotes": (
        "Put the command between quotes, or type whatwillrun alone and paste it: "
        "without quotes, the end of the command has just been run by your terminal.",
        "Mettez la commande entre guillemets, ou tapez whatwillrun seul puis collez-la : "
        "sans guillemets, la fin de la commande vient d'être lancée par votre terminal.",
    ),
    "empty": ("Nothing to read.", "Rien à lire."),
    "broken": (
        "The check itself failed ({error}). This says nothing about the command. "
        "Please report it: https://github.com/a12-shift/whatwillrun/issues",
        "Le contrôle lui-même a échoué ({error}). Cela ne dit rien de la commande. "
        "Merci de le signaler : https://github.com/a12-shift/whatwillrun/issues",
    ),
    "missing": (
        "There is no file {name}. Nothing was checked: look at the path.",
        "Il n'y a pas de fichier {name}. Rien n'a été vérifié : regardez le chemin.",
    ),
    "cannot_read": ("Cannot read {name}.", "Impossible de lire {name}."),
    "one_word": (
        "I do not know what {name} is. Give a path, an address, a whole command or owner/repo. "
        "The plugin also takes npm:{name} and pypi:{name}.",
        "Je ne sais pas ce qu'est {name}. Donnez un chemin, une adresse, une commande entière ou auteur/dépôt. "
        "Le plugin accepte aussi npm:{name} et pypi:{name}.",
    ),
}

INFECTED = (
    """If you already ran it

1. Disconnect this computer from the internet, now. Do not log in anywhere from it.
2. From another device, change the password of your e-mail first, then of your bank, Discord, Steam and the rest.
3. On each account, use "log out of all devices": a stolen session works without the password.
4. Turn on two-step sign-in, and check the recovery address and phone number.
5. Move your cryptocurrency to a new wallet, created on another device.
6. Reinstall the system from a USB key made on another computer. A scan that finds nothing is not enough.
7. Tell your bank if a card was saved in the browser. Warn your contacts: your account may write to them.""",
    """Si vous l'avez déjà lancé

1. Coupez internet sur cet ordinateur, tout de suite. Ne vous connectez plus à rien depuis lui.
2. Depuis un autre appareil, changez d'abord le mot de passe de votre messagerie, puis banque, Discord, Steam, etc.
3. Sur chaque compte, choisissez « déconnecter tous les appareils » : une session volée marche sans mot de passe.
4. Activez la double authentification, et contrôlez l'adresse et le numéro de récupération.
5. Déplacez vos cryptomonnaies vers un nouveau portefeuille, créé sur un autre appareil.
6. Réinstallez le système depuis une clé USB préparée sur un autre ordinateur. Une analyse vide ne suffit pas.
7. Prévenez votre banque si une carte était enregistrée dans le navigateur. Prévenez vos contacts : votre compte
   peut leur écrire.""",
)


class Speaker:
    def __init__(self, language: str = "en"):
        self.place = LANGUAGES.index(language) if language in LANGUAGES else 0

    def say(self, table: dict[str, tuple[str, str]], key: str, **values: object) -> str:
        text = table[key][self.place]
        return text.format(**values) if values else text

    def reason(self, key: str) -> str:
        if key.startswith("http_"):
            return self.say(REASONS, "http", code=key[5:])
        return self.say(REASONS, key) if key in REASONS else key.replace("_", " ")
