# Changelog

## 0.5.2

**whatwillrun is still under construction: do not use it for real yet.** The README and the page of the plugin now say it first.

An AI obeys a skill and a plugin with your rights, so they are now read like code that runs. And what antivirus engines say no longer gives STOP by itself.

**Skills and plugins**

- I wrote harmless copies of ten published tricks. 0.5.1 answered NOTHING FOUND to the ten. On thirty of them, 0.5.2 gives 26 STOP and 4 CHECK FIRST. On 276 honest skills that I kept apart while I corrected the rules, it gives no STOP and 8 CHECK FIRST. [How I measured](docs/measures.md#skills-and-plugins).
- A new step, "What does it make the AI do?", reads every page and every script. It looks for keys that are read and sent, for changes to the rules of the AI or to what starts with the PC, for packages taken from another catalogue than the official one, for an archive locked with a password written beside it, and for a request to hide something from you.
- It also opens what nobody looks at: compiled Python that differs from its source, a script inside a Word document, a script named `logo.png`, a text pushed out of sight by thousands of blank lines, a false message of the system that tells an AI to stop looking.
- Another step, "What does it ask to bring from the internet?", follows the commands of its pages and scripts like the ones that you would paste.
- Two skills of one collection have nothing in common: a sign in one and a sign in the other are never added up.
- Claude is always given the list of what the AI would obey, even when the rules saw nothing.

**Antivirus engines**

- They no longer give STOP alone, however many agree, and whatever the name. Three engines called a test file of this tool a loader, and the tool answered STOP to its own examples. Their opinion still counts beside a sign that something else shows.
- The price: on a fingerprint alone, 17 of 135 published malware keep STOP, and they were 47. The others get CHECK FIRST, never NOTHING FOUND. No official program got STOP before or after. [The figures](docs/measures.md#since-052-what-they-claim-is-not-enough-either).
- The antivirus of the PC follows the same rule. When it takes a file away before it could be read, the answer says that nobody read it.
- In a big archive, a number of engines given for the whole no longer accuses one file in particular.

**Alarms for nothing**

- A filter that names the characters that turn a text around, to remove them, is no longer taken for a code that hides.
- A build of Visual Studio that copies a file from one of its own folders to another downloads nothing.
- The picture that Edge and Chrome keep for their shortcuts, `Edge Profile.ico`, is not a password.
- `rm -rf /var/lib/apt/lists/*`, which ends most Dockerfiles, erases no folder of yours.
- An address put together in plain sight, and a number turned into another one, hide nothing.

**What it missed**

- A page that keeps its own text under a cipher, with the key beside it, so that only a browser shows it. Two fake projects that were online on 27 December used one to make people paste a command. One of them got NOTHING FOUND, and now gets CHECK FIRST. The other one gets STOP.
- Two characters that turn the code around, one stuck to the other or to a tab, were not seen. The example that the scanner Bandit gives in its own help is written that way.

**It works where it did not**

- A link to a file posted on Discord was taken for a link made for one person, because of the signature at its end. Only the address was checked, and a trap got CHECK FIRST without being read. The file is now downloaded and read like any other, and its address is still told to nobody.
- The skill did not start on a computer where uv is set to Python 3.11 (`UV_PYTHON`). It now asks for the version that it needs.
- The skill did not start when uv is told to leave out the versions of the last days, a setting that this tool recommends. It does now.
- An ordinary question to `jq` in a script could hold the check for ever, and so could some thousand spaces placed on purpose after `[char[]]`. The first one was in an honest skill of Trail of Bits. I then tried the 1,154 patterns of the tool on texts made to slow them down.
- When two checks started together, and old copies were waiting to be erased, one of them could stop without an answer.
- The examples of attacks in the tests no longer wake the antivirus of those who clone the project, and the archive on PyPI no longer holds them.

## 0.5.1

I had 0.5.0 attacked again right after its release, by readers who only looked for what it says wrong. This version corrects what they proved. Each case is now a test.

**Traps that got NOTHING FOUND**

- Archives made so that 7-Zip and Windows do not show the same files: two ZIP files one behind the other, a program that says it is a folder, `setup.bat.` with a dot at the end, a script behind a link in a TAR, a compressed script inside a ZIP, a ZIP behind a few bytes of noise. What cannot be opened is now said, and the names are the ones that Windows gives.
- Two letters in front of a web page, `BM` or `ID3`, made it a picture or a sound, and nobody read it.
- `rd /s /q "%USERPROFILE%\Documents"`, and the same for the desktop, the pictures, the music, the videos and OneDrive, in every language. When the script copied the folder elsewhere before, it is only worth a look.
- A name alone, such as `requests`, was read as a command that does nothing. The tool now asks what it is.
- When two archives held a file of the same name, the signs of one replaced the signs of the other.
- A program of 20 MB made for that could keep the check busy for hours.

**Alarms for nothing**

- A `.bat` that starts an ordinary program in a hidden window got STOP, with a "proof" that nothing could set aside. It gets CHECK FIRST. When the same script brings something from the web, STOP stays.
- This tool and GuardDog got STOP when their own package was given as a file: they hold the names of miners in one file, and hidden commands in another. Far from any other sign, a list of names is no longer a miner.

**Stricter than 0.5.0**

- A rule that is not sure of itself and another sign, side by side in a small package, give STOP again even when the package carries dozens of libraries. 0.5.0 counted the libraries, and answered CHECK FIRST.
- A stealer written in Python that builds the path of the passwords of Chrome or Discord piece by piece is recognised.
- The site from which a Word document loads its template is compared with the lists, like any other link.

**What a ticket or a shared report could let out**

- The end of an address that held a mail and a token, a private link written `hxxps://`, a password in a command (`curl -u`, `mysql -p`, `GITHUB_TOKEN=`), the keys of GitHub, OpenAI, AWS, Slack and others.
- The name of a document inside an archive, or of a document that taught the same lesson before a program did. A yes to show a name is now for the thing that was seen, and not for the next ones.
- Folders written in other ways: `/mnt/d/`, `file:///D:/`, `%USERPROFILE%`, `\\server\share`, and mail addresses in capitals.
- What a stranger wrote can no longer make a link, a mention, a title or a ticked box in the ticket. When a private part had to be hidden in a learned rule, the ticket says that the rule can miss the trap as it is.

**Said better**

- The README still gave the results of VirusTotal under the old rule. With a free key, 44 of the 100 recent malware get STOP, and not 60. The other corrected figures are in [the measures](docs/measures.md#what-the-engines-claim-not-how-many-they-are).
- `unknown_origin` and an imaginary path were shown to people. The report now uses words, and "GitHub" when the limit of questions is the one of GitHub.
- "Nothing found" about passwords is no longer shown in favour of a file in which Claude found a theft.
- SECURITY.md says where the identity of VirusTotal is kept, and how to forget it.

## 0.5.0

On 60 malware that it had never met, without a key and before Claude reads, this version gives 8 STOP, 52 CHECK FIRST and no NOTHING FOUND. On 49 honest installers, no STOP, 40 CHECK FIRST and 9 NOTHING FOUND. [What that means](docs/measures.md#050-as-a-whole).

**Is it malware, and what will happen?**

- The report starts with those two answers. The first one names the kind: a stealer, a remote control, a program that locks files, a miner, a spy, a loader. It gives the proofs, who else does the same thing honestly, and what nobody could read. The second one says in plain sentences what the program will do on your PC, and how it is known.
- STOP now needs a harm that something shows. A young site, no signature or an unknown publisher are written apart, as the context. They ask for care, and no longer add up to STOP. A theft, a remote control or a trap do.

**A number of antivirus engines is not a proof**

- The tool said "yes, a known malware" of any file that 20 engines reported. That was wrong. On the 151 answers of VirusTotal that I had kept, two official tools of GitHub got it: frp, reported by 28 engines, and SharpHound, by 47.
- What the engines claim now decides, not how many they are. The brands that sell the same engine count once: seven reports on one archive were a single opinion. STOP needs three separate opinions that name the same harm, or two that name a known malware. The others are told as what they are: "31 engines out of 62 distrust it, without saying what it would do".
- The price is written in [the measures](docs/measures.md#what-the-engines-claim-not-how-many-they-are): no honest file is called malware any more, and 22 of the 44 malware that had STOP for their number alone now get CHECK FIRST, until something shows what they do.
- The register of Team Cymru and Filescan.io give a number without any name. They can worry, and no longer prove. The same goes for the services that report a link: five of them were enough for STOP, and they often copy each other.
- These two answer without a key and have no known limit. When one of them is silent and another one answered, a file is no longer doubtful for that: a free service that many people use at the same time can be tired.

**Known stealers, and where the data would go**

- When a malware has a name, the report says what it is known to take, with the page of [MITRE ATT&CK](https://attack.mitre.org/) or Malpedia: 92 families, from Lumma to Mirai.
- A new step looks for the way out: a Discord channel, a Telegram bot, a mailbox, a server. It also reads the ones that are hidden in base64, in hexadecimal or backwards. The secret part of these addresses is never shown. With your own abuse.ch key, ThreatFox and MalwareBazaar say which malware uses this server.

**A version of two days can wait**

- For a package or a repository, the report gives the age of the version. Under a week, it says until when to wait, and which older version to take meanwhile. When the older one has known holes, it says that too. This is an advice: it changes no answer.

**Each question gets its own answer**

- "Does it look for passwords or accounts?" could be answered by "touches the protections: antivirus exclusion". Each of these is now a step of its own.
- "No program that it can read", "nothing to open", "not in the first million", "not in the catalogue" and "never opened" said too little, or something false. The report now says what was looked at, what that means, and makes a difference between "nothing found" and "I could not look".

**Further when a program resists**

- I had written that nobody reads a program locked with VMProtect in a few minutes. That was wrong. Its compression can be undone without running anything, up to version 3.10: on a real loader of 64 MB, the five missing places came back in three seconds, and one of them named a driver that no step had seen before. The report counts what stays closed: here, 62 functions out of 3,384. On my computer, 21 locked programs out of 23 open this way. The way is described by [VMPUnpacker](https://github.com/oureveryday/VMPUnpacker), [VMPStaticUnpacker](https://github.com/YuroGod/VMPStaticUnpacker) and [VMPStatic](https://github.com/notsnakesilent/VMPStatic).
- When a part stays closed, Claude asks whether you want to go further. A page shows how, and at what cost: first a search by fingerprint, then two services that run the file on a computer made for that, where what you send becomes public. You send it yourself, or not.
- Programs compressed with [UPX](https://upx.github.io/) are opened with its official release, on Windows and Linux. When somebody changed the file so that UPX itself refuses it, the report says so.
- Detect It Easy sometimes names VMProtect in a program whose code is in clear. That name no longer counts when nothing in the file shows such a lock.
- When a program shows something serious, or is too long to be read whole, the instructions around the places that matter are read with [capstone](https://www.capstone-engine.org/). `check.py reverse` lets Claude follow any text or function of Windows through a program: two to five seconds for 75 MB.
- With your own VirusTotal key, the report says what a program did in the sandboxes where others ran it. Nothing is sent: only the fingerprint is asked. On 120 files of the week, two sandboxes agreed against 17 of the 49 malware that they had run, and against none of the 26 honest programs. One sandbox alone is told, and does not weigh.
- Installers made with Inno Setup are opened, with [innounp](https://github.com/jrathlev/InnoUnpacker-Windows-GUI). They were one honest installer out of six in my measures, and nobody looked inside. Their plan says what they copy, start and leave.
- A program hidden inside another one is taken out and checked like the rest.
- The texts of a big program are read to the end. The reading stopped after 400,000 of them, which cut 15 of 45 big honest programs.

**Where a document leads**

- The only malware that still got NOTHING FOUND in my measures was a PDF with a button. The sites to which a document or a mail leads are now compared with the lists of dangerous sites, the filters and the registers. A new one, a shortened address or a page that anybody can open, even on the site of Google, gives CHECK FIRST, with the name of the site. None of them is opened. A PDF inside a ZIP gets the same question.

**Share a report, if you want to**

- At the end of a check, a button of the panel shows what others would read. The name of your Windows account, your folders and what your PC has are taken out, and Claude can hide the name of the file. You send the report to a friend, or paste its text in a Gist of your own GitHub account. It is yours, and you can remove it. No site collects these reports. Documents, mails, personal links and commands that hold a password cannot be shared.

**A ticket that is worth reading**

- The ticket that the plugin writes for you said too little to correct anything: no fingerprint, no answer, no proof, a title that was cut, and one small box half in English and half in French. It now has one box for each question: what was checked, what is wrong, what shows it, the rule, the version. I looked at how uBlock Origin, Sigma and Elastic ask for theirs.
- For a program, it gives the name and the fingerprint, so that I can find it again. For a document, a link made for one person or a command with a password, it gives neither. Claude can hide them for a program too.
- It says what the rules alone answered, then what Claude concluded, with the signs, the file of each one and the sources that did not answer. A false alarm gives the fingerprint of the very file where the rule rang, and a step that crashed gives the line of the code.
- One form in English and one in French. The same one serves those who do not use the plugin, and only its box "What is wrong" is required.
- A learned rule is written on several lines. When all its texts hold the same name, the ticket says that the same trap under another name would pass, and Claude is asked for a better one.

**Harder to fool**

Before its release, this version was read again line by line, only to prove it wrong. Each case that came out is now a test:

- A decoy named `setup.bat.part`, beside `setup.bat` in an archive, kept the real script out of the check.
- A broken shortcut, or a badly written link, stopped the reading of the ones that came after it.
- A web page made for that could keep the check busy for many minutes.
- Eight brands that sell one engine were counted as one or two engines that are wrong, and the malware got NOTHING FOUND. Grouping them can take away a proof, and never an alarm.
- The address of a stolen channel was hidden in some places of the report and written whole in others. It is now hidden wherever something is written, also when it is cut, coded or written backwards, and once more before a report is shared.
- 300 letters could unfold into hours of reading. All the coded texts of a check now share 25 seconds, and the report says when some were left.
- A lock behind another lock, and a program for Linux whose compression was changed on purpose, were said clean.
- Two signs that have nothing in common, in two files of a big application, no longer add up to STOP when one of them is a public rule that is not sure of itself. Factory, an honest program of 292 MB, got STOP this way.
- A certificate taken back by Windows was only recognised in English and in French. The names of makers of drivers, which home-made certificates borrow, are now known too.

**Also**

- The report is easier to read: bigger text, plain titles, the answer first. Light or dark.
- A learned rule was refused when the file was too big, even when the rule was right. Files are now read up to 300 MB.
- The name of a Windows account with a space in it was only half removed from a ticket. Folders outside of the one of the person, shared computers, mail addresses and links made for one person are now removed too.

## 0.4.3

**Big installers in one to three minutes**

- Without capa and FLOSS, eight big installers of the week took from 2 to more than 15 minutes. They now take from 1 to 3, with the same answers and the same findings. An installer can hold twenty thousand small files, and each one was read with the memory of a very big one.
- The words that give a program away are looked for all at once, and only where they can begin.
- Small archives inside an installer are opened several at a time.
- capa and FLOSS no longer wait for the other readings.

**What the first real malware taught**

- A script that lost the end of its name, such as `i` or a fingerprint, was taken for a text and could get NOTHING FOUND. What it holds now tells that it is a script.
- A web page received as a file, which runs code or leaves for another site when it opens, is now always CHECK FIRST at least.
- Started from PowerShell 7, the check could not read any signature: Windows gave no answer, and nothing was said to be signed.

**Measured every week on new files**

- `bench/weekly.py` draws files that came out this week, installers and malware, checks them, and says where the tool was wrong. Nobody chooses them, and the list is written before the first answer.

**Thanked by name, if you want**

- The ticket has a box to tick. The notes of the version that corrects the mistake then thank you by your GitHub name.

**Fewer alarms for nothing**

- Programs that colour code hold the list of PowerShell words, where `iex` is close to `irm`. It was taken for a command that runs a script of the web at once. Together with one other sign it gave STOP to honest installers: two out of the first 80 that I drew.
- "Its code is able to film with the webcam" was said of honest installers because of their NSIS uninstaller: two out of the 24 that I checked with capa. It sees a webcam in one number, which means something else for most windows. The library that a webcam needs must now be there too.
- "mapping driver", which is the name of an honest driver of Linux, was read as the loading of a hidden driver. The files of Linux come with programs such as Zig.
- `UAC.dll`, a module of NSIS that honest installers carry, counted as a sign of malware because a public rule recognises it. It is now told without any weight.

**Also**

- `check.py` ended with the code of STOP when it was called in a wrong way, and with the code of CHECK FIRST when it crashed. It now ends with 3 in both cases, and accepts its options before the name of the file.
- Two checks that started in the same second, on files of the same name, wrote in the same folder. Each one now has its own.
- One program whose notes for debugging are cut made the reading of all the programs fail.
- An empty variable, such as `VT_API_KEY=`, switches this source off, even when Windows keeps a key.

## 0.4.2

**Risky without being malware**

- The second answer, what a tool costs even when it steals nothing, is no longer only about cheats and drivers. It also covers activators and cracks, programs that use your accounts against the rules of a service, and apps that lend your connection. Claude says so after reading, and each has its own warning.
- Words are not acts. A program that replaces words was presented as a game cheat, because its table held the word "aimbot". When only words point to such a tool, the answer now says "to be confirmed".
- Claude can say, after reading the place, that these words are there for another reason. The label goes away, the answer stays the same, and the plugin notes a lesson so that the rule gets better.

**Report a mistake without writing anything**

- When a lesson is worth sending, the panel shows a button, and Claude says it in one sentence. The ticket is already written, short, and in your language. You read it on GitHub and press Create. It was a long text to read, a long link to copy and a form of five boxes.
- Each lesson is offered once, and one at most for each check.
- The name of the checked file is taken out of the ticket.
- The form for those who do not use the plugin only requires one box.

**The same trap counts once, in any words**

- Two descriptions of the same trap made two lessons, so that none ever came back three times. Close sentences are now recognised, and Claude is shown the earlier lessons to put together those that say the same thing in other words.
- A lesson counts the different things that taught it. The same file checked three times is one.

## 0.4.1

**A panel that is quick to read**

- The panel shows first what is wrong or worth a look. The steps that met nothing are counted on one line for each stage, and a button shows them all.
- Colors say what goes well and what does not: green for a step that looked for something bad and met nothing, amber for what is worth a look, red for an alert. Green never means safe, and NOTHING FOUND only turns green once Claude has concluded.
- Each answer names its source, under the answer.
- What Claude has to check is on the route from the start, in the queue, in progress or done.
- When nobody guarantees a program, the steps that explain it, such as a missing signature, are in amber.
- The report has the same colors and the same words.

**Two ways to block a check, closed**

- A page made of hundreds of small comments, or an awk pattern full of brackets, could block the check for good. CodeQL found both.
- Connections older than TLS 1.2 are refused by the code itself, and no longer only by the settings of Python.

**Big installers**

- The check of a very big installer no longer takes more than ten minutes. One of 208 MB took 662 seconds, and now takes 415. Programs made with Bun hold hundreds of small compressed pieces: they are taken out in one go, and what stays closed makes one line in the report.
- What could not be read inside an installer is said, and forbids NOTHING FOUND.
- A tar whose files were all taken out is not searched a second time, unless something hides in it: after its end, between two files or in its notes.

## 0.4.0

**Cheats, spoofers and drivers**

- They are checked like anything else, and get two answers that are never mixed: is it malware, and what does it do to the computer. The panel, the report and the answer of Claude keep them apart.
- Such a tool never gets NOTHING FOUND, even when it steals nothing. No explanation, no correction and no lesson can soften it, and the tests of the last version check the next one.
- A script that turns the list of vulnerable drivers of Windows back on is no longer taken for one that turns it off.

**Getting started**

- `/whatwillrun:setup` shows what is ready on the computer and what is missing, installs the tools after a yes, and ends with a try on a harmless trap.
- In a terminal too narrow for the panel, a line says where the check is.
- The libraries of the plugin come from a lock file, with their fingerprints.

**It learns**

- The plugin learns from its checks, on your computer. What was judged STOP is STOP again, and an earlier good answer never counts in favour of anything.
- Claude can keep a YARA rule for what the other steps missed. A rule that also rings on the ordinary files of your computer is refused.
- When you say that an answer was wrong, the next check of the same thing takes it into account.
- The plugin can write an issue from a lesson, without your name, your folders or a private address. You read it and send it yourself, or not.

**Links and files**

- When a link promises a file and gives a page, the check says that nobody has looked at the file, and why, for example because the site asks to log in first. It could get NOTHING FOUND.
- With a personal key for VirusTotal, the check of a link lists the known programs that name this site.
- Installers that keep their files as zstd archives are opened too.
- Says when the real-time protection of Windows is switched off, or when the lists of Microsoft Defender are old. This changes no answer: it tells you what a mistake would cost.

**Also**

- A step that Claude could not settle is shown with a warning, no longer with a tick.
- The plugin says CHECK FIRST, like the command. It said TO CHECK.
- Install commands, installers and attacks were measured again: same answers as version 0.2.0 on the same lists.

## 0.3.0

- The Claude Code plugin now checks files, links, mails, packages, extensions, skills and MCP servers, and no longer commands only.
- The check is visible while it runs: a panel beside the conversation shows each step, the tool or the source used and its answer. It stays there after `/clear`, and `/route` brings it back. A page keeps the whole route, what could not be checked and what left the computer.
- The plugin uses existing tools in fixed versions, compared with their fingerprints: Detect It Easy, 7-Zip, YARA Forge, capa, FLOSS, ILSpy and the rules of GuardDog.
- No key and no account are needed. VirusTotal is optional, with an identity of your own.
- Says when a program or a package writes to the AI that examines it, to deceive it: false conclusions, words chosen to make it refuse. No false alarm on 1,499 ordinary programs, 6,000 files of code and 12 programs of AI applications.
- Claude can set aside a sign that is not a proof only by writing the reason, which the report shows.
- A path where there is no file is said, and gets no answer. It was read as a command and got NOTHING FOUND, as did a path with an accent piped on Windows.
- A program that comes from a folder of another computer, such as `\\server\share\setup.exe`, gets CHECK FIRST. It got NOTHING FOUND. Such a path is never opened to look at it, because Windows would send the account of the person there.
- A page or a script that starts with thousands of empty lines no longer blocks the tool.
- Fixes the requests to sites that check their own name strictly: the usual port was added to it, and some answered with another page.

## 0.2.0

- A program without any detection no longer counts as recognised when fewer than 10 people have sent it to VirusTotal, unless it comes from an established project. The installer of a real campaign got NOTHING FOUND this way.
- "Known malware" now needs 5 of the 11 big engines, or 3 of them and a name shared by two companies. Engines of one company count once, and words that name nothing are ignored, with the list of [AVClass](https://github.com/malicialab/avclass). pe-sieve and restic no longer get STOP.
- `--deep` looks closer at what is reported: whether the big engines agree, whether the name they give is the one of the project, and whether the file was published by the account that published the older ones. It can lift a STOP that has an explanation, and then answers CHECK FIRST. What is written in a script is never lifted.
- The silence of VirusTotal about an archive no longer counts when it saw nothing inside. A fake game with one detection out of 58 got NOTHING FOUND this way.
- With a free key of abuse.ch (`ABUSECH_AUTH_KEY`), a program that MalwareBazaar has gets STOP, whatever VirusTotal says. `--deep` only lifts it when the name of the sample is the one of the project.
- A program that nobody vouches for is looked up in the catalogue of winget. The very file that Microsoft lists, or a new file from the place where its publisher puts its programs, no longer gets CHECK FIRST for being rare. The package must have been in the catalogue for a year, and what an engine reports is never excused.
- An official program that MalwareBazaar also has, such as 7-Zip 22.01, gets CHECK FIRST instead of STOP.
- When VirusTotal has no key, no answer or no knowledge of a file, the free register of Team Cymru is asked. No account is needed.
- A project with no command and no program to follow gets CHECK FIRST unless it is established: nothing was checked. The programs that its text offers with a link are followed too.
- What a terminal answers in the README of a project is no longer read as a command, and neither is `curl … | sh` without an address. A line that could be run is still read, so that nothing can hide there.
- Finds a file in an archive when the script gives its name without the folder, or with a star, as the installers of pnpm and Nix do. An archive that is only too big is no longer called protected.
- Says when a project takes the name of a much better known one (with `--deep`).
- Says when a program is signed with a certificate that its issuer has taken back.

## 0.1.0

First version.

- Follows a command, an address, a GitHub project, a file or a fingerprint, step by step, without running anything.
- Reads PowerShell, sh and bash, and batch files, including code that is encoded, compressed, encrypted or cut in pieces.
- Three answers (STOP, CHECK FIRST, NOTHING FOUND), in English or French, as text or JSON.
- Compares fingerprints with VirusTotal when a key is given, and shows the age and the audience of GitHub projects.
- Comes with a Claude Code plugin.
