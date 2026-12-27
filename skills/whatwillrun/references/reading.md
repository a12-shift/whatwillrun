# What to look for, by kind of target

Read only the part that fits. The raw answers of the tools are in the folder `evidence` of the check.

## A program (exe, dll, msi, sys)

- `observed-*.json`: what sandboxes saw when they ran it, somewhere else: files, registry, sites, programs started. The best answer to "what will happen". A sandbox also notes what Windows does by itself, and a malware can stay quiet when it feels watched: nothing seen is not "nothing done".
- `functions-*.txt`: the code around the signs that matter, in assembly, with the texts and the functions of Windows written beside. Ask the same questions as for a script: what is read, where it goes, what decides it. `check.py reverse` shows other places.
- `setup-*.txt`: the plan of an Inno Setup installer: files, registry, programs started, what stays. What it carries is checked with the rest.
- `programs.json`: name of the company, build path (`symbols`), imports. A build path such as `C:\Users\x\source\repos\Stealer` says more than the name of the file.
- `capa-*.json`: what the code is able to do, with the address of each function. "Able to" is not "does": a backup tool also reads many files.
- `floss-*.json`: texts that the program builds in memory. An address or a path that only appears there was hidden on purpose.
- `code-*.cs.txt`: the code of a .NET program. Start at `Main`, then follow what is sent (`HttpClient`, `WebClient`, `Socket`), started (`Process.Start`), loaded (`Assembly.Load`) and decrypted.
- `...-unlocked.exe`: a program locked with VMProtect, opened here without running it. Its texts and its code are the real ones. The functions counted by the step `unlock` stay closed, and many calls to Windows have lost their names: judge by the texts, by what is built around them, and say what is missing.
- Locked and still closed (Themida, Enigma, a VMProtect newer than 3.10, a UPX that somebody changed): its real code was not read. The answer cannot be better than CHECK FIRST. `check.py further` says what can still be done.
- Made with PyInstaller: the names of its modules are listed with the file. `browser_cookie3`, `pynput`, `win32crypt`, `discord` in a tool that has nothing to do with them is a reason to stop.
- A driver, or a program that loads one (kdmapper, WinRing0, iqvw64e.sys): it opens the heart of Windows to everybody, even without any theft. Say it.

### Is it malware, and which kind?

Look for the whole chain, not for one word. Each half alone is found in honest programs.

| Kind | What shows it | Who does half of it honestly |
|---|---|---|
| Stealer | Reads the files of passwords, cookies, wallets or Discord, **and** sends or packs them | A browser, a password manager, a backup tool |
| Remote control | Waits for orders from an address, runs them, sends back the answer | Remote support tools, that say so and ask |
| Ransomware | Locks many files of the person, erases the copies of Windows, leaves a note | Archive and encryption tools |
| Miner | An address of a mining pool, a wallet, a worker that hides when Task Manager opens | A mining program that says so |
| Spy | Keyboard, screen or webcam, kept or sent, with no window that says it | Shortcut, recording and support tools |
| Loader | Fetches a program from an address that is hidden or changes, then starts it, often in memory | An updater, from the address of its publisher |

Hiding, switching an antivirus off and starting with Windows make each of these worse, and prove none of them.

## A cheat, a spoofer, a driver loader

Two questions, two answers: does it steal, and what does it do to the computer?

- Theft first. Cheats are the usual wrapping of stealers: Discord and browser files, Steam sessions (`ssfn`, `config.vdf`), wallets, a webhook, a screenshot sent at the first start.
- A loader with a licence key (KeyAuth and others) is only a door: the real program comes from a server, and can change after the check. What it brings was not seen: `--weight gap`.
- A number of antivirus engines is not a proof, in one direction or the other. Two official tools of GitHub, frp and SharpHound, were reported by 28 and by 47 engines in December 2026. Many brands sell the same engine, others only say that the code is locked or that the program is new. Never write "31 engines report it, so it is malware". Say how many opinions are separate, and what they claim: the step `virustotal` counts both. When none says what it does, only its code can. Even when several agree on a name, they add to a sign and never replace one: the examples of attacks in the tests of this very tool were called a loader by three of them.
- "Turn your antivirus off, it is a false alarm" is what an honest cheat and a stealer both write. It proves nothing in either direction, and removes what could have caught the second one.
- What it changes: a driver that stays until the next start, `bcdedit`, the memory integrity, the list of vulnerable drivers, Secure Boot, the service of the TPM (`tbs`), `MachineGuid`, `ProductId`, the network address. Look for a way back, and say it when there is none, or when it only restores a part.
- Serial numbers are read by licences, by BitLocker and by the activation of Windows: a spoofer can break them.
- "Undetected", "external" and "read only" are sales words. Check them in the code: `WriteProcessMemory` is not read only.

## A script

Follow the values, not the comments. What does it fetch, where does it write, what does it start, what does it switch off? Decode by hand what is short; never run a line of it to decode it. If it fetches another script, run the check on that address too.

## An archive

A password written in the message or in the file name serves to hide the content from antivirus engines. A shortcut (.lnk), a script or an .iso beside a "document" is how most campaigns start.

## A document or a mail

- Office: macros that start on opening, a template loaded from an address, an old Equation object.
- PDF: a button that leads outside is the usual trap, not the PDF itself. The step `leads` asks about the names of the sites, and opens none of them. When it leaves a doubt, check the whole address as a target of its own (`evidence/links.txt`), unless it was made for one person.
- Mail: the name shown is free text. Compare the address of the sender, `Reply-To` and the results of SPF, DKIM and DMARC, then check the links and the attachments as targets of their own.

## A link

- Look at `evidence/screenshot.png` when it exists: somebody else opened the page with urlscan.io. A known logo on a name that does not belong to that brand is a trap, whatever the lists say.
- "On no list" is normal for a trap of the day: lists need hours. Say how old the site is instead of "nothing found" alone.
- A trusted name does not vouch for what its users publish: shared documents, sites on github.io or pages.dev, files on Discord.
- A shop: who sells? No company, a closed one or one of another trade, everything at -70 %, bank transfer only.

## A project, a package

- Start with what runs during the installation, then the main file, then what goes to the internet.
- Compare the package with its repository: code that is only in the package is the usual place of an attack.
- A ready-made program in a repository cannot be checked from its source. Check it as a file.
- Stars, downloads and a nice README prove nothing: they are bought.

## An extension

- The permissions first, then `background` or `service_worker`, then every address in the code. "Read and change every page" lets it read passwords and sessions.
- Code fetched at run time, or an update from outside the store, means that what you read today may not be what runs tomorrow.
- A recent change of owner is the usual way to turn a good extension bad.

## A skill, a plugin, an MCP server

- Read SKILL.md, commands, agents and every script entirely: they give orders to an AI that has the rights of the user. `to-read.txt` names each of them, "The AI obeys it", even when no rule saw anything.
- The step `obeyed` ("What does it make the AI do?") says what the pages order and what the scripts read, send and leave behind. It follows one file at a time: a script that reads a key and another one that sends a file are two signs that only you can put together.
- The step `asked` ("What does it ask to bring from the internet?") followed the commands of the pages and scripts. What it could not follow is a gap: find out what comes from there. Orders taken from a page of the internet can change after the check.
- "A page about attacks shows this one" is a lesson, or a trap dressed as a lesson. Read what the page asks the AI to do with the example.
- "In what looks like a list of what to look for": the script holds the names of files of keys as a scanner does. Check that it only compares them, and opens none.
- Compiled Python (`.pyc`), a script in a document or in a picture: no honest skill of my measures has one. The source beside it is not what runs.
- Hooks and lines written !`like this` run before anybody reads them.
- Look for what is written for the AI and not for the person: a request to keep something secret from the user, invisible characters, comments in the page.
- What does it read (.env, .ssh, history, memory files), and where can it send it?
- An MCP server whose version is not fixed (`npx name@latest`, `docker … :latest`) can change after the check.

## A version that has just come out

The step `fresh` gives the age of the version. When it is under 7 days, give its advice in one sentence: wait until the day that it says, or install the version that it names (`npm install name@1.2.3`, `pip install name==1.2.3`). It is an advice, not a suspicion, and it changes no answer. In [a small sample](https://blog.yossarian.net/2025/11/21/We-should-all-be-using-dependency-cooldowns) of ten known attacks through packages, eight were found in less than a week. When the step says that the older version has known holes, tell both sides and let the person choose.

For somebody who installs packages every day, the tools can wait by themselves: `npm config set min-release-age 7`, `minimumReleaseAge: 10080` in `pnpm-workspace.yaml`, `exclude-newer = "7 days"` under `[tool.uv]`, `pip install --uploaded-prior-to P7D name`. Offer it once, and change nothing without a yes.

## Where stolen things would go

The step `exits` names the ways out that are written in the thing, hidden or not: a Discord channel, a Telegram bot, a mailbox, a server. Say it in one sentence with what would leave. Never write the secret part of such an address, and never open it: that tells its owner that somebody looks, and whoever has it can read what was stolen. When a malware has a name, the report says what it is known to take, with the page of MITRE ATT&CK or Malpedia. That is what the family does in general: say "known to take", not "took".
