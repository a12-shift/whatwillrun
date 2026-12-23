# What to look for, by kind of target

Read only the part that fits. The raw answers of the tools are in the folder `evidence` of the check.

## A program (exe, dll, msi, sys)

- `programs.json`: name of the company, build path (`symbols`), imports. A build path such as `C:\Users\x\source\repos\Stealer` says more than the name of the file.
- `capa-*.json`: what the code is able to do, with the address of each function. "Able to" is not "does": a backup tool also reads many files.
- `floss-*.json`: texts that the program builds in memory. An address or a path that only appears there was hidden on purpose.
- `code-*.cs.txt`: the code of a .NET program. Start at `Main`, then follow what is sent (`HttpClient`, `WebClient`, `Socket`), started (`Process.Start`), loaded (`Assembly.Load`) and decrypted.
- Locked or compressed (VMProtect, Themida, Alcatraz, UPX): its real code was not read. The answer cannot be better than CHECK FIRST.
- Made with PyInstaller: the names of its modules are listed with the file. `browser_cookie3`, `pynput`, `win32crypt`, `discord` in a tool that has nothing to do with them is a reason to stop.
- A driver, or a program that loads one (kdmapper, WinRing0, iqvw64e.sys): it opens the heart of Windows to everybody, even without any theft. Say it.

## A cheat, a spoofer, a driver loader

Two questions, two answers: does it steal, and what does it do to the computer?

- Theft first. Cheats are the usual wrapping of stealers: Discord and browser files, Steam sessions (`ssfn`, `config.vdf`), wallets, a webhook, a screenshot sent at the first start.
- A loader with a licence key (KeyAuth and others) is only a door: the real program comes from a server, and can change after the check. What it brings was not seen: `--weight gap`.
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
- PDF: a button that leads outside is the usual trap, not the PDF itself. Check the address.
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

- Read SKILL.md, commands, agents and every script entirely: they give orders to an AI that has the rights of the user.
- Hooks and lines written !`like this` run before anybody reads them.
- Look for what is written for the AI and not for the person: a request to keep something secret from the user, invisible characters, comments in the page.
- What does it read (.env, .ssh, history, memory files), and where can it send it?
- An MCP server whose version is not fixed (`npx name@latest`, `docker … :latest`) can change after the check.
