# Who is contacted

Every site that the scripts can contact, and what it is told. No file is ever sent. A test compares this page with the code.

## Told something about what is checked

| Site | What it is told | When |
|---|---|---|
| The sites of the target | An ordinary request, as the command or a browser would make | A command, a link, a project. Not for a link made for one person, unless you accept. A file posted on Discord is downloaded: Discord tells nobody who took it |
| `www.virustotal.com`, `ai.virustotal.com` | Fingerprints, the name of a site and the address of a link. With your own key, also what its sandboxes saw for a fingerprint | Only if you connected VirusTotal |
| `mb-api.abuse.ch` (MalwareBazaar) | Fingerprints | Only with your own key |
| `threatfox-api.abuse.ch` (ThreatFox) | The fingerprint of the file, and the numbers of the servers that it names | Only with your own key |
| `cloudflare-dns.com` | Fingerprints, as a question to the register of Team Cymru | Files and commands |
| `www.filescan.io` | Fingerprints | Files |
| `api.osv.dev` | Names and versions of packages | Packages and extensions |
| `registry.npmjs.org`, `api.npmjs.org`, `pypi.org` | Name of the package | Packages |
| `main.vscode-cdn.net`, `marketplace.visualstudio.com`, `open-vsx.org`, `clients2.google.com`, `edge.microsoft.com` | Name of the extension | Extensions |
| `github.com`, `api.github.com`, `codeload.github.com`, `raw.githubusercontent.com` | Names of projects | Projects, and programs that come from GitHub |
| `security.cloudflare-dns.com`, `freedns.controld.com`, `dns.adguard-dns.com`, `dns.google` | Name of the site | Links, and the sites to which a document or a mail leads |
| `urlscan.io` | Name of the site | Links |
| The register of the ending (RDAP, or WHOIS on port 43 after `whois.iana.org`) | Name of the site | Links, and the sites to which a document or a mail leads |
| `recherche-entreprises.api.gouv.fr` | The company number written on the page | Links to French sites |
| `discord.com` | The code of an invitation | Discord invitations |

## Told nothing: a public list is downloaded, then read on this computer

| Site | What comes from it |
|---|---|
| `phishing.army`, `hole.cert.pl`, `cdn.discordapp.com`, `dl.red.flag.domains`, and MetaMask and HaGeZi on `raw.githubusercontent.com` | Lists of dangerous sites |
| `tranco-list.eu` | The most visited sites |
| `data.iana.org` | Which register keeps which ending |
| `cdn.winget.microsoft.com` | The catalogue of winget |
| `raw.githubusercontent.com` | Known vulnerable drivers (LOLDrivers), extensions removed by their store |
| `github.com` and the other addresses of [tools.json](tools.json) | The analysis tools, after a yes |
| `github.com` | The text of a ticket that somebody chooses to publish, in their browser, after their yes or their press on the button. For a program, it holds its name and its fingerprint, unless they asked to hide them. They read it there and send it themselves |

## Only shown as links

`gist.github.com` (to post a report yourself), `threatfox.abuse.ch`, `attack.mitre.org` and `malpedia.caad.fkie.fraunhofer.de` (what is known of a malware), `tria.ge` and `www.unpac.me` (to have a locked program opened elsewhere), `www.npmjs.com`, `chromewebstore.google.com`, `osv.dev`, `auth.abuse.ch`, `annuaire-entreprises.data.gouv.fr`, `cert.pl`, `red.flag.domains`. The scripts do not contact them.
