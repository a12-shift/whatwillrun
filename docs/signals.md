# What whatwillrun looks for

## One is enough for STOP

An ordinary installer has no reason to do any of this.

| Signal | The script or the site… | Family |
|---|---|---|
| `antivirus_off` | turns the antivirus off | evasion |
| `amsi_bypass` | stops Windows from inspecting the scripts that follow | evasion |
| `encrypted_code` | contains encrypted code, with its key, that is decrypted and run | hidden |
| `runs_from_excluded_folder` | tells the antivirus to ignore a folder, then runs a program from it | evasion |
| `remote_control` | opens a remote control session on this computer | control |
| `page_as_program` | runs a web page as a program with full rights (mshta) | hidden |
| `fake_check` | ends with a message that imitates a human check, as fake captcha pages do | lure |
| `steals_and_sends` | reads passwords, keys or wallets, and sends data out | theft |
| `destroys_data` | erases a disk, the backups, your documents or a whole system folder | damage |
| `answer_as_code` | runs what a name server (DNS) or a finger server answers, a way in that nothing watches | hidden |
| `picture_as_code` | runs code hidden in a picture | hidden |
| `runs_in_memory` | loads a program from the internet directly into memory, so that no file can be examined | hidden |
| `remote_library` | runs a library from the internet | hidden |
| `fake_address` | the name of the site imitates another one with letters of another alphabet | lure |
| `hides_itself` | the command itself is written so that you cannot read what it does | hidden |
| `known_malware` | is a known malware | reputation |

## Two from different families give STOP, one gives CHECK FIRST

Some honest installers do one of these. Few do two of different kinds.

| Signal | The script or the site… | Family |
|---|---|---|
| `antivirus_exclusion` | asks the antivirus to ignore a folder or a file | evasion |
| `protection_off` | turns off a protection of the system | evasion |
| `quarantine_removed` | removes the mark that makes macOS check a downloaded file | evasion |
| `erases_traces` | erases traces (history, logs) | hidden |
| `moves_data` | copies your documents elsewhere, then erases them from their place | damage |
| `hidden_window` | runs in a hidden window | evasion |
| `hidden_file` | runs a hidden file from a temporary folder | evasion |
| `password_archive` | opens an archive whose password is written in the script, which blinds the antivirus | hidden |
| `different_answer` | the site gives another content to a browser than to this command | lure |
| `encoded_command` | runs an encoded command | hidden |
| `encoded_code` | decodes hidden code | hidden |
| `encoded_file` | decodes a hidden file | hidden |
| `hidden_code` | contains hidden code (encoded text) | hidden |
| `disguised_command` | writes the name of a command in a disguised way | hidden |
| `lookalike_letters` | uses letters from another alphabet that look like ordinary ones | hidden |
| `invisible_text` | contains invisible characters | hidden |
| `padding` | pushes the rest of the text out of sight with a long blank | hidden |
| `memory_program` | loads a program directly into memory, where nothing remains on the disk | hidden |
| `runs_downloaded_code` | runs code downloaded at that moment | hidden |
| `reads_secrets` | touches passwords, keys or wallets kept on the computer | theft |
| `chat_webhook` | sends messages to a Discord or Telegram channel | theft |
| `takes_screenshot` | takes a picture of the screen | theft |
| `records_keys` | can record the keyboard | theft |
| `asks_password` | asks for the password in a fake window | theft |
| `starts_with_computer` | installs itself to start with the computer | persistence |
| `loads_everywhere` | asks the system to load a library into every program | persistence |
| `opens_the_door` | adds a key that lets somebody connect to this computer later | control |
| `writes_disk` | writes over a whole disk: check twice which one | damage |
| `raw_address` | comes from a numeric address, without a site name | origin |
| `file_drop` | comes from a site where anyone can drop a file | origin |
| `owner_without_history` | the GitHub account behind it has no followers and no other project | origin |
| `new_hand` | was published by an account that had never published a file of this project | origin |
| `detected` | is distrusted by several antivirus engines, and too few of them say what it does: this is no proof | reputation |
| `disputed_sample` | is in the malware collection of MalwareBazaar, but it is also the very file that winget, the catalogue of Microsoft, distributes: a mistake, or an honest tool that an attacker used | reputation |
| `revoked_certificate` | is signed with a certificate that its issuer has taken back | reputation |
| `mines_coins` | mines cryptocurrency | abuse |

## Said, without changing the answer

Common in honest installers, but good to know before you start.

| Signal | The script or the site… | Family |
|---|---|---|
| `installs_service` | installs a service | persistence |
| `adds_source` | adds a source of programs: from now on, the system will trust what it publishes | origin |
| `asks_admin` | asks for administrator rights | control |
| `sends_data` | sends data out | theft |
| `plain_http` | travels without encryption (http) | origin |
| `short_link` | is behind a shortened link | origin |
| `page_for_browsers` | the site shows an ordinary page to browsers | evasion |
| `better_known` | takes the name of a project that is much better known: make sure that this is the one you want | origin |
| `other_fingerprint` | is not the file that winget, the catalogue of Microsoft, knows at this address: a new version, or a file that somebody replaced | origin |
| `doubt` | is reported by one or two antivirus engines | reputation |
| `never_seen` | has never been seen by VirusTotal | reputation |
| `rarely_seen` | almost nobody has sent it to VirusTotal yet, so the silence of the antivirus engines proves nothing | reputation |
| `closed_archive` | VirusTotal could not look inside this archive, so the silence of the antivirus engines proves nothing | reputation |
