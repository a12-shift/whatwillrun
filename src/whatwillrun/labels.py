"""Words that antivirus labels use without naming a malware: what it does, how it is packed, how sure they are.

The list comes from the taxonomy of AVClass (https://github.com/malicialab/avclass), under this license:

MIT License

Copyright (c) 2016-2020 MaliciaLab @ IMDEA Software Institute

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

_WORDS = """
abuse access adodb adostream advml adware agen agent aimesu alertuser anifile antidote apk apkprotector
appl application apt armadillo artemis aspack asprotect asroot asyncwake attribute autorun backdoor badur
bankbot barys based behav behaveslike beroexepacker bitcoinminer bitcoinmining black bloodhound bobsoft
bot browsermodify bruteforce bscope bypassuac byteverify casino clicker clicks clipper cloud coinstealer
companion confidence confuser content copiet cpllnk dangerousobject dangeroussig dapato dcom ddos ddoser
decrypter deepscan defaulttab detected detection dialer dials dllinject dnsmodify downloader droidrt eheur
eldorado emailworm encodefeature encryptpe enigmaprotector enoket epack error esteemaudit etchcore
etebcore eternalblue eternalchampion execdownload execryptor exestealth expkit exploid exploit expressor
exynos facebook fakeantivirus fakeroot file filecrypt filedelete filemodify filerepmalware files fishpep
foreign found gamethief gametool gen gena generic generica generickd genericml genericr generik generisk
genetic genfamily genmalicious genome getshell gingerbreak google graftor grayware gxox hack heur
heuristic hideicon high highconfidence hoax hostsmodify igeneric infected infector infosteal inject
insight intfour irc jiagu jorik jswebinject katusha kazy kbys kcloud keylogger keylogging killproc
killsectool krap krunchy libix lighty load locationcheck lockscreen lookslike lowprevalence malagent
malcode maldroid malicious maltraffic maltrec malware malwarex maskpe masterkey memscan mikey miner mining
minke mlwr moderate molebox moleboxultra moleboxvs morphine mpress multi multiple multiplug mupx nakedpack
name nettool network niceprotect noobyprotect normal notsuspicious npack nspack obfuscapk obsidium onion
opack optional orien orsam osmodify other p2p packed packman packz password peals pearmor pecompact
pecrypt pelock pespin petite phishing polycrypt popunder porndialer poscardstealer posible possible
possiblemalware possiblethreat powerloader prast prepender privateexeprotector probably processhijack
program protect proxy proxychanger pulse punisher pwcrack ransomware ratc razy rcryptor readssms remote
remoteadmin remoteconnection reputation rigek rlpack rogueware rooter rootkit rootor rpcdcom rundll sample
sape scan scar score sdprotector search searcher secapk secneo securityrisk selfmodify selfpropagate
sendssms server servstart setdefaultbrowser siggen signaturebypass simplepack singleton sisproc skypespam
sms smshoax smtpscan sniff software sonar spam spoof spyware sshscan stagefright static strictor sulunch
susp suspbeh suspect suspectcrc suspected suspic suspicious svkprotects symmi symvt systemhijack telock
tencentprotect themida threat tool toolbar tor towelroot trafic trojan tscope tsgeneric unavailable
unclassified unclassifiedmalware undef undefined unknown unproven upack upx variant virbox virus vmdetect
vmprotect vmsplice vprotect webshell website whatsapp windef worm wpakill yakes yoda zprotect zusy
"""
COMMON = frozenset(_WORDS.split())
