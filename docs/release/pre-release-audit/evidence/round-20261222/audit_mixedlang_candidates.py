#!/usr/bin/env python3
"""Curate possible untranslated English prose in non-EN catalog messages.

Technical nouns, CLI verbs, flags, placeholders and status enums are excluded.
Messages retaining >=2 common English prose words are written as candidates
for human review (not asserted defects).
"""
import json, re, os

REPO = "/home/user/Doubao/chats/38461418136978434/Xray_bash_onekey"
EVID = os.path.join(REPO, "docs/release/pre-release-audit/evidence/round-20261222")
cat = json.load(open(os.path.join(REPO, "internal/i18n/catalog.json"), encoding="utf-8"))

ALLOW = set("""
xray nginx acme tls dns tsig eab uuid bbr tcp udp url cli fa ocsp alpn mtu cdn sni ws
grpc reality vless vmess ss h2 http https quic fallback dialer router balancer block guard
fail2ban firewall rill rillml speedtest geodata geosite upstream digest relay probe node
relay-probe relay-config bittorrant status policy isolate reject decoy decoydomain denyport
metadata schema version engine role transport mode observe-only normal safe-disabled
route-stage observe assist auto fuse-ack install uninstall verify diagnose timeline share
generate config edit user list add remove uuid public-port config-edit backup create restore
repair recover bridge metadata import export schedule service start stop restart reload logs
show follow clean rotate traffic iftop net tcp plan apply rollback backupCreate dryrun
previewbackend realitybalanceprimary realitybalancesecondary standard tls websocket xhttp
wspath xhttpath domain servername heading installhint relayinstallhint rillhealthy
rillmlinstalled rillmlmissing rillmissing title legacy audit firewallactions geodatarefresh
geodatascheduleinstall geodatascheduleremove geodataupdate rillml action timeline reinstall
rollback upgrade confirm settings terminal ascii envhint target result fileabsent fileowned
sent received rotate entry shortids autadd currentcount list manage remove removetarget
ops failureline restartcount services webroot cleanup planchanged already commitunreachable
configtruth enabled inbound digest caproductionchoice productionshort prompt stagingshort
remove verifytimer verify summary activate services candidateline validate exits
nomanagedupstream realityprimary realityupstream result editswitches countrysummary
customsummary policies switch resultinstall resultremoved resultstatus warning packageremains
familydual familyipv4 ports guard confirm inboundline helper pin native canonical immutable
release sha256sums bundle hmac kid base64url fqdn value present cleanup hook nameserver
zone key secret algorithm directory production staging preflight check configure component
manifest installpath yes no root container host port path pattern duration relative absolute
file bytes sha256 inbound protocol network security custom dns routing outbounds other state
verdict candidate pinned plan snapshot scheduledjobs detail channel current latest verified
asset size backup health previous new configured observationage binary config observation
purged appliedat state platform action installpath started skipped stopped alive source
required pid active enabled exit output server down duration sample countries ads privateip
ownedrules assetenv controlprobe failurepoint shortid nginx origin ok shortids linkpreferences
fp spx only unchanged realityprobe truncated freedbytes logrotate dropin timeractive removed
timerstate unknown hint installed true false note applied automatically dynamic client address
whitelist stranger sshclientip trusthint jail written log reason service restarted stats empty
counters reset rate unavailable counterreset action changed listen supported goos kernel
congestion managed path exists owned key noop restartrequired old new families input output
none conflict backed up restored prebackup recovered converged journal warnings alert job
impacted rolled back manual recovery validation failed exit service apply failed operation
failed permission denied not installed corrupt state too new unsupported mode external change
detected another transaction holds lock operation failed rollback failed validation
service_failed operation_failed no_tty idleleo encrypt cloudflare debian ubuntu rhel dnf apk
apt qrencode libqrencode-tools
""".split())

PROSE = {"the","and","you","for","file","config","user","install","certificate","service",
"failed","please","select","menu","status","settings","update","error","yes","no","requires",
"must","already","not","are","run","open","read","remove","add","create","backup","restore",
"repair","recover","check","first","before","after","default","none","next","step","cause",
"reason","impact","rollback","change","changes","applied","applying","preview","plan","warning",
"unknown","skip","skipped","ok","pass","fail","warn","does","doesnt","have","has","will","would",
"when","where","which","who","what","how","all","any","some","each","such","own","same","other",
"between","under","over","into","onto","upon","per","via","without","within","against","among",
"cannot","cant","must","should","could","might","need","needs","able","unable","required",
"reject","refuse","refused","denied","missing","invalid","valid","validated","successful",
"successfully","complete","completed","incomplete","ready","unavailable","available","online",
"offline","active","inactive","enabled","disabled","running","stopped","started","stopped",
"unknown","unexpected","expected","internal","external","managed","unmanaged","custom","default",
"auto","manual","temporary","permanent","secure","insecure","public","private","shared",
"local","remote","source","target","origin","upstream","downstream","client","server","node",
"relay","proxy","tunnel","link","connection","request","response","reply","result","output",
"input","argument","option","flag","command","entry","point","address","port","path","file",
"directory","folder","archive","bundle","package","binary","helper","script","plugin","module",
"component","service","daemon","process","thread","lock","journal","record","entry","row",
"field","value","setting","preference","policy","rule","profile","scheme","mode","type",
"kind","class","category","group","section","page","screen","display","line","message",
"note","hint","tip","advice","instruction","description","summary","detail","reason","cause",
"impact","consequence","next","action","step","phase","stage","state","status","health",
"severity","level","priority","score","grade","verdict","decision","choice","selection",
"confirmation","approval","rejection","cancellation","completion","failure","success",
"rollback","recovery","repair","fix","workaround","alternative","fallback","backup",
"restore","migrate","migration","upgrade","update","install","uninstall","remove","delete",
"create","add","edit","modify","change","configure","setup","provision","deploy","apply",
"enable","disable","start","stop","restart","reload","refresh","sync","flush","purge",
"clean","clear","reset","rebuild","reload","probe","diagnose","inspect","review","audit",
"check","verify","validate","test","measure","monitor","track","record","log","report"}

rows = []
for key, m in cat["messages"].items():
    for lang in ("zh", "fa", "ru", "ko"):
        text = m["translations"][lang]
        words = set(re.findall(r"[A-Za-z][A-Za-z0-9_-]+", text.lower()))
        bare = sorted(w for w in words if w not in ALLOW and w not in PROSE
                      and not w.startswith("--") and "/" not in w and "." not in w)
        if len(bare) >= 2:
            rows.append({"lang": lang, "key": key, "bare": bare,
                         "source": m["source"], "translation": text})

rows.sort(key=lambda r: (r["lang"], r["key"]))
out = os.path.join(EVID, "audit-ux-i18n-mixedlang-candidates.json")
json.dump(rows, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("candidate messages:", len(rows))
for r in rows[:50]:
    print(r["lang"], r["key"], r["bare"])
