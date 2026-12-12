import itertools
import json
from pathlib import Path
import re
import sys

catalog = json.loads(Path("internal/i18n/catalog.json").read_text())["messages"]
directory = Path(sys.argv[1])
ansi = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
def normalized(text):
    return "".join(ansi.sub("", text).split())
errors = []
for lang, cols, rows in itertools.product("zh en fr fa ru ko".split(), (40, 80, 120), (24, 40)):
    path = directory / f"user-preview-{lang}-{cols}x{rows}.pty.log"
    if not path.is_file():
        errors.append(f"{path.name}: missing")
        continue
    page = normalized(path.read_text().rsplit("\x1b[2J\x1b[H", 1)[-1])
    for key in ("menu.confirm.defaultNo", "menu.confirm.heading", "menu.confirm.target", "menu.userChange.inbound", "menu.userChange.uuidImpact"):
        if normalized(catalog[key]["translations"][lang]) not in page:
            errors.append(f"{path.name}: missing {key}")
    inbound_label = normalized(catalog["menu.userChange.inbound"]["translations"][lang])
    if not re.search(re.escape(inbound_label) + r":[^·]+·(?:8443|9443)", page):
        errors.append(f"{path.name}: missing inbound label or port")
    if "·vless·raw·reality·" in page.lower():
        errors.append(f"{path.name}: obsolete protocol string")
print("\n".join(errors) if errors else "36/36 confirmation pages")
sys.exit(bool(errors))
