import json, sys, unicodedata
from pathlib import Path
import pyte

root=Path(sys.argv[1])
catalog=json.loads(Path(sys.argv[2]).read_text())["messages"]
esc=bytes((27,))
for path in sorted(root.glob("home-*.pty.log")):
    raw=path.read_bytes()
    size=path.name.rsplit("-",1)[-1].split(".")[0]
    cols,rows=map(int,size.split("x"))
    lang=path.name.split("-")[-2]
    if lang in ("ascii","nocolor"):
        assert esc not in raw, path.name
        if lang=="ascii":
            raw.decode("ascii")
        lang="en"
    screen=pyte.Screen(cols,rows)
    # This checks the logical cell layout. pyte does not shape Persian.
    decoded=raw.decode("utf-8")
    cell_text=lambda s: "".join(ch for ch in s if unicodedata.category(ch)!="Cf")
    pyte.Stream(screen).feed(cell_text(decoded))
    frame="\n".join(screen.display)
    for number in range(1,8):
        label=catalog[f"menu.category.{number}"]["translations"][lang]
        assert label in decoded and cell_text(label) in frame, (path.name,label,frame)
    prompt=catalog["menu.prompt"]["translations"][lang]
    assert prompt in frame and "443" in frame, (path.name,frame)
    assert not any(b"Reality" in row and esc+b"[48;5;238;92m" in row for row in raw.splitlines()), path.name
    print(path.name, "PASS navigation, prompt, port and neutral protocol row")
