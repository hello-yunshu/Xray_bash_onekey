import json,re,sys
from pathlib import Path
import pyte
root=Path(sys.argv[1])
catalog=json.loads(Path(sys.argv[2]).read_text())["messages"]
def frame(path,cols,rows):
    raw=path.read_bytes().decode()
    s=pyte.Screen(cols,rows)
    pyte.Stream(s).feed(raw)
    return "\n".join(s.display)
def norm(s):
    return " ".join(s.split())
def tr(lang,key):
    return catalog[key]["translations"][lang]
count=0
for lang in ("en","zh","fr","fa","ru","ko"):
    for cols,rows in ((40,24),(80,24),(120,40)):
        p=root/f"port-rejected-{lang}-{cols}x{rows}.pty.log"
        f=norm(frame(p,cols,rows))
        for key in ("menu.port.result.errorTitle","menu.port.result.return","menu.prompt"):
            assert norm(tr(lang,key)) in f, (p.name,key,f)
        assert "9443" in f and "443" in f
        count+=1
        print(p.name, "PASS state, return, input prompt on visible frame")
print(count, "result rejection frames")
