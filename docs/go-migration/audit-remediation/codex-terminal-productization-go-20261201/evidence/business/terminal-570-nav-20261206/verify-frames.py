from pathlib import Path
import json,sys,unicodedata
import pyte

root,catalog=map(Path,sys.argv[1:])
messages=json.loads(catalog.read_text())["messages"]
def compact(s):
    return "".join(ch for ch in s if not ch.isspace() and unicodedata.category(ch)!="Cf")

for lang in ("en","zh","fr","fa","ru","ko"):
    for cols,rows in ((40,24),(80,24),(120,40)):
        tag=f"{lang}-{cols}x{rows}"
        scene_labels={
            "home": [f"menu.category.{n}" for n in range(1,8)]+["menu.prompt"],
            "language": ["menu.language","menu.prompt"],
            "users": ["menu.category.2","menu.prompt"],
            "port-preview": ["menu.publicPort.confirmPrompt"],
            "port-cancel": ["menu.cancelled","menu.prompt"],
        }
        for scene,keys in scene_labels.items():
            f=root/f"{scene}-{tag}.pty.log"
            raw=f.read_bytes().decode()
            screen=pyte.Screen(cols,rows)
            pyte.Stream(screen).feed("".join(ch for ch in raw if unicodedata.category(ch)!="Cf"))
            text="\n".join(screen.display)
            visible=compact(text)
            for key in keys:
                label=messages[key]["translations"][lang]
                assert compact(label) in visible, (f.name, key, text)
            if scene=="language":
                assert all(name in text for name in ("English","Français","Русский","한국어")), (f.name,text)
            if scene=="users":
                assert "visual-user" in text, (f.name,text)
            if scene=="port-preview":
                assert "443" in text and "8443" in text, (f.name,text)
            if scene=="port-cancel":
                assert compact(messages["menu.publicPort.confirmPrompt"]["translations"][lang]+" ›") not in visible, (f.name,text)
            print(f.name,"PASS")
