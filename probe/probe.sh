#!/usr/bin/env bash
S="$(cd "$(dirname "$0")" && pwd)"; R=$XDG_RUNTIME_DIR; A=xdg-desktop-portal-kde
ls -l /etc/xdg/menus; grep -i 'compositing type\|renderer' artifacts/cua-driver/linux/kwin-support-information.txt
echo "== RD"; timeout 12 python3 -W ignore $S/press.py $A Approve & timeout 18 python3 $S/portal.py > $R/p1 2>&1; tail -4 $R/p1
echo "== CAST"; timeout 25 python3 $S/cast.py > $R/c1 2>&1 &
sleep 4; echo "-- dump"; timeout 9 python3 -W ignore $S/atspi-dump.py portal | grep -v 'separator'
cat > $R/acc.py <<'PY'
import gi,sys
gi.require_version("Atspi","2.0")
from gi.repository import Atspi
def walk(a,d=0):
    yield a
    for i in range(a.get_child_count()):
        c=a.get_child_at_index(i)
        if c: yield from walk(c,d+1)
d=Atspi.get_desktop(0)
for i in range(d.get_child_count()):
    app=d.get_child_at_index(i)
    if app and app.get_name()=="xdg-desktop-portal-kde":
        for n in walk(app):
            if n.get_n_actions() and n.get_role_name() not in("check box",) and "Press" in [n.get_action_name(k) for k in range(n.get_n_actions())]:
                print("try", n.get_role_name(), repr(n.get_name())); 
                for k in range(n.get_n_actions()):
                    if n.get_action_name(k)=="Press" and n.get_name(): print("press", n.do_action(k)); sys.exit()
PY
timeout 9 python3 -W ignore $R/acc.py; sleep 3; cat $R/c1
T=$(sed -n 's/^TOKEN //p' $R/c1); echo "== CAST reuse"; timeout 18 python3 $S/cast.py "$T"
echo "== kde.log"; tail -30 artifacts/cua-driver/linux/kde.log; pgrep -a . | grep -i 'kde\|kwin\|plasma\|portal' 
KDE_FULL_SESSION=true KDE_SESSION_VERSION=6 timeout 5 kwin_wayland --virtual --socket wayland-9 --no-lockscreen >/dev/null 2>&1; echo "kwin with KDE session vars: $? (124 is healthy)"
