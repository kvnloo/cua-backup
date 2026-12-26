import gi, sys, time
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi
def walk(a, d=0):
    try:
        st = a.get_state_set(); acts = [a.get_action_name(i) for i in range(a.get_n_actions())] if a.get_action_iface() else []
        print("  " * d + f"{a.get_role_name()} {a.get_name()!r} acts={acts} sens={st.contains(Atspi.StateType.SENSITIVE)} show={st.contains(Atspi.StateType.SHOWING)} chk={st.contains(Atspi.StateType.CHECKED)}")
        for i in range(a.get_child_count()):
            c = a.get_child_at_index(i)
            if c and d < 25: walk(c, d + 1)
    except Exception as e: print("  " * d, "ERR", e)
desk = Atspi.get_desktop(0)
for i in range(desk.get_child_count()):
    app = desk.get_child_at_index(i)
    if app and (len(sys.argv) < 2 or sys.argv[1] in (app.get_name() or "")): walk(app)
    elif app: print("app", app.get_name())
