import gi,sys,time
gi.require_version("Atspi","2.0")
from gi.repository import Atspi
def walk(a):
    yield a
    for i in range(a.get_child_count()):
        c=a.get_child_at_index(i)
        if c: yield from walk(c)
end=time.time()+15
while time.time()<end:
    d=Atspi.get_desktop(0)
    for i in range(d.get_child_count()):
        app=d.get_child_at_index(i)
        if app and app.get_name()==sys.argv[1]:
            for n in walk(app):
                if n.get_role_name() in("button","push button") and n.get_name()==sys.argv[2] and n.get_state_set().contains(Atspi.StateType.SENSITIVE): print("press",n.do_action(0)); sys.exit()
    time.sleep(.2)
print("no button")
