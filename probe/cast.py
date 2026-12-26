import dbus, sys, time
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus(); loop = GLib.MainLoop()
o = bus.get_object("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop")
rd = dbus.Interface(o, "org.freedesktop.portal.ScreenCast")
me = bus.get_unique_name()[1:].replace(".", "_"); n = [0]
def req(fn, *a, opts):
    n[0] += 1; t = f"t{n[0]}"; path = f"/org/freedesktop/portal/desktop/request/{me}/{t}"; out = []
    opts["handle_token"] = t
    m = bus.add_signal_receiver(lambda r, d: (out.append((int(r), d)), loop.quit()), "Response", "org.freedesktop.portal.Request", path=path)
    fn(*a, dbus.Dictionary(opts, signature="sv")); GLib.timeout_add(16000, loop.quit); loop.run(); m.remove(); return out[0] if out else (None, None)
s = f"/org/freedesktop/portal/desktop/session/{me}/s1"
print("create", req(rd.CreateSession, opts={"session_handle_token": "s1"})[0])
opt = {"types": dbus.UInt32(1), "persist_mode": dbus.UInt32(2), "cursor_mode": dbus.UInt32(2)}
if len(sys.argv) > 1 and sys.argv[1]: opt["restore_token"] = sys.argv[1]
print("select", req(rd.SelectSources, s, opts=opt)[0])
t0 = time.time(); r, d = req(rd.Start, s, "", opts={})
print("start", r, "%.1fs" % (time.time() - t0), [(int(a), dict(b)) for a, b in (d or {}).get("streams", [])]); print("TOKEN", (d or {}).get("restore_token", ""))
