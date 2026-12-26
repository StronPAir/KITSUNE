"""GTK status notifier bridge. Only presentation data crosses the pipe."""
import sys, json, threading
import gi
from gi.repository import GLib, Gio

loop = GLib.MainLoop()
tray = None
latest = None
last = None
pending = None
lock = threading.Lock()

def appeared(*_):
    # GNOME without a tray extension still needs the sleep/resume listener.
    # Avoid loading GTK and creating a full server menu until a host exists.
    global tray, Gtk
    if tray is None:
        gi.require_version("Gtk", "3.0")
        gi.require_version("AyatanaAppIndicator3", "0.1")
        from gi.repository import Gtk, AyatanaAppIndicator3 as Indicator
        tray = Indicator.Indicator.new("kitsune", sys.argv[1],
                                       Indicator.IndicatorCategory.APPLICATION_STATUS)
        tray.set_status(Indicator.IndicatorStatus.ACTIVE)
        if latest is not None:
            update(latest)
    print("ready")

def drain():
    global pending, latest
    with lock:
        latest, pending = pending, None
    if tray is not None:
        update(latest)
    return False

def update(state):
    global last, speed
    state = state.copy()
    rate = state.pop("speed")
    if state == last:
        speed.set_label(rate)
        speed.set_visible(bool(rate))
        return False
    last = state
    menu = Gtk.Menu()
    def tr(ru,en):
        return en if state["en"] else ru
    def item(title, action=None, parent=menu, enabled=True):
        row=Gtk.MenuItem.new_with_label(title)
        if action:
            row.connect("activate",lambda *_: print(action))
        row.set_sensitive(enabled)
        parent.append(row)
        return row
    def choices(title,rows,op):
        if not rows:
            return
        sub=Gtk.Menu()
        item(title).set_submenu(sub)
        for i,label,selected,*_ in rows:
            item(("✓ " if selected else "")+label,f"{op} {i}",sub)
    item("KITSUNE  ·  "+tr("Открыть","Open"),"show")
    if state["server"]:
        item(state["server"],enabled=False)
    speed=item(rate,enabled=False)
    speed.set_no_show_all(not rate)
    phase=state["phase"]
    item(tr("Подключить","Connect") if phase in (0,5) else tr("Отключить","Disconnect"),
         "connect",enabled=not state["busy"])
    if "servers" in state:
        choices(tr("Избранное","Favorites"),[s for s in state["servers"] if s[3]],"pick")
        choices(tr("Серверы","Servers"),state["servers"],"pick")
        choices(tr("Профиль маршрутизации","Routing profile"),state["profiles"],"profile")
        if "discord" in state:
            modes=[("direct",tr("Напрямую · Zapret","Direct · Zapret")),
                   ("vpn",tr("Через VPN","Via VPN")),("provider",tr("Правила провайдера","Provider rules"))]
            choices("Discord / Vesktop",[(i,label,mode==state["discord"]) for i,(mode,label) in enumerate(modes)],"discord-mode")
        item(tr("Последний сеанс","Last session"),"last-session")
    item(tr("Настройки","Settings"),"settings-page")
    item(tr("Выход","Quit"),"exit")
    menu.show_all()
    tray.set_menu(menu)
    return False
def run():
    global pending
    try:
        for line in sys.stdin:
            state = json.loads(line)
            with lock:
                if pending is None:
                    GLib.idle_add(drain)
                pending = state
    finally:
        GLib.idle_add(loop.quit)
def wake(bus,sender,path,iface,signal,params):
    if not params.unpack()[0]:
        print("resume")
try:
    bus=Gio.bus_get_sync(Gio.BusType.SYSTEM)
    bus.signal_subscribe("org.freedesktop.login1","org.freedesktop.login1.Manager","PrepareForSleep",
                         None,None,Gio.DBusSignalFlags.NONE,wake)
except GLib.Error:
    pass
threading.Thread(target=run,daemon=True).start()
Gio.bus_watch_name(Gio.BusType.SESSION,"org.kde.StatusNotifierWatcher",Gio.BusNameWatcherFlags.NONE,
                   appeared,lambda *_:print("unavailable"))
loop.run()
