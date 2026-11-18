"""Раздел «Мимо VPN»: сайты и программы, которые ходят через роутер в обход VPN на компьютере.

Сайт или программу выбирают так же, как для .bat, и адреса собирают те же режимы (scans.py).
Найденные подсети направляются через шлюз роутера и попадают в список (bypass.py). На экране
списка маршруты включают и выключают, удаляют по одному или все сразу и проверяют: отвечают ли
адреса мимо VPN, правда ли уходят через роутер и с каким адресом вас видят сайты."""
import ipaddress
import socket
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

from .bypass import (KINDS, add_routes, apply, covering, group_routes, load_routes, name_blocked, probe,
                     remove_routes, route_key, route_state, router_address, save_routes, switch, system_table,
                     to_add, to_delete, toggle_plan, vpn_connections, withdraw)
from .bypass_service import needs_update, publish, running, service_nets
from .connections import connections_of, lsof_connections
from .lookup import IP_HOST, geo, public_ip, resolve_system
from .scans import SUBDOMAINS, ask_site, collect, pick_app
from .style import bold, cyan, dim, green, red, yellow
from .term import CLEAR, TTY, cursor, header, header_text, out, read_key, term_size
from .texts import BYPASS, BYPASS_ENTRY, MODES, TIPS_COLUMNS, render_tips
from .tunnel import RouterPaths, physical_route, vpn_interface
from .widgets import Live, confirm, get_sudo, menu, pause

SUDO_REASON = "Чтобы менять маршруты, нужен пароль администратора."
SHOW_NETS = 12   # столько подсетей показываем в вопросах, остальные — строкой «… и ещё»
BIG_PREFIX = 16  # подсеть крупнее /16 уводит мимо VPN и чужие сайты — предупреждаем
SITE_MODES = ("quick", "deep", "sniff")
LIST_KEYS = ("↑↓ выбор · Пробел — отметить · a — все/ничего · r — включить/выключить · ← — назад",
             "Enter — проверить · ⌫ — удалить отмеченные · x — удалить весь список")
ROUTER_PATHS = {"direct": "напрямую провайдеру", "tunnel": "в свой туннель", "unknown": "путь не определить"}

# адрес для проверки: label — откуда он (имя сайта или программа и порт), name — имя для проверки HTTPS
Target = namedtuple("Target", "ip label port name")
# итог проверки адреса: entry — запись списка, status — ok / dead / missing / off / lost / forced,
# path — куда его шлёт роутер; для dead: blocked — провайдер режет сайт по имени,
# vpn — отвечает ли адрес через VPN (None — проверить не вышло)
Checked = namedtuple("Checked", "target entry status path blocked vpn", defaults=(None, False, None))


def gateway_line(gw):
    if gw:
        return f"  {dim('Мимо VPN — значит через роутер')} {gw[0]} {dim('(' + gw[1] + ')')}"
    return f"  {red('✖')} Нет подключения к роутеру: маршруты мимо VPN сейчас не действуют"


def nets_text(nets):
    """Подсети столбиком, не больше SHOW_NETS строк; крупные отмечены."""
    lines = [f"    {n}" + (f"  {yellow('крупная подсеть')}" if n.prefixlen < BIG_PREFIX else "")
             for n in nets[:SHOW_NETS]]
    if len(nets) > SHOW_NETS:
        lines.append("    " + dim(f"… и ещё подсетей: {len(nets) - SHOW_NETS}"))
    return "\n".join(lines)


def chosen_text(chosen):
    """Выбранные записи по сайтам и программам, не больше SHOW_NETS подсетей."""
    lines, shown = [], 0
    for source, kind, items in group_routes(chosen):
        take = items[:SHOW_NETS - shown]
        if not take:
            break
        lines.append(f"    {bold(source)} {dim(KINDS[kind])}")
        lines += [f"      {r.net}" + (dim("  выключен") if r.off else "") for r in take]
        shown += len(take)
    if len(chosen) > shown:
        lines.append("    " + dim(f"… и ещё подсетей: {len(chosen) - shown}"))
    return "\n".join(lines)


def service_warning(routes):
    """Передаёт службе включённые подсети (пароль уже введён). Возвращает предупреждение, если служба
    не обновилась, пояснение, если она только что появилась, иначе пустую строку."""
    first = not running()
    err = publish(routes)
    if err:
        return f"{yellow('!')} Служба getip не обновилась: {err} {dim('— после смены сети маршруты сломаются')}"
    if first and running():
        return dim("macOS может сообщить о новом фоновом объекте — это служба getip: она переводит маршруты "
                   "на роутер новой сети")
    return ""


def joined(note, warning):
    return note + (f"   {warning}" if warning else "")


def service_line(routes):
    """Строка экрана списка, если служба не знает о включённых подсетях."""
    if not needs_update(routes):
        return ""
    if service_nets(routes):
        return (f"  {yellow('!')} Маршруты не переедут на новый роутер при смене сети и пропадут после перезагрузки"
                f" {dim('— s, чтобы включить службу getip')}\n")
    return f"  {yellow('!')} Служба getip держит маршруты, которых нет в списке {dim('— s, чтобы убрать их')}\n"


def offer(target, kind, nets):
    """После сбора адресов: показывает новые подсети и по согласию пускает их мимо VPN."""
    if not nets:
        out(f"\n  {red('✖')} Не найдено ни одного адреса — пускать мимо VPN нечего.\n")
        pause()
        return
    gw = physical_route()
    if not gw:
        out(f"\n  {red('✖')} Не нашёл подключение к роутеру: нет маршрута по умолчанию через Wi-Fi или кабель.\n")
        pause()
        return
    routes, added = add_routes(load_routes(), target, kind, nets)
    # сайт добавляют ещё раз — значит, он нужен мимо VPN: выключенные его записи тоже включаем
    routes, mine = switch(routes, [r for r in routes if (r.source, r.kind) == (target, kind)], False)
    table = system_table()
    need = to_add(mine, table, gw[0])
    if not need:
        save_routes(routes)
        out(f"\n  {green('✔')} {bold(target)} уже идёт мимо VPN: все найденные подсети в списке и действуют.\n")
        if needs_update(routes) and get_sudo(SUDO_REASON):
            out(f"  {service_warning(routes) or green('✔') + ' Служба getip следит за маршрутами'}\n")
        pause()
        return

    body = gateway_line(gw) + "\n\n"
    if added:
        body += f"  {dim('Новые подсети')} {bold(target)}{dim(':')}\n{nets_text(added)}\n"
    again = len(need) - len(added)
    if len(mine) > len(added):
        body += "\n  " + dim(f"Уже в списке: {len(mine) - len(added)}"
                             + (f", из них включу заново: {again}" if again else "")) + "\n"
    if any(n.prefixlen < BIG_PREFIX for n in added):
        body += (f"\n  {yellow('!')} {dim('Крупные подсети уведут мимо VPN и другие сайты этих провайдеров.')}"
                 f"\n    {dim('Чтобы брать только точные адреса, включите «Только точные IP» в настройках.')}\n")
    if not confirm(f"Пустить {target} мимо VPN?", "Да, пустить мимо VPN", "Нет, не надо",
                   body=body, default_yes=True):
        return
    if not get_sudo(SUDO_REASON):
        out(f"\n  {red('✖')} Пароль не введён — маршруты не добавлены.\n")
        pause()
        return
    failed = apply(need, gw[0], table)
    save_routes(routes)
    warning = service_warning(routes)
    if len(need) > len(failed):
        out(f"\n  {green('✔')} {bold(target)} идёт мимо VPN · подсетей через роутер: {len(need) - len(failed)}\n")
    for net, err in failed.items():
        out(f"  {red('✖')} {net}  {dim(err)}\n")
    if failed:
        out("    " + dim("Эти подсети остались в списке — включите их клавишей r в «Маршруты мимо VPN».") + "\n")
    if warning:
        out(f"  {warning}\n")
    out("\n")
    check_flow(target, kind)


def choose_method(target):
    i = menu(f"Как искать адреса {target}", [MODES[m] for m in SITE_MODES],
             details=lambda n: render_tips(SITE_MODES[n]), columns=TIPS_COLUMNS)
    return None if i is None else SITE_MODES[i]


def site_flow(cfg):
    target = ask_site(cfg, BYPASS["site"][0], "bypass_site")
    mode = target and choose_method(target)
    if not mode:
        return
    header()
    offer(target, "site", collect(target, mode, cfg).networks())


def app_flow(cfg):
    target = pick_app(BYPASS["app"][0], "bypass_app")
    if not target:
        return
    header()
    offer(target, "app", collect(target, "app", cfg).networks())


def list_rows(routes):
    """Строки экрана списка: ("group", (источник, вид, записи)), за ней её ("route", запись)."""
    rows = []
    for group in group_routes(routes):
        rows.append(("group", group))
        rows += [("route", r) for r in group[2]]
    return rows


def row_keys(row):
    """Записи, к которым относится строка: у заголовка — вся группа."""
    kind, data = row
    return {route_key(r) for r in data[2]} if kind == "group" else {route_key(data)}


def state_text(r, table, gw, others):
    """Состояние записи. others — другие включённые сайты и программы с той же подсетью."""
    if r.off:
        return dim("○ выключен") + (dim("  · подсеть всё равно мимо VPN: нужна для " + ", ".join(others))
                                    if others else "")
    state = route_state(r.net, table, gw[0] if gw else None)
    also = dim("  · нужна и для " + ", ".join(others)) if others else ""
    if state == "on":
        return green("✔ мимо VPN") + also
    if state == "stale":
        return (red(f"✖ ведёт на роутер прежней сети {table[r.net]}: сайты из неё не открываются")
                + dim(" — r, чтобы исправить") + also)
    return yellow("! не действует") + dim(" — r, чтобы включить") + also


def row_text(row, current, marked, table, gw, sources):
    pointer = cyan("❯") if current else " "
    kind, data = row
    if kind == "group":
        source, what, items = data
        n = sum(route_key(r) in marked for r in items)
        box = green("◉") if n == len(items) else yellow("◐") if n else dim("○")
        name = bold(cyan(source)) if current else bold(source)
        off = sum(r.off for r in items)
        return (f"  {pointer} {box} {name}   {dim(KINDS[what] + ' · подсетей: ' + str(len(items)))}"
                + (dim(f" · выключено: {off}") if off else ""))
    box = green("◉") if route_key(data) in marked else dim("○")
    net = str(data.net).ljust(18)
    others = [s for s in sources[data.net] if s != data.source]
    label = bold(cyan(net)) if current else dim(net) if data.off else net
    return f"  {pointer}   {box} {label} {state_text(data, table, gw, others)}"


def draw_list(routes, rows, marked, index, notice, gw, table):
    # считаем записи — те же строки, что на экране
    enabled = [r for r in routes if not r.off]
    on = sum(route_state(r.net, table, gw[0] if gw else None) == "on" for r in enabled)
    top = header_text(BYPASS["list"][0]) + gateway_line(gw) + "\n"
    if routes:
        off = len(routes) - len(enabled)
        top += "  " + dim(f"Подсетей: {len(routes)} · действуют: {on}" + (f" · выключено: {off}" if off else "")) + "\n"
        if len(enabled) > on and gw:
            top += (f"  {yellow('!')} Не действуют после перезагрузки или смены сети: {len(enabled) - on}"
                    f" {dim('— a, затем r, чтобы вернуть')}\n")
    top += service_line(routes) + "\n"
    keys = LIST_KEYS if routes else ("← — назад",)
    bottom = "\n" + (f"  {notice}\n" if notice else "") + "\n".join("  " + dim(k) for k in keys)
    if not routes:
        body = "  " + dim("Список пуст. Добавьте сайт или программу в разделе «Мимо VPN».") + "\n"
    else:
        # строки «↑ ещё» и «↓ ещё» тоже занимают место
        height = max(3, term_size().lines - top.count("\n") - bottom.count("\n") - 3) if TTY else len(rows)
        start = min(max(0, index - height // 2), max(0, len(rows) - height))
        sources = {}  # подсеть -> включённые сайты и программы, которым она нужна
        for r in routes:
            sources.setdefault(r.net, [])
            if not r.off:
                sources[r.net].append(r.source)
        lines = ["  " + dim(f"  ↑ ещё {start}")] if start else []
        lines += [row_text(rows[i], i == index, marked, table, gw, sources)
                  for i in range(start, min(len(rows), start + height))]
        if start + height < len(rows):
            lines.append("  " + dim(f"  ↓ ещё {len(rows) - start - height}"))
        body = "\n".join(lines) + "\n"
    # без перевода строки в конце: экран ровно заполняет окно и не прокручивается
    out((CLEAR if TTY else "") + top + body + bottom)


def delete(routes, chosen, title, text):
    """Удаляет выбранные записи, если пользователь подтвердит. Возвращает строку-уведомление."""
    if not confirm(title, "Да, удалить", "Нет, оставить", body=f"  {dim(text)}\n{chosen_text(chosen)}"):
        return dim("Ничего не удалено")
    left, gone = remove_routes(routes, chosen)
    table = system_table()
    if (to_delete(gone, table) or needs_update(left)) and not get_sudo(SUDO_REASON):
        return f"{red('✖')} Пароль не введён — ничего не удалено"
    failed = withdraw(gone, table)
    # маршрут, который не удалось убрать из системы, оставляем и в списке — иначе его не найти
    removed = [r for r in chosen if r.net not in failed]
    left = remove_routes(routes, removed)[0]
    save_routes(left)
    note = f"{green('✔')} Удалено из списка: {len(removed)}"
    if failed:
        note += f"   {red('✖')} не удалось убрать из системы: {len(failed)} — {next(iter(failed.values()))}"
    return joined(note, service_warning(left))


def change(routes, chosen, off, gw, table):
    """Выключает (off=True) или включает записи вместе с их маршрутами в системе и сохраняет список.
    Возвращает (подсети, которые меняли в системе, {подсеть: ошибка}, предупреждение о службе)
    или None, если пароль не ввели."""
    new, nets = switch(routes, chosen, off)
    need = to_delete(nets, table) if off else to_add(nets, table, gw[0])
    if need or needs_update(new):
        out("\n")
        if not get_sudo(SUDO_REASON):
            return None
    failed = withdraw(nets, table) if off else apply(nets, gw[0], table)
    if off and failed:  # маршрут остался в системе — пусть и запись остаётся включённой
        new, _ = switch(new, [r for r in chosen if r.net in failed], False)
    save_routes(new)
    return need, failed, service_warning(new)


def toggle(routes, chosen, gw, table):
    """Клавиша r: выключает работающие записи или включает остальные (см. toggle_plan).
    Возвращает строку-уведомление."""
    plan = toggle_plan(chosen, table, gw[0] if gw else None)
    if plan == "restore":
        chosen = [r for r in chosen if not r.off]
    if plan != "off" and not gw:
        return f"{red('✖')} Нет подключения к роутеру — включать не через что"
    result = change(routes, chosen, plan == "off", gw, table)
    if result is None:
        return f"{red('✖')} Пароль не введён — ничего не изменилось"
    need, failed, warning = result
    done = len(need) - len(failed) if plan == "restore" else sum(r.net not in failed for r in chosen)
    note = {"off": f"{green('✔')} Выключено: {done} {dim('— снова через VPN, в списке остались')}",
            "on": f"{green('✔')} Включено: {done} {dim('— мимо VPN')}",
            "restore": f"{green('✔')} Возвращено в систему: {done}"}[plan]
    if failed:
        note += f"   {red('✖')} не вышло: {len(failed)} — {next(iter(failed.values()))}"
    return joined(note, warning)


def check_targets(routes, source, kind):
    """Адреса для проверки: у сайта — он и его поддомены по системному DNS, у программы — её
    соединения, и у всех — соединения любых программ с подсетями этой записи (так виден браузер).
    Возвращает (адреса, соединения программ)."""
    targets = {}
    if kind == "site":
        for ip, name in resolve_system([s + source for s in SUBDOMAINS]).items():
            targets[ip] = Target(ip, name, "443", name)
    apps = lsof_connections()
    if kind == "app":
        for c in connections_of(source, apps):
            if ":" not in c.ip:
                targets.setdefault(c.ip, Target(c.ip, f"{source} :{c.port}", c.port, None))
    nets = [r.net for r in routes if (r.source, r.kind) == (source, kind)]
    for app, conns in apps.items():
        for c in conns:
            if ":" not in c.ip and any(ipaddress.ip_address(c.ip) in n for n in nets):
                targets.setdefault(c.ip, Target(c.ip, f"{app} :{c.port}", c.port, None))
    return sorted(targets.values(), key=lambda t: ipaddress.ip_address(t.ip)), apps


def check_row(c):
    t, entry = c.target, c.entry
    label = dim(t.label[:22].ljust(22))
    text = {
        "missing": f"{yellow('!')} {t.ip:<16} {label} {yellow('нет в списке — идёт через VPN')}",
        "off": f"{dim('○')} {t.ip:<16} {label} {dim('выключен — идёт через VPN')}",
        "lost": f"{yellow('!')} {t.ip:<16} {label} {yellow('маршрута нет в системе')} {dim('— r в списке, чтобы включить')}",
        "forced": f"{red('✖')} {t.ip:<16} {label} {red('маршрут есть, но идёт через VPN')}",
        "dead": f"{red('✖')} {t.ip:<16} {label} {red('мимо VPN не отвечает')} {dim('· ' + str(entry.net if entry else ''))}",
        "ok": f"{green('✔')} {t.ip:<16} {label} {green('мимо VPN, отвечает')}"
              f" {dim('· роутер: ' + ROUTER_PATHS.get(c.path, 'путь не определить'))}",
    }[c.status]
    why = [dim("провайдер обрывает HTTPS по имени сайта")] if c.blocked else []
    if c.vpn is not None:
        why.append(green("через VPN отвечает") if c.vpn else red("через VPN тоже не отвечает"))
    return "  " + text + (f"\n  {' ' * 19}{dim('└')} " + dim(" · ").join(why) if why else "")


def dead_split(results):
    """Записи, адреса которых мимо VPN не ответили: (выключить поможет — через VPN адрес отвечает
    или проверить не вышло, не поможет — не отвечает ни мимо VPN, ни через VPN)."""
    dead = [c for c in results if c.status == "dead"]
    helps = {c.entry for c in dead if c.vpn is not False}
    by_net = lambda e: e.net
    return sorted(helps, key=by_net), sorted({c.entry for c in dead} - helps, key=by_net)


def run_check(source, kind):
    """Проверяет, как сейчас ходят адреса сайта или программы, и печатает итог. Возвращает записи,
    подсети которых мимо VPN не ответили, а через VPN отвечают (или это не проверить), — их можно
    выключить, чтобы эти адреса шли через VPN."""
    routes, gw = load_routes(), physical_route()
    out(f"  {bold('Проверка')} · {cyan(source)} {dim(KINDS[kind])}\n\n")
    if not gw:
        out(f"  {red('✖')} Нет подключения к роутеру: мимо VPN сейчас идти не через что.\n")
        return []
    live = Live()
    live.start("собираю адреса…")
    targets, apps = check_targets(routes, source, kind)
    me, table, vpn = router_address(gw[0]), system_table(), vpn_interface()
    live.set(f"ищу шлюз провайдера и проверяю адреса: {len(targets)}…")
    paths = RouterPaths()
    try:
        paths.prepare()
    except RuntimeError:
        paths = None

    def inspect(t):
        """Checked: состояние адреса и куда его шлёт роутер; для неответившего — почему
        и ответит ли он через VPN."""
        entry = covering(routes, t.ip)
        if entry is None or entry.off:
            return Checked(t, entry, "missing" if entry is None else "off")
        if route_state(entry.net, table, gw[0]) != "on":
            return Checked(t, entry, "lost")
        ok, local = probe(t.ip, t.port, t.name)
        if local and local != me:
            return Checked(t, entry, "forced")  # маршрут есть, а соединение всё равно ушло в VPN
        if ok:
            return Checked(t, entry, "ok", paths.classify(t.ip)[0] if paths else None)
        with ThreadPoolExecutor(max_workers=2) as ex:  # обе проверки сразу: каждая может ждать до 5 сек
            blocked = ex.submit(name_blocked, t.ip, t.port, t.name) if t.name and str(t.port) == "443" else None
            through = ex.submit(probe, t.ip, t.port, t.name, iface=vpn) if vpn else None
            return Checked(t, entry, "dead", None, bool(blocked and blocked.result()),
                           through.result()[0] if through else None)

    def exits():
        """[(адрес, где он по базе)] — мимо VPN и через VPN, и куда роутер шлёт сам сервер адресов."""
        found = [(ip, geo(ip) if ip else None) for ip in (public_ip(gw[1]), public_ip())]
        try:
            where = paths.classify(socket.gethostbyname(IP_HOST))[0] if paths else None
        except OSError:
            where = None
        return found, where

    with ThreadPoolExecutor(max_workers=16) as ex:
        seen = ex.submit(exits)
        results = list(ex.map(inspect, targets))
        (bypassed, through_vpn), where = seen.result()
    live.stop()

    if not targets:
        out("  " + dim("Не с чем проверить: " + ("сайт не нашёлся в DNS." if kind == "site" else
                                                  "программа сейчас ничего не открывает — запустите её "
                                                  "и сделайте в ней что-нибудь.")) + "\n")
    for c in results:
        out(check_row(c) + "\n")

    nets = [r.net for r in routes if (r.source, r.kind) == (source, kind) and not r.off]
    stale = vpn_connections(apps, nets, me)
    for app, n in sorted(stale.items()):
        out(f"\n  {yellow('!')} {bold(app)}: соединений через VPN — {n}. Обычно их открыли до маршрута: открытое"
            f"\n    {dim('соединение путь не меняет. Перезапустите программу (браузер — целиком, а не вкладку).')}\n")

    if bypassed[0]:
        how = {"direct": "напрямую провайдеру", "tunnel": "через туннель роутера"}.get(where, "через роутер")
        out(f"\n  {dim('Мимо VPN (' + how + ') сайты видят адрес')} {bold(bypassed[0])}"
            + (dim(f" · {bypassed[1]}") if bypassed[1] else "") + "\n")
    if where == "direct" and any(c.path == "tunnel" for c in results):
        out("  " + dim("Адреса, которые роутер шлёт в свой туннель, сайты видят с адреса этого туннеля.") + "\n")
    if through_vpn[0]:
        out(f"  {dim('Через VPN — адрес')} {through_vpn[0]}" + (dim(f" · {through_vpn[1]}") if through_vpn[1] else "") + "\n")

    status = lambda s: [c for c in results if c.status == s]
    good, forced, missing, lost = status("ok"), status("forced"), status("missing"), status("lost")
    dead, nowhere = dead_split(results)
    out("\n")
    if lost:
        out(f"  {yellow('!')} Части маршрутов нет в системе — так бывает после перезагрузки или смены сети.\n"
            f"    {dim('Включите их клавишей r в списке маршрутов.')}\n")
    if forced:
        out(f"  {red('✖')} Маршруты есть, но система всё равно отправляет эти адреса в VPN. Похоже, VPN-приложение\n"
            f"    {dim('не даёт себя обходить (kill switch или принудительные маршруты) — с ним обход не сработает.')}\n")
    if dead:
        out(f"  {red('✖')} Мимо VPN не ответили подсети: {', '.join(str(e.net) for e in dead)}.\n"
            f"    {dim('Напрямую их не пропускает провайдер (или пропускает через раз). Выключите их — эти адреса')}\n"
            f"    {dim('пойдут через VPN, а остальные останутся мимо.')}\n")
    if nowhere:
        out(f"  {red('✖')} Не отвечают ни мимо VPN, ни через VPN: {', '.join(str(e.net) for e in nowhere)}."
            f" {dim('Выключать их бесполезно.')}\n")
        if any(c.blocked and c.entry in nowhere for c in results):
            out(f"    {dim('Мимо VPN провайдер обрывает HTTPS, увидев имя сайта: он заблокирован у провайдера.')}\n")
        out(f"    {dim('Через VPN сайт не пускает адрес VPN-сервера (или его закрыл сам VPN). Попробуйте другой')}\n"
            f"    {dim('сервер VPN или другую сеть, например мобильный интернет: провайдеры блокируют по-разному.')}\n")
    if missing:
        out(f"  {yellow('!')} Адреса не из списка идут через VPN. {dim('Добавьте сайт ещё раз — getip допишет их подсети.')}\n")
    if good and not (forced or dead or nowhere or missing or lost or stale):
        out(f"  {green('✔')} Мимо VPN всё работает.\n")
    if good:
        out("  " + dim("Сайт видит вас по адресу, с которого пришёл запрос. Если он всё ещё показывает VPN, перезапустите") + "\n"
            "  " + dim("браузер: соединения, открытые до маршрута, остаются в VPN.") + "\n")
    return dead


def check_flow(source, kind):
    """Проверка с предложением выключить подсети, которые мимо VPN не отвечают."""
    dead = run_check(source, kind)
    if not dead:
        pause()
        return
    out(f"\n  {bold(cyan('o'))} {dim(f'выключить неотвечающие подсети ({len(dead)})')}"
        f"   {dim('любая другая клавиша — назад')}\n")
    cursor(False)
    if read_key() not in ("o", "щ"):
        return
    result = change(load_routes(), dead, True, physical_route(), system_table())
    if result is None:
        out(f"\n  {red('✖')} Пароль не введён — ничего не изменилось.\n")
    else:
        failed = result[1]
        out(f"\n  {green('✔')} Выключено: {len(dead) - len(failed)} {dim('— эти подсети снова идут через VPN')}\n")
        for net, err in failed.items():
            out(f"  {red('✖')} {net}  {dim(err)}\n")
        if result[2]:
            out(f"  {result[2]}\n")
    pause()


def routes_screen():
    """Все маршруты мимо VPN: пробел отмечает, r включает и выключает, ⌫ удаляет отмеченные, x — весь список."""
    marked, index, notice = set(), 0, ""  # marked — ключи записей (route_key)
    while True:
        routes, gw, table = load_routes(), physical_route(), system_table()
        rows = list_rows(routes)
        marked &= {route_key(r) for r in routes}
        index = min(index, max(0, len(rows) - 1))
        cursor(False)
        draw_list(routes, rows, marked, index, notice, gw, table)
        key = read_key()
        notice = ""
        if isinstance(key, tuple):
            continue
        if key in ("q", "esc", "left"):
            out("\r\033[K")
            return
        if key in ("s", "ы") and needs_update(routes):
            out("\n")
            if not get_sudo(SUDO_REASON):
                notice = f"{red('✖')} Пароль не введён — ничего не изменилось"
            else:
                notice = service_warning(routes) or (f"{green('✔')} Служба getip следит за маршрутами"
                                                     if service_nets(routes) else f"{green('✔')} Служба getip остановлена")
            continue
        if not rows:
            continue
        chosen = [r for r in routes if route_key(r) in marked]
        if key in ("up", "k"):
            index = (index - 1) % len(rows)
        elif key in ("down", "j"):
            index = (index + 1) % len(rows)
        elif key == " ":
            items = row_keys(rows[index])
            marked = marked - items if items <= marked else marked | items
        elif key in ("a", "ф"):
            every = {route_key(r) for r in routes}
            marked = set() if marked == every else every
        elif key == "enter":
            kind, data = rows[index]
            header()
            check_flow(*(data[:2] if kind == "group" else (data.source, data.kind)))
        elif key in ("r", "к"):
            # отмеченные, а если ничего не отмечено — строка под курсором
            current = row_keys(rows[index])
            notice = toggle(routes, chosen or [r for r in routes if route_key(r) in current], gw, table)
        elif key in ("backspace", "delete", "d", "в"):
            if chosen:
                notice = delete(routes, chosen, "Удалить отмеченные маршруты?",
                                f"Отмечено: {len(chosen)}. Эти подсети снова пойдут через VPN:")
            else:
                notice = f"{yellow('!')} Сначала отметьте маршруты пробелом"
        elif key in ("x", "ч"):
            notice = delete(routes, routes, "Удалить все маршруты мимо VPN?",
                            f"Сайтов и программ: {len(group_routes(routes))}, подсетей: {len(routes)}."
                            f" Все они снова пойдут через VPN:")


def bypass_menu(cfg):
    """Раздел «Мимо VPN»: сайт, программа и список маршрутов."""
    flows = (site_flow, app_flow, lambda _: routes_screen())
    tips = ("bypass_site", "bypass_app", "bypass_list")
    index = 0
    while True:
        count = len(load_routes())
        rows = [BYPASS["site"], BYPASS["app"],
                (BYPASS["list"][0], f"подсетей: {count} · {BYPASS['list'][1]}"), ("Назад", "")]
        i = menu(BYPASS_ENTRY[0], rows, body=gateway_line(physical_route()), index=index,
                 details=lambda n: render_tips(tips[n]) if n < len(tips) else "", columns=TIPS_COLUMNS)
        if i is None or i == len(tips):
            return
        index = i
        flows[i](cfg)
