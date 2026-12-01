"""
Kabel-/VLAN-Tracing fuer NetBox 4.5+ (PortMapping-Modell).

- chains_for(obj): physischer Weg ueber Kabel und Patchpanels/Dosen in beide Richtungen,
  orientiert: oben = upstream (Firewall/Core/Switch), unten = downstream (Endgeraet/Dose).
- check_link(a, b): VLAN-Durchgaengigkeit zwischen den beiden Interface-Enden einer Strecke.
- vlan_upstream(...): folgt jedem VLAN ueber Switch-Uplinks nach oben (Rollen-Rang) und
  prueft an jedem Link, ob das VLAN auf beiden Seiten aufliegt.
"""
import re
from contextvars import ContextVar

from collections import defaultdict

from django.db.models import F, Q
from django.urls import NoReverseMatch, reverse

from dcim.models import FrontPort, Interface, RearPort
from ipam.models import IPAddress, Prefix
from netbox.plugins import get_plugin_config

PLUGIN = 'netbox_tracing'
MAX_HOPS = 64

_TOPO = ContextVar('netbox_tracing_topo', default=None)

SEVERITY = {'ok': 0, 'info': 1, 'warn': 2, 'error': 3}
BADGE = {'ok': 'text-bg-success', 'info': 'text-bg-secondary',
         'warn': 'text-bg-warning', 'error': 'text-bg-danger'}
LABEL = {'ok': 'OK', 'info': 'Info', 'warn': 'Warnung', 'error': 'Fehler'}


def worst(*states):
    states = [s for s in states if s] or ['ok']
    return max(states, key=lambda s: SEVERITY[s])


def status(s):
    return {'key': s, 'badge': BADGE[s], 'label': LABEL[s]}


# --------------------------------------------------------------------------- Rollen

def _slug(device):
    return device.role.slug.lower() if device is not None and device.role_id else ''


def is_root(device):
    """Oberstes Geraet (Sprung 0): Rolle in root_roles."""
    roots = [r.lower() for r in (get_plugin_config(PLUGIN, 'root_roles') or [])]
    return _slug(device) in roots


_NET_CACHE = ContextVar('netbox_tracing_net', default=None)


def is_net(device):
    """
    Netzwerkgeraet = Root-Rolle oder mind. ein Interface mit VLAN-Mode (access/tagged/tagged-all).
    Rollen in exclude_roles (z. B. server) zaehlen nie.
    """
    if device is None:
        return False
    cache = _NET_CACHE.get()
    if cache is not None and device.pk in cache:
        return cache[device.pk]
    excl = [r.lower() for r in (get_plugin_config(PLUGIN, 'exclude_roles') or [])]
    if _slug(device) in excl:
        res = False
    else:
        res = is_root(device) or Interface.objects.filter(device=device).exclude(mode='').exclude(
            mode__isnull=True).exists()
    if cache is not None:
        cache[device.pk] = res
    return res


# --------------------------------------------------------------------------- L2

def l2cfg(iface):
    """Effektive VLAN-Konfig; bei LAG-Membern zaehlt die LAG (z. B. Trk1)."""
    src = iface.lag if getattr(iface, 'lag_id', None) else iface
    mode = src.mode or None
    untagged = src.untagged_vlan if src.untagged_vlan_id else None
    tagged = {}
    if mode in ('tagged', 'q-in-q'):
        tagged = {v.vid: v for v in src.tagged_vlans.all()}
    cfg = {
        'iface': iface, 'src': src, 'mode': mode,
        'untagged': untagged, 'tagged': tagged,
        'all': mode == 'tagged-all', 'resolved': False, 'eff_from': [],
    }
    topo = _TOPO.get()
    if cfg['all'] and topo is not None:
        topo.resolve(cfg)
    return cfg


def carries(cfg, vid):
    """'U', 'T' oder None"""
    if cfg['untagged'] is not None and cfg['untagged'].vid == vid:
        return 'U'
    if vid in cfg['tagged'] or (cfg['all'] and not cfg['resolved']):
        return 'T'
    return None


def cfg_vids(cfg):
    vids = dict(cfg['tagged'])
    if cfg['untagged'] is not None:
        vids[cfg['untagged'].vid] = cfg['untagged']
    return vids


def l2_text(cfg):
    if not cfg['mode']:
        return ''
    parts = []
    if cfg['src'] is not cfg['iface']:
        parts.append(f"via {cfg['src'].name}")
    parts.append({'access': 'access', 'tagged': 'trunk', 'tagged-all': 'trunk (all)',
                  'q-in-q': 'q-in-q'}.get(cfg['mode'], cfg['mode']))
    if cfg['untagged'] is not None:
        parts.append(f"U {cfg['untagged'].vid}")
    if cfg['all']:
        if cfg['resolved']:
            eff = ','.join(str(v) for v in sorted(cfg['tagged'])) or '–'
            parts.append(f"T alle → {eff} (von {', '.join(cfg['eff_from'])})")
        else:
            parts.append('T alle (Uplink nicht auflösbar)')
    elif cfg['tagged']:
        parts.append('T ' + ','.join(str(v) for v in sorted(cfg['tagged'])))
    return ' · '.join(parts)


# --------------------------------------------------------------------------- physischer Weg

def _link_of(obj):
    return getattr(obj, 'cable', None) or getattr(obj, 'wireless_link', None)


def _cross(obj):
    """Ueber das Kabel zur Gegenseite. -> (link, peer, split) oder None"""
    link = _link_of(obj)
    if link is None:
        return None
    try:
        peers = list(obj.link_peers)
    except Exception:
        peers = []
    if not peers:
        return None
    return link, peers[0], len(peers) > 1


def _internal(obj, pos):
    """Front <-> Rear innerhalb eines Panels/einer Dose. -> (port, pos) oder None"""
    if isinstance(obj, FrontPort):
        m = obj.mappings.select_related('rear_port').order_by('front_port_position').first()
        return (m.rear_port, m.rear_port_position) if m else None
    if isinstance(obj, RearPort):
        maps = obj.mappings.select_related('front_port')
        if pos is not None:
            m = maps.filter(rear_port_position=pos).first()
        else:
            m = maps.first() if maps.count() == 1 else None
        return (m.front_port, None) if m else None
    return None


def _walk(obj, pos, move):
    """Von obj aus weitergehen. move = 'cable' | 'internal'. Liefert Elementliste + Hinweise."""
    seq, notes, seen = [], [], {(type(obj), obj.pk)}
    cur = obj
    for _ in range(MAX_HOPS):
        if move == 'cable':
            res = _cross(cur)
            if res is None:
                break
            link, peer, split = res
            if split:
                notes.append(f"Kabel {link} hat mehrere Enden – nur das erste wird gezeigt.")
            pos = pos if isinstance(cur, RearPort) and isinstance(peer, RearPort) else None
            cur = peer
            seq += [('link', link), ('port', cur)]
            move = 'internal'
        else:
            if isinstance(cur, RearPort) and pos is None and cur.mappings.count() > 1:
                notes.append(f"{cur.device} {cur.name}: mehrere Positionen, Weg nicht eindeutig.")
                break
            res = _internal(cur, pos)
            if res is None:
                break
            cur, pos = res
            seq.append(('port', cur))
            move = 'cable'
        key = (type(cur), cur.pk)
        if key in seen:
            notes.append('Schleife erkannt – Trace abgebrochen.')
            break
        seen.add(key)
    return seq, notes


def far_end(iface):
    """Endpunkt am anderen Ende des Kabelwegs eines Interfaces (Interface oder offener Port)."""
    seq, _ = _walk(iface, None, 'cable')
    ports = [o for k, o in seq if k == 'port']
    return ports[-1] if ports else None


class Topo:
    """
    Netzwerkgeraete (Rolle mit Rang) und ihre Kabel-Links.
    Richtung "oben" = kuerzere Hop-Distanz zu den ranghoechsten Geraeten im selben Netz
    (z. B. Firewall). Damit funktionieren auch mehrere Access-Switches hintereinander.
    """

    def __init__(self):
        self._links = {}
        self.dist = {}
        self._resolving = set()
        self.fallback = {}       # comp-root-pk -> Begruendung, wenn kein Geraet mit Root-Rolle

    def links(self, device):
        """[(lokales Interface, Interface am anderen Ende)] zu anderen Netzwerkgeraeten"""
        if device.pk not in self._links:
            res = []
            qs = (Interface.objects.filter(device=device, cable__isnull=False)
                  .select_related('device', 'device__role', 'lag', 'untagged_vlan', 'lag__untagged_vlan')
                  .prefetch_related('tagged_vlans', 'lag__tagged_vlans'))
            for iface in qs:
                far = far_end(iface)
                if (isinstance(far, Interface) and far.device_id != device.pk
                        and is_net(far.device)):
                    res.append((iface, far))
            self._links[device.pk] = res
        return self._links[device.pk]

    def _build(self, device):
        comp, queue = {device.pk: device}, [device]
        self._comp_dev = getattr(self, '_comp_dev', {})
        while queue:
            d = queue.pop()
            for _, far in self.links(d):
                if far.device_id not in comp:
                    comp[far.device_id] = far.device
                    queue.append(far.device)
        queue = [pk for pk, d in comp.items() if is_root(d)]
        if not queue:
            queue = self._guess_roots(comp)
        self._comp_dev.update(comp)
        for pk in comp:
            self.dist.setdefault(pk, None)
        for pk in queue:
            self.dist[pk] = 0
        while queue:
            pk = queue.pop(0)
            for _, far in self.links(comp[pk]):
                if self.dist.get(far.device_id) is None:
                    self.dist[far.device_id] = self.dist[pk] + 1
                    queue.append(far.device_id)

    def _guess_roots(self, comp):
        """Kein Geraet mit Root-Rolle: meiste IPs in VLAN-Netzen, bei Gleichstand meiste Links."""
        prefixes = [p.prefix for p in Prefix.objects.filter(vlan__isnull=False)]
        ips = defaultdict(int)
        for ip in IPAddress.objects.filter(interface__device_id__in=list(comp)).only('address').annotate(
                dev=F('interface__device_id')):
            if any(ip.address.ip in pfx for pfx in prefixes):
                ips[ip.dev] += 1
        score = {pk: (ips[pk], len(self.links(d))) for pk, d in comp.items()}
        best = max(score.values())
        roots = [pk for pk, sc in score.items() if sc == best]
        reason = (f'meiste IPs in VLAN-Netzen ({best[0]})' if best[0]
                  else f'meiste Switch-Verbindungen ({best[1]})')
        for pk in roots:
            self.fallback[pk] = reason
        return roots

    def distance(self, device):
        if device is None or not is_net(device):
            return None
        if device.pk not in self.dist:
            self._build(device)
        return self.dist.get(device.pk)

    def uplinks(self, device):
        d = self.distance(device)
        if d is None:
            return []
        out = []
        for iface, far in self.links(device):
            fd = self.distance(far.device)
            if fd is not None and fd < d:
                out.append((iface, far))
        return out

    def resolve(self, cfg):
        """tagged-all: effektiv getaggt ist, was vom naechsten Uplink-Geraet tagged ankommt."""
        device = cfg['iface'].device
        if device.pk in self._resolving:
            return
        self._resolving.add(device.pk)
        try:
            tagged, src = {}, []
            for _, far in self.uplinks(device):
                fc = l2cfg(far)          # loest rekursiv auf, falls dort auch tagged-all
                if fc['all'] and not fc['resolved']:
                    continue
                tagged.update(fc['tagged'])
                if str(far.device) not in src:
                    src.append(str(far.device))
            if src:
                if cfg['untagged'] is not None:
                    tagged.pop(cfg['untagged'].vid, None)
                cfg.update(tagged=tagged, resolved=True, eff_from=src)
        finally:
            self._resolving.discard(device.pk)


def _score(obj):
    """Hoeher = upstream"""
    dev = getattr(obj, 'device', None)
    if isinstance(obj, Interface):
        if is_root(dev):
            return 100
        return 60 if is_net(dev) else 20
    if dev is not None and dev.rack_id:
        return 40        # offener Patchpanel-Port im Schrank
    return 10            # offene Dose


def _kind(obj):
    if isinstance(obj, FrontPort):
        return 'Front'
    if isinstance(obj, RearPort):
        return 'Rear'
    if isinstance(obj, Interface):
        return ''
    return obj._meta.verbose_name


def tracing_url(obj):
    try:
        return reverse(f'{obj._meta.app_label}:{obj._meta.model_name}_tracing', kwargs={'pk': obj.pk})
    except NoReverseMatch:
        return None


def _build_chain(elements, selected):
    """Elemente zu Knoten (Geraet) und Links zusammenfassen, orientieren, L2-Infos anhaengen."""
    port_objs = [o for k, o in elements if k == 'port']
    up_end, down_end = port_objs[0], port_objs[-1]
    topo = _TOPO.get()
    du = topo.distance(getattr(up_end, 'device', None)) if topo and isinstance(up_end, Interface) else None
    dd = topo.distance(getattr(down_end, 'device', None)) if topo and isinstance(down_end, Interface) else None
    if du is not None and dd is not None and du != dd:
        flip = dd < du
    else:
        flip = _score(down_end) > _score(up_end)
    if flip:
        elements = list(reversed(elements))
        up_end, down_end = down_end, up_end

    rows = []
    for kind, obj in elements:
        if kind == 'link':
            rows.append({'type': 'link', 'link': obj, 'is_cable': hasattr(obj, 'length_unit')})
            continue
        dev = getattr(obj, 'device', None)
        entry = {'obj': obj, 'kind': _kind(obj), 'trace_url': tracing_url(obj),
                 'selected': obj == selected}
        if rows and rows[-1]['type'] == 'node' and rows[-1]['device'] == dev and dev is not None:
            rows[-1]['ports'].append(entry)
            rows[-1]['selected'] |= entry['selected']
            continue
        rows.append({'type': 'node', 'device': dev, 'ports': [entry], 'selected': entry['selected'],
                     'l2': '', 'end': None})

    nodes = [r for r in rows if r['type'] == 'node']
    nodes[0]['end'] = 'up'
    if len(nodes) > 1:
        nodes[-1]['end'] = 'down'
    for n in nodes:
        for p in n['ports']:
            if isinstance(p['obj'], Interface):
                n['l2'] = l2_text(l2cfg(p['obj']))

    up_if = up_end if isinstance(up_end, Interface) else None
    down_if = down_end if isinstance(down_end, Interface) and down_end is not up_end else None
    return {'rows': rows, 'up_end': up_end, 'down_end': down_end, 'up_if': up_if, 'down_if': down_if,
            'complete': up_if is not None and down_if is not None,
            'via': [n['device'] for n in nodes[1:-1] if n['device'] is not None]}


def chains_for(obj):
    """Alle Strecken durch obj (bei Rear Ports mit mehreren Positionen: eine je Position)."""
    starts = []
    if isinstance(obj, RearPort) and obj.mappings.count() > 1:
        for m in obj.mappings.select_related('front_port').order_by('rear_port_position'):
            starts.append((m.rear_port_position, m.front_port))
    else:
        starts.append((None, None))

    chains = []
    for pos, front in starts:
        notes = []
        if isinstance(obj, Interface):
            back, n1 = [], []
            fwd, n2 = _walk(obj, None, 'cable')
        elif isinstance(obj, RearPort) and front is not None:
            fwd, n2 = _walk(obj, pos, 'cable')
            b, n1 = _walk(front, None, 'cable')
            back = [('port', front)] + b
        else:
            fwd, n2 = _walk(obj, pos, 'cable')
            back, n1 = _walk(obj, pos, 'internal')
        notes += n1 + n2
        elements = list(reversed(back)) + [('port', obj)] + fwd
        chain = _build_chain(elements, obj)
        chain['position'] = pos
        chain['notes'] = notes
        chains.append(chain)
    return chains


# --------------------------------------------------------------------------- VLAN-Pruefung

def _vlan_name(vid, *cfgs):
    for c in cfgs:
        if c is None:
            continue
        v = cfg_vids(c).get(vid)
        if v is not None:
            return v.name
    return ''


def check_link(a, b):
    """VLAN-Durchgaengigkeit zwischen zwei Interfaces (a = upstream, b = downstream)."""
    ca, cb = l2cfg(a), (l2cfg(b) if b is not None else None)
    rows, notes = [], []

    if cb is None:
        for vid, v in sorted(cfg_vids(ca).items()):
            rows.append({'vid': vid, 'name': v.name, 'a': carries(ca, vid), 'b': None,
                         'status': status('info'), 'msg': 'Gegenseite offen'})
        notes.append('Strecke endet offen (nichts gepatcht) – VLAN nur an einer Seite prüfbar.')
        return {'status': status('info' if ca['mode'] else 'warn'), 'rows': rows, 'notes': notes,
                'a': ca, 'b': None}

    if not ca['mode'] and not cb['mode']:
        notes.append('An keinem Ende ist eine VLAN-Konfiguration hinterlegt.')
        return {'status': status('info'), 'rows': [], 'notes': notes, 'a': ca, 'b': cb}

    if not cb['mode'] or not ca['mode']:
        cfg, other = (ca, b) if ca['mode'] else (cb, a)
        st = 'ok' if cfg['mode'] == 'access' else 'info'
        for vid, v in sorted(cfg_vids(cfg).items()):
            rows.append({'vid': vid, 'name': v.name,
                         'a': carries(ca, vid) if ca['mode'] else '·',
                         'b': carries(cb, vid) if cb['mode'] else '·',
                         'status': status(st), 'msg': 'Endgerät ohne VLAN-Konfig'})
        if cfg['mode'] == 'access' and cfg['untagged'] is None:
            st = 'warn'
            notes.append(f"{cfg['iface'].device} {cfg['iface'].name}: access ohne untagged VLAN.")
        elif cfg['mode'] != 'access':
            notes.append(f"{other.device} {other.name} hat keine VLAN-Konfig; Trunk auf der Gegenseite "
                         f"(z. B. AP/Server) – Tagging dort nicht prüfbar.")
        return {'status': status(st), 'rows': rows, 'notes': notes, 'a': ca, 'b': cb}

    vids = set(cfg_vids(ca)) | set(cfg_vids(cb))
    overall = 'ok'
    for vid in sorted(vids):
        ta, tb = carries(ca, vid), carries(cb, vid)
        if ta and tb and ta == tb:
            st, msg = 'ok', ''
        elif ta and tb:
            st, msg = 'error', 'tagged ↔ untagged'
        elif ta:
            st, msg = 'error', f'fehlt auf {b.device}'
        else:
            st, msg = 'error', f'fehlt auf {a.device}'
        overall = worst(overall, st)
        rows.append({'vid': vid, 'name': _vlan_name(vid, ca, cb), 'a': ta, 'b': tb,
                     'status': status(st), 'msg': msg})
    ua = ca['untagged'].vid if ca['untagged'] else None
    ub = cb['untagged'].vid if cb['untagged'] else None
    if ua != ub:
        notes.append(f'Native/untagged VLAN unterschiedlich: {ua or "–"} ↔ {ub or "–"}.')
        overall = worst(overall, 'warn')
    for c in (ca, cb):
        if c['all'] and c['resolved']:
            notes.append(f"{c['iface'].device} {c['src'].name} ist tagged-all – geprüft mit den VLANs, "
                         f"die von {', '.join(c['eff_from'])} tagged ankommen.")
        elif c['all']:
            notes.append(f"{c['iface'].device} {c['src'].name} ist tagged-all ohne auflösbaren Uplink – "
                         f"gilt als Träger jedes VLANs.")
    return {'status': status(overall), 'rows': rows, 'notes': notes, 'a': ca, 'b': cb}


class _L3Cache:
    def __init__(self):
        self.prefixes = {}
        self.ips = {}

    def l3(self, device, vid):
        """Hat das Geraet ein L3-Interface/IP in diesem VLAN?"""
        if device.pk not in self.ips:
            self.ips[device.pk] = list(
                IPAddress.objects.filter(interface__device=device).select_related()
            )
        if vid not in self.prefixes:
            self.prefixes[vid] = [p.prefix for p in Prefix.objects.filter(vlan__vid=vid)]
        for ip in self.ips[device.pk]:
            if any(ip.address.ip in pfx for pfx in self.prefixes[vid]):
                return str(ip.address)
        svi = Interface.objects.filter(device=device, ip_addresses__isnull=False).filter(
            Q(untagged_vlan__vid=vid, type='virtual') | Q(name__iregex=rf'^(vlan|vl|svi)[ ._-]?0*{vid}$')
        ).first()
        return svi.name if svi else None


def vlan_upstream(start_if, vids, max_depth=None):
    """
    Folgt jedem VLAN vom Geraet des start_if ueber dessen Uplinks (Richtung ranghoechstes Geraet)
    und prueft an jedem Link beide Enden.
    """
    max_depth = max_depth or get_plugin_config(PLUGIN, 'max_depth', 8)
    topo = _TOPO.get() or Topo()
    l3 = _L3Cache()
    start_dev = start_if.device

    result = []
    for vid, vlan in sorted(vids.items()):
        hops, gateways, notes = [], [], []
        visited = {start_dev.pk}
        queue = [(start_dev, 0)]
        overall = 'ok'
        uplinks0 = [u for u in topo.uplinks(start_dev) if u[0].pk != start_if.pk]
        while queue:
            dev, depth = queue.pop(0)
            gw = l3.l3(dev, vid)
            if gw:
                gateways.append({'device': dev, 'what': gw})
            if depth >= max_depth:
                continue
            for iface, far in topo.uplinks(dev):
                if iface.pk == start_if.pk or far.device_id in visited:
                    continue
                ci, cf = l2cfg(iface), l2cfg(far)
                ta, tb = carries(ci, vid), carries(cf, vid)
                if ta and tb and ta == tb:
                    st, msg = 'ok', ''
                elif ta and tb:
                    st, msg = 'warn', 'tagged ↔ untagged'
                elif ta:
                    st, msg = 'error', f'fehlt auf {far.device}'
                elif tb:
                    st, msg = 'error', f'fehlt auf {dev}'
                else:
                    st, msg = 'error', f'fehlt auf {dev} und {far.device}'
                overall = worst(overall, st)
                hops.append({'depth': depth, 'a': iface, 'a_src': ci['src'], 'ta': ta,
                             'b': far, 'b_src': cf['src'], 'tb': tb,
                             'a_all': ci['all'], 'b_all': cf['all'],
                             'status': status(st), 'msg': msg, 'indent': depth * 1.5})
                visited.add(far.device_id)
                if ta and tb:
                    queue.append((far.device, depth + 1))
        if not uplinks0 and topo.distance(start_dev) is None:
            notes.append('Keine Verbindung zu einem Root-Gerät (Rolle in root_roles) – Uplink-Kabel '
                         'oder Rolle prüfen.')
            overall = worst(overall, 'warn')
        elif not uplinks0 and topo.distance(start_dev) != 0:
            notes.append('Kein Uplink gefunden.')
            overall = worst(overall, 'info')
        elif not uplinks0:
            notes.append(f'{start_dev} ist das oberste Gerät in diesem Netz.')
        for pk, reason in topo.fallback.items():
            if topo.dist.get(start_dev.pk) is not None and topo.dist.get(pk) == 0:
                root = topo._comp_dev.get(pk)
                notes.append(f'Kein Gerät mit Root-Rolle verbunden – {root} gilt als oberstes ({reason}). '
                             f'Fester Eintrag: root_roles in PLUGINS_CONFIG.')
        if not gateways:
            notes.append('Kein L3-Interface/keine IP in diesem VLAN auf dem Weg gefunden.')
            overall = worst(overall, 'info')
        result.append({'vid': vid, 'vlan': vlan, 'hops': hops, 'gateways': gateways,
                       'status': status(overall), 'notes': notes})
    return result


# --------------------------------------------------------------------------- Kontexte fuer Views

def port_context(obj, with_upstream=True):
    token = _TOPO.set(Topo())
    try:
        ntoken = _NET_CACHE.set({})
        try:
            return _port_context(obj, with_upstream)
        finally:
            _NET_CACHE.reset(ntoken)
    finally:
        _TOPO.reset(token)


def _port_context(obj, with_upstream):
    chains = chains_for(obj)
    problems = []
    for ch in chains:
        ch['check'] = None
        ch['upstream'] = []
        if ch['up_if'] is not None:
            ch['check'] = check_link(ch['up_if'], ch['down_if'])
            if ch['check']['status']['key'] in ('warn', 'error'):
                problems.append(f"Strecke {ch['up_end'].device} {ch['up_end']} ↔ "
                                f"{ch['down_end'].device} {ch['down_end']}: VLAN-Abweichung")
            cfg = ch['check']['a']
            vids = cfg_vids(cfg)
            if not vids and ch['check']['b'] is not None:
                vids = cfg_vids(ch['check']['b'])
            if with_upstream and vids and is_net(ch['up_if'].device):
                ch['upstream'] = vlan_upstream(ch['up_if'], vids)
                for v in ch['upstream']:
                    if v['status']['key'] in ('warn', 'error'):
                        problems.append(f"VLAN {v['vid']}: Problem auf dem Weg nach oben")
        if len([r for r in ch['rows'] if r['type'] == 'link']) == 0:
            ch['notes'].append('Kein Kabel angeschlossen.')
    return {'chains': chains, 'problems': problems}


def device_context(device):
    token = _TOPO.set(Topo())
    try:
        ntoken = _NET_CACHE.set({})
        try:
            return _device_context(device)
        finally:
            _NET_CACHE.reset(ntoken)
    finally:
        _TOPO.reset(token)


def _device_context(device):
    ports = list(device.frontports.all().order_by('name'))
    if not ports:
        ports = list(device.interfaces.filter(cable__isnull=False).order_by('name'))
    rows = []
    for p in ports:
        ch = chains_for(p)[0]
        chk = check_link(ch['up_if'], ch['down_if']) if ch['up_if'] is not None else None
        rows.append({
            'port': p, 'trace_url': tracing_url(p), 'chain': ch, 'check': chk,
            'l2': l2_text(chk['a']) if chk else '',
            'cabled': any(r['type'] == 'link' for r in ch['rows']),
            'via': [d for d in ch['via'] if d != device],
        })
    return {'port_rows': rows}
