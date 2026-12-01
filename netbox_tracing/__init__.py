from netbox.plugins import PluginConfig

__version__ = '0.3.1'


class TracingConfig(PluginConfig):
    name = 'netbox_tracing'
    verbose_name = 'Tracing'
    description = 'Kabelweg up-/downstream inkl. VLAN-Durchgängigkeit für Ports und Dosen'
    version = __version__
    author = 'HTL Leoben'
    base_url = 'tracing'
    min_version = '4.5.0'
    default_settings = {
        # Rollen-Slugs der obersten Geräte (Sprung 0), z. B. Firewall bzw. HA-Paar
        'root_roles': ['firewall'],
        # Rollen, die nie als Netzwerkgerät zählen (z. B. ESXi-Hosts mit VLAN-Trunk)
        'exclude_roles': [],
        # max. Switch-Ebenen für den VLAN-Weg nach oben
        'max_depth': 8,
    }

    def ready(self):
        super().ready()
        from . import views  # noqa: F401  registriert die Tabs


config = TracingConfig
