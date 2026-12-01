# netbox-tracing

NetBox-Plugin (ab 4.5): Reiter **Tracing** an Interface, Front Port, Rear Port und Gerät.

- Kabelweg up-/downstream über Patchpanels und Dosen
- VLAN-Durchgängigkeit der Strecke (U/T auf beiden Enden)
- VLAN-Weg nach oben über alle Uplinks bis zum Root-Gerät, inkl. L3-Erkennung
- `tagged-all` wird über das nächste Uplink-Gerät aufgelöst

## Installation

```bash
echo "netbox-tracing @ git+https://<GIT-SERVER>/<USER>/netbox-tracing.git@v0.3.1" | sudo tee -a /opt/netbox/local_requirements.txt
sudo /opt/netbox/venv/bin/pip install -r /opt/netbox/local_requirements.txt
```

`configuration.py`:
```python
PLUGINS = [..., 'netbox_tracing']
PLUGINS_CONFIG = {
    'netbox_tracing': {
        'root_roles': ['firewall'],   # Slug(s) der obersten Geräte
        'exclude_roles': [],          # z. B. ['server']
        'max_depth': 8,
    },
}
```

```bash
sudo systemctl restart netbox netbox-rq
```

## Update

Version in `pyproject.toml` und `netbox_tracing/__init__.py` erhöhen, committen, taggen:
```bash
git tag v0.3.2 && git push && git push --tags
```
Auf dem Server den Tag in `local_requirements.txt` anpassen, dann:
```bash
sudo /opt/netbox/venv/bin/pip install --force-reinstall --no-deps -r /opt/netbox/local_requirements.txt
sudo systemctl restart netbox netbox-rq
```
