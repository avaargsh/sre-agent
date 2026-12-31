"""Create-only local episode representatives, not an active incident ledger."""
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from alert_resolution import members, require, sha
from alert_webhook import private_dir, read_delivery, read_private, sync_dir


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')


def publish_once(root, path, raw):
    # fsync before linking; readers never see a partial marker. A successful
    # acknowledgment is after parent sync, even for a preexisting marker.
    with NamedTemporaryFile(prefix='.index-', dir=root) as staged:
        staged.write(raw)
        staged.flush()
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, path)
        except FileExistsError:
            pass
    sync_dir(root)


class EpisodeIndex:
    def __init__(self, root, spool, journal, target):
        self.root, self.spool = Path(root).absolute(), spool
        self.scope = dict(zip(('cluster', 'namespace', 'deployment'), target))
        require(private_dir(self.root))
        for other in (spool, journal):
            require(not self.root.resolve().is_relative_to(other.resolve())
                    and not other.resolve().is_relative_to(self.root.resolve()))
        self.config = encode({'schema_version': 'sre.alert-episode-index/v1',
                              'spool': str(spool.resolve()), 'journal': str(journal.resolve()),
                              'target': self.scope})
        config = self.root / 'config.json'
        if not config.exists() and not config.is_symlink():
            require(not any(self.root.iterdir()) and not any(spool.iterdir()) and not any(journal.iterdir()))
            publish_once(self.root, config, self.config)
        self.check_config()

    def check_config(self):
        require(private_dir(self.root) and read_private(self.root / 'config.json', 16384) == self.config)

    def identity(self, raw, status):
        group, alerts = members(raw, self.scope, status)
        canonical = [[fingerprint, labels, instant.isoformat(), fraction]
                     for fingerprint, (labels, (instant, fraction)) in sorted(alerts.items())]
        return sha(encode(['sre.alert-episode/v1', self.scope, group, canonical]))

    def representative(self, episode):
        self.check_config()
        marker = self.root / ('episode-' + episode + '.json')
        raw = read_private(marker, 4096)
        entry = json.loads(raw)
        delivery = entry['delivery_sha256']
        require(type(delivery) is str and re.fullmatch(r'[0-9a-f]{64}', delivery))
        require(raw == encode({'episode_sha256': episode, 'delivery_sha256': delivery}))
        path = self.spool / ('delivery-' + delivery)
        firing, _ = read_delivery(path)
        require(self.identity(firing, 'firing') == episode)
        return path

    def bind(self, raw, delivery):
        self.check_config()
        require(type(delivery) is str and re.fullmatch(r'[0-9a-f]{64}', delivery))
        firing, _ = read_delivery(self.spool / ('delivery-' + delivery))
        require(firing == raw)
        episode = self.identity(firing, 'firing')
        marker = self.root / ('episode-' + episode + '.json')
        publish_once(self.root, marker, encode({'episode_sha256': episode, 'delivery_sha256': delivery}))
        return episode, self.representative(episode).name.removeprefix('delivery-')
