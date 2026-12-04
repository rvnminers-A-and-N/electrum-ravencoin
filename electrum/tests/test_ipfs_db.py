import os
import tempfile

from electrum import ipfs_db
from electrum.ipfs_db import IPFSDB
from electrum.simple_config import SimpleConfig

from . import ElectrumTestCase


class TestIPFSDBSingleton(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        self._saved = IPFSDB._instance
        IPFSDB._instance = None

    def tearDown(self):
        IPFSDB._instance = self._saved
        super().tearDown()

    def _paths(self, d):
        return os.path.join(d, 'ipfs_metadata'), os.path.join(d, 'raw_ipfs')

    def test_not_loaded(self):
        self.assertIsNone(IPFSDB.get_instance_if_loaded())

    def test_one_instance_per_path(self):
        with tempfile.TemporaryDirectory() as d:
            IPFSDB.initialize(*self._paths(d))
            first = IPFSDB.get_instance()
            IPFSDB.initialize(*self._paths(d))
            self.assertIs(first, IPFSDB.get_instance())
            self.assertIs(first, IPFSDB(*self._paths(d)))

    def test_new_path_replaces_instance(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            IPFSDB.initialize(*self._paths(d1))
            first = IPFSDB.get_instance()
            IPFSDB.initialize(*self._paths(d2))
            second = IPFSDB.get_instance()
            self.assertIsNot(first, second)
            self.assertEqual(second.path, ipfs_db.standardize_path(self._paths(d2)[0]))

    async def test_daemon_loads_and_saves_it(self):
        from electrum.daemon import Daemon
        config = SimpleConfig({'electrum_path': self.electrum_path})
        config.NETWORK_OFFLINE = True
        daemon = Daemon(config, listen_jsonrpc=False)
        db = IPFSDB.get_instance_if_loaded()
        self.assertIsNotNone(db)
        db.set_dirty() if hasattr(db, 'set_dirty') else None
        await daemon.stop()  # used to raise AttributeError: no attribute '_instance'

    async def test_stop_without_db(self):
        from electrum.daemon import Daemon
        config = SimpleConfig({'electrum_path': self.electrum_path})
        config.NETWORK_OFFLINE = True
        daemon = Daemon(config, listen_jsonrpc=False)
        IPFSDB._instance = None  # e.g. a process that never loaded it
        await daemon.stop()
