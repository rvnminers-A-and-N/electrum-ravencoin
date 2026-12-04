from electrum import bitcoin, blockchain, constants
from electrum.assetauth import address_for

from . import ElectrumTestCase


class TestDevnet(ElectrumTestCase):
    '''The development chain's constants (feat/devnet CDevNetParams), as the ElectrumX devnet class.'''

    def setUp(self):
        super().setUp()
        constants.set_devnet()

    def tearDown(self):
        constants.set_mainnet()
        super().tearDown()

    def test_addresses(self):
        net = constants.net
        self.assertEqual('devnet', net.NET_NAME)
        pub = '02' + '11' * 32
        self.assertTrue(bitcoin.pubkey_to_address('p2pkh', pub).startswith('d'))
        self.assertTrue(bitcoin.hash160_to_b58_address(b'\x00' * 20, net.ADDRTYPE_P2SH).startswith('s'))
        self.assertTrue(address_for(1, ['ACME!'])[0].startswith('h'))
        for a in list(net.BURN_ADDRESSES) + [net.BURN_MINT_ADDRESS, net.ISSUE_MINEABLE_BURN_ADDRESS, net.ISSUE_VOTE_TOKEN_BURN_ADDRESS]:
            self.assertTrue(bitcoin.is_address(a), a)
        self.assertTrue(bitcoin.serialize_privkey(b'\x01' * 32, True, 'p2pkh').startswith('p2pkh:a'))

    def test_sha256d_headers(self):
        h = {'version': 1, 'prev_block_hash': '00' * 32, 'merkle_root': '11' * 32, 'timestamp': 1700000000,
             'bits': 0x1f00ffff, 'nonce': 7}
        raw = bytes.fromhex(blockchain.serialize_header(h))[:80]
        from electrum.crypto import sha256d
        self.assertEqual(blockchain.hash_header(h), sha256d(raw)[::-1].hex())
