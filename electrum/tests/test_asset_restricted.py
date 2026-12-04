'''Restricted and qualifier assets (asset_restricted.py, C-32): null asset data outputs in the node's forms,
the authority token of each change, verifier strings.'''
from electrum import bitcoin, constants
from electrum.asset_issue import AssetIssueError
from electrum import asset_restricted as ar

from . import ElectrumTestCase


class TestAssetRestricted(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        constants.set_regtest()

    def tearDown(self):
        constants.set_mainnet()
        super().tearDown()

    def test_null_data_scripts(self):
        h = b'\x11' * 20
        key = bitcoin.hash160_to_b58_address(h, constants.net.ADDRTYPE_P2PKH)
        script = bitcoin.hash160_to_b58_address(h, constants.net.ADDRTYPE_P2SH)
        # c0 14 <hash> <push: len name, name, flag>, as the node's CNullAssetTxData::ConstructTransaction
        self.assertEqual('c014' + '11' * 20 + '07' + '05' + b'#KYC1'.hex() + '01', ar.null_data_script('#KYC1', key, True).hex())
        self.assertEqual('c014' + '11' * 20 + '07' + '05' + b'$TOKN'.hex() + '00', ar.null_data_script('$TOKN', key, False).hex())
        # typed form for a script hash: c0 15 <02 hash>
        self.assertEqual('c015' + '02' + '11' * 20 + '07' + '05' + b'#KYC1'.hex() + '01',
                         ar.null_data_script('#KYC1', script, True).hex())
        if constants.net.ADDRTYPE_P2AH is not None:
            auth = bitcoin.hash160_to_b58_address(h, constants.net.ADDRTYPE_P2AH)
            self.assertEqual('c015' + '03' + '11' * 20, ar.null_data_script('#KYC1', auth, True).hex()[:46])
        with self.assertRaises(AssetIssueError):
            ar.null_data_script('#KYC1', 'not an address', True)

    def test_authority(self):
        self.assertEqual('#KYC', ar._authority('#KYC'))
        self.assertEqual('#KYC/#EU', ar._authority('#KYC/#EU'))
        self.assertEqual('TOKN!', ar._authority('$TOKN'))
        with self.assertRaises(AssetIssueError):
            ar._authority('TOKN')

    def test_verifier(self):
        self.assertEqual('true', ar.check_verifier(''))
        self.assertEqual('KYC&!BANNED', ar.check_verifier('#KYC & !#BANNED'))
        self.assertEqual(['#KYC', '#BANNED'], ar.verifier_qualifiers('KYC&!BANNED'))
        with self.assertRaises(AssetIssueError):
            ar.check_verifier('#KYC &')

    def test_names(self):
        with self.assertRaises(AssetIssueError):
            ar._check_qualifier('KYC')
        self.assertEqual(ar.AssetType.SUB_QUALIFIER, ar._check_qualifier('#KYC/#EU'))
