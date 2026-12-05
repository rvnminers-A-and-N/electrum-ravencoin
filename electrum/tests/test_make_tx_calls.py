'''Every coin chooser call in the wallet passes all of make_tx's required arguments (the fee bump
path once left out restricted_change_address, so bumpfee of a coin transaction always failed).'''
import ast
import inspect
import os

from electrum import coinchooser, wallet

from . import ElectrumTestCase


class TestMakeTxCalls(ElectrumTestCase):

    def test_wallet_calls_pass_required_arguments(self):
        sig = inspect.signature(coinchooser.CoinChooserBase.make_tx)
        required = {n for n, p in sig.parameters.items()
                    if p.kind == p.KEYWORD_ONLY and p.default is p.empty}
        self.assertIn('restricted_change_address', required)
        with open(wallet.__file__, encoding='utf-8') as f:
            tree = ast.parse(f.read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'make_tx']
        self.assertGreaterEqual(len(calls), 2)
        for call in calls:
            given = {k.arg for k in call.keywords}
            self.assertFalse(required - given, f'line {call.lineno}: missing {sorted(required - given)}')
