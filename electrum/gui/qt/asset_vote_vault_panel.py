from decimal import Decimal
from typing import TYPE_CHECKING, Optional

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QCheckBox, QComboBox, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMessageBox, QPushButton, QSpinBox, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from electrum.i18n import _
from electrum.logging import Logger
from electrum.util import format_satoshis
from electrum import vote_vault as vv

from .util import ColorScheme, MessageBoxMixin, WWLabel

if TYPE_CHECKING:
    from .asset_tab import AssetTab

COIN = 10 ** 8


def _amt(sats: int, units: int = 8) -> str:
    return format_satoshis(sats, num_zeros=0, decimal_point=8, whitespaces=False).rstrip('.') if sats else '0'


def _parse_amount(text: str) -> int:
    d = Decimal(text.strip())
    if d <= 0:
        raise ValueError('the amount must be positive')
    return int((d * COIN).to_integral_value())


class _OpPanel(QWidget, MessageBoxMixin, Logger):
    '''Shared parts: a name box with Load, a status line, and sending a custom transaction.'''

    placeholder = ''

    def __init__(self, parent: 'AssetTab'):
        QWidget.__init__(self, parent)
        Logger.__init__(self)
        self.parent = parent
        self.window = parent.window
        self.wallet = parent.wallet
        self.name_e = QLineEdit()
        self.name_e.setPlaceholderText(self.placeholder)
        self.name_e.returnPressed.connect(self.load)
        self.load_button = QPushButton(_('Load'))
        self.load_button.clicked.connect(self.load)
        self.status = WWLabel('')
        self.status.setTextInteractionFlags(Qt.TextSelectableByMouse)

    def _name_row(self, label: str) -> QHBoxLayout:
        h = QHBoxLayout()
        h.addWidget(QLabel(label))
        h.addWidget(self.name_e, 1)
        h.addWidget(self.load_button)
        return h

    def _server_ok(self) -> bool:
        net = self.window.network
        iface = net.interface if net else None
        if iface is None or not iface.supports_assets_v2():
            self.status.setText(_('The server does not serve assets_v2 (protocol 1.13): vote tokens and vaults need it.'))
            return False
        return True

    def _fetch(self, coro):
        return self.window.network.run_from_another_thread(coro, timeout=30)

    def _send(self, tx, summary: str, on_done=None):
        '''Ask, then sign and broadcast (or show the transaction for a preview).'''
        fee = tx.get_fee()
        text = summary + '\n\n' + _('Network fee') + ': ' + (self.window.format_amount_and_units(fee) if fee is not None and fee >= 0
                                                           else _('taken from the payout'))
        box = QMessageBox(QMessageBox.Question, _('Confirm'), text, parent=self)
        send_b = box.addButton(_('Send'), QMessageBox.AcceptRole)
        prev_b = box.addButton(_('Preview'), QMessageBox.ActionRole)
        box.addButton(QMessageBox.Cancel)
        box.exec_()
        if box.clickedButton() is prev_b:
            self.window.show_transaction(tx)
            return
        if box.clickedButton() is not send_b:
            return

        def sign_done(success):
            if success:
                self.window.broadcast_or_show(tx)
                if on_done:
                    on_done()
        self.window.sign_tx(tx, callback=sign_done, external_keypairs=None)


class VoteTokenPanel(_OpPanel):
    '''Vote tokens BASE^PART: the vote's record, this wallet's rights, claim, cast, and the tally.'''

    placeholder = 'ACME^BOARD'

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        self.info = None
        self.units = 0
        self.minted = 0
        vbox = QVBoxLayout(self)
        vbox.addLayout(self._name_row(_('Vote token') + ':'))
        self.info_label = WWLabel('')
        self.info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vbox.addWidget(self.info_label)
        vbox.addWidget(self.status)

        rights_box = QGroupBox(_('Your rights'))
        rl = QVBoxLayout(rights_box)
        self.rights = QTreeWidget()
        self.rights.setHeaderLabels([_('Address'), _('Credited'), _('Claimed'), _('Available now'), _('Claimable'), _('Waiting claim')])
        self.rights.setRootIsDecorated(False)
        self.rights.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.rights.setMaximumHeight(120)
        rl.addWidget(self.rights)
        rl.addWidget(WWLabel(_('Every coin of the source your addresses held after the snapshot block is a right. A claim '
                               'spends those coins back to the same address and mints the vote tokens.')))
        crow = QHBoxLayout()
        self.claim_to = QLineEdit()
        self.claim_to.setPlaceholderText(_('Receive at (default: a new address of this wallet)'))
        self.claim_cast = QCheckBox(_('Cast at once for option'))
        self.claim_option = QSpinBox()
        self.claim_option.setMinimum(0)
        self.claim_button = QPushButton(_('Claim'))
        self.claim_button.clicked.connect(self.do_claim)
        crow.addWidget(self.claim_to, 1)
        crow.addWidget(self.claim_cast)
        crow.addWidget(self.claim_option)
        crow.addWidget(self.claim_button)
        rl.addLayout(crow)
        vbox.addWidget(rights_box)

        cast_box = QGroupBox(_('Cast'))
        cl = QHBoxLayout(cast_box)
        self.cast_option = QComboBox()
        self.cast_amount = QLineEdit()
        self.cast_amount.setPlaceholderText(_('Amount'))
        self.cast_button = QPushButton(_('Cast'))
        self.cast_button.clicked.connect(self.do_cast)
        self.held_label = QLabel('')
        cl.addWidget(QLabel(_('Option') + ':'))
        cl.addWidget(self.cast_option, 1)
        cl.addWidget(self.cast_amount)
        cl.addWidget(self.cast_button)
        cl.addWidget(self.held_label)
        vbox.addWidget(cast_box)
        vbox.addWidget(WWLabel(_('A cast vote is final: tally addresses are spendable by no one. Passing tokens on to another '
                                 'address (Send tab) delegates them and cannot be taken back.')))

        tally_box = QGroupBox(_('Tally'))
        tl = QVBoxLayout(tally_box)
        self.tally = QTreeWidget()
        self.tally.setHeaderLabels([_('Option'), _('Tally address'), _('Votes'), _('Share')])
        self.tally.setRootIsDecorated(False)
        self.tally.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tally.setMinimumHeight(140)
        tl.addWidget(self.tally)
        self.tally_label = QLabel('')
        tl.addWidget(self.tally_label)
        vbox.addWidget(tally_box, 1)
        self._enable(False)

    def _enable(self, on: bool):
        for b in (self.claim_button, self.cast_button):
            b.setEnabled(on)

    def load(self):
        name = self.name_e.text().strip().upper()
        if not name or not self._server_ok():
            return
        try:
            self.info, self.units, self.minted = self._fetch(vv.fetch_vote(self.window.network, name))
            tally = self._fetch(vv.fetch_vote_tally(self.window.network, name, self.info, self.minted))
        except Exception as e:
            self.info = None
            self._enable(False)
            self.status.setText(str(e))
            return
        self.vote_name = name
        info = self.info
        height = self.wallet.adb.get_local_height() + 1
        state = vv.vote_window_state(info, height)
        num, den = info['ratio']
        self.info_label.setText(
            _('Source') + f": {info['source']}    " + _('Snapshot block') + f": {info['snapshot_height']}    "
            + _('Claims and votes until block') + f": {info['end_height']}    " + _('Ratio') + f": {num}:{den}    "
            + _('Units') + f": {self.units}    " + _('State') + f": {_(state)}"
            + (f"    {_('Pruned')}" if info.get('pruned') else ''))
        self.status.setText('')
        rights = vv.compute_vote_rights(self.wallet, name, info, self.units)
        self.rights.clear()
        for a, r in rights.items():
            self.rights.addTopLevelItem(QTreeWidgetItem([a, _amt(r['credited']), _amt(r['claimed']), _amt(r['available_now']),
                                                         _amt(r['claimable']), r['pending_claim'] or '']))
        if not rights:
            self.rights.addTopLevelItem(QTreeWidgetItem([_('No address of this wallet held {} after block {}').format(
                info['source'], info['snapshot_height'])]))
        self.claim_option.setMaximum(int(info['options']) - 1)
        self.cast_option.clear()
        for i, addr in enumerate(info['tally_addresses']):
            self.cast_option.addItem(f'{i}  ({addr})', i)
        held = sum(c.value_sats(asset_aware=True) for c in self.wallet.get_spendable_coins(None) if c.asset == name)
        self.held_label.setText(_('You hold') + f' {_amt(held)}')
        self.tally.clear()
        for o in tally['options']:
            self.tally.addTopLevelItem(QTreeWidgetItem([str(o['option']), o['address'], _amt(o['amount']),
                                                        f"{o['share'] * 100:.1f} %"]))
        self.tally_label.setText(_('Minted') + f": {_amt(tally['minted'])}    " + _('Cast') + f": {_amt(tally['cast'])}    "
                                 + _('Not cast') + f": {_amt(tally['not_cast'])}"
                                 + ('    ' + _('Final') if state == 'final' else ''))
        is_open = state == 'open' and not self.wallet.is_watching_only()
        self._enable(is_open)

    def do_claim(self):
        if not self.info:
            return
        try:
            to = self.claim_to.text().strip() or None
            opt = self.claim_option.value() if self.claim_cast.isChecked() else None
            tx, minted = vv.make_vote_claim_tx(self.wallet, self.vote_name, self.info, self.units, to_address=to, cast_option=opt)
        except Exception as e:
            self.show_error(str(e))
            return
        what = _('Claim {} {}').format(_amt(minted), self.vote_name)
        if opt is not None:
            what += ' ' + _('and cast them for option {} (final)').format(opt)
        self._send(tx, what, on_done=self.load)

    def do_cast(self):
        if not self.info:
            return
        try:
            amount = _parse_amount(self.cast_amount.text())
            opt = self.cast_option.currentData()
            tx = vv.make_vote_cast_tx(self.wallet, self.vote_name, self.info, opt, amount)
        except Exception as e:
            self.show_error(str(e))
            return
        self._send(tx, _('Cast {} {} for option {}. A cast vote is final.').format(_amt(amount), self.vote_name, opt),
                   on_done=self.load)

    def update(self):
        super().update()


class VaultPanel(_OpPanel):
    '''Vault assets ^NAME: the escrow state from blockchain.asset.vault.get_info, melt, top up,
    and the vote on the vault's binding proposal.'''

    placeholder = '^ACME'

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        self.state = None
        vbox = QVBoxLayout(self)
        vbox.addLayout(self._name_row(_('Vault asset') + ':'))
        vbox.addWidget(self.status)
        st_box = QGroupBox(_('Escrow'))
        self.grid = QGridLayout(st_box)
        self.fields = {}
        rows = [('circulating', _('Circulating units')), ('melted', _('Melted units')), ('fund', _('Fund')),
                ('reserve', _('Interest reserve')), ('face_value', _('Face value of one unit')),
                ('next_fund', _('Fund at the next block')), ('terms', _('Interest terms')), ('flags', _('Flags')),
                ('held', _('You hold'))]
        for i, (k, label) in enumerate(rows):
            self.grid.addWidget(QLabel(label + ':'), i // 2, (i % 2) * 2)
            v = QLabel('')
            v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.fields[k] = v
            self.grid.addWidget(v, i // 2, (i % 2) * 2 + 1)
        vbox.addWidget(st_box)

        ops = QGroupBox(_('Melt and top up'))
        ol = QGridLayout(ops)
        self.melt_qty = QLineEdit()
        self.melt_qty.setPlaceholderText(_('Units'))
        self.melt_qty.textChanged.connect(self._update_payout)
        self.melt_to = QLineEdit()
        self.melt_to.setPlaceholderText(_('Pay out to (default: a new address of this wallet)'))
        self.melt_button = QPushButton(_('Melt'))
        self.melt_button.clicked.connect(self.do_melt)
        self.payout_label = QLabel('')
        ol.addWidget(QLabel(_('Melt') + ':'), 0, 0)
        ol.addWidget(self.melt_qty, 0, 1)
        ol.addWidget(self.melt_to, 0, 2)
        ol.addWidget(self.melt_button, 0, 3)
        ol.addWidget(self.payout_label, 1, 1, 1, 3)
        self.topup_amount = QLineEdit()
        self.topup_amount.setPlaceholderText(_('Coins'))
        self.topup_button = QPushButton(_('Top up'))
        self.topup_button.clicked.connect(self.do_topup)
        ol.addWidget(QLabel(_('Top up the fund') + ':'), 2, 0)
        ol.addWidget(self.topup_amount, 2, 1)
        ol.addWidget(WWLabel(_('Raises the face value of every unit; it cannot be taken back.')), 2, 2)
        ol.addWidget(self.topup_button, 2, 3)
        vbox.addWidget(ops)

        vote_box = QGroupBox(_('Binding proposal'))
        vl = QVBoxLayout(vote_box)
        self.prop_label = WWLabel('')
        self.prop_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vl.addWidget(self.prop_label)
        brow = QHBoxLayout()
        self.vote_buttons = {}
        for choice, label in ((vv.BALLOT_YES, _('Vote yes')), (vv.BALLOT_NO, _('Vote no')), (vv.BALLOT_ABSTAIN, _('Abstain'))):
            b = QPushButton(label)
            b.clicked.connect(lambda _x, c=choice: self.do_vote(c))
            self.vote_buttons[choice] = b
            brow.addWidget(b)
        brow.addStretch(1)
        vl.addLayout(brow)
        vl.addWidget(WWLabel(_('Your weight is what your addresses held after the snapshot block. A later ballot replaces '
                               'an earlier one.')))
        vbox.addWidget(vote_box)
        vbox.addStretch(1)
        self._enable(False)

    def _enable(self, on: bool):
        for b in (self.melt_button, self.topup_button):
            b.setEnabled(on)
        for b in self.vote_buttons.values():
            b.setEnabled(False)

    def load(self):
        name = self.name_e.text().strip().upper()
        if not name or not self._server_ok():
            return
        try:
            st = self._fetch(self.window.network.get_vault_info(name))
            if not st:
                raise Exception(_('{} is not a vault the server knows').format(name))
        except Exception as e:
            self.state = None
            self._enable(False)
            self.status.setText(str(e))
            return
        self.vault_name, self.state = name, st
        self.status.setText('')
        fmt = self.window.format_amount_and_units
        f = self.fields
        f['circulating'].setText(_amt(st['circulating']))
        f['melted'].setText(_amt(st['melted']))
        f['fund'].setText(fmt(st['fund']))
        f['reserve'].setText(fmt(st['reserve']))
        f['face_value'].setText(fmt(st['face_value']))
        f['next_fund'].setText(fmt((st.get('next_block') or {}).get('fund', st['fund'])))
        t = st['terms']
        f['terms'].setText(_('none') if not (t['rate'] or t['fixed']) else
                           _('every {} blocks: rate {:+.4f} %, fixed {}').format(t['period'], t['rate'] / 1e7, fmt(t['fixed'])))
        f['flags'].setText(', '.join(k for k, v in st['flags'].items() if v) or _('none'))
        held = sum(c.value_sats(asset_aware=True) for c in self.wallet.get_spendable_coins(None) if c.asset == name)
        f['held'].setText(_amt(held))
        self._update_payout()
        can = not self.wallet.is_watching_only()
        self.melt_button.setEnabled(can and held > 0)
        self.topup_button.setEnabled(can and st['circulating'] > 0)
        prop = (st.get('proposal') or {}).get('proposal')
        for b in self.vote_buttons.values():
            b.setEnabled(False)
        if not prop:
            self.prop_label.setText(_('No binding proposal.'))
            return
        self.prop_label.setText(
            _('Proposal') + f" {prop['txid']}\n" + _('State') + f": {_(prop['state'])}    "
            + _('Snapshot block') + f": {prop['snapshot_height']}    " + _('Voting') + f": {prop['voting_starts']}-{prop['end_height']}\n"
            + _('Yes') + f": {prop['yes']}    " + _('No') + f": {prop['no']}    " + _('Abstain') + f": {prop['abstain']}    "
            + _('Eligible') + f": {prop['eligible']}    " + (_('passes') if prop['passed'] else _('does not pass (yet)'))
            + '\n' + _('Action hash') + f": {prop['action_hash']}")
        holders = vv.vault_ballot_holders(self.wallet, name, int(prop['snapshot_height']))
        voting = prop['state'] == 'voting' and can and bool(holders)
        for b in self.vote_buttons.values():
            b.setEnabled(voting)

    def _update_payout(self):
        st = self.state
        if not st:
            self.payout_label.setText('')
            return
        try:
            u = _parse_amount(self.melt_qty.text())
        except Exception:
            self.payout_label.setText(_('Payout: the units\' share of the fund at the next block'))
            return
        nxt = (st.get('next_block') or {}).get('fund', st['fund'])
        self.payout_label.setText(_('Payout') + ': ' + self.window.format_amount_and_units(
            vv.vault_face_down(u, int(nxt), int(st['circulating']))) + ' ' + _('(less the network fee)'))

    def do_melt(self):
        if not self.state:
            return
        try:
            u = _parse_amount(self.melt_qty.text())
            tx, payout = vv.make_vault_melt_tx(self.wallet, self.vault_name, u, self.state,
                                               to_address=self.melt_to.text().strip() or None)
        except Exception as e:
            self.show_error(str(e))
            return
        self._send(tx, _('Melt {} {}: the fund pays out {}.').format(_amt(u), self.vault_name,
                                                                     self.window.format_amount_and_units(payout)),
                   on_done=self.load)

    def do_topup(self):
        if not self.state:
            return
        try:
            amount = _parse_amount(self.topup_amount.text())
            tx = vv.make_vault_topup_tx(self.wallet, self.vault_name, amount)
        except Exception as e:
            self.show_error(str(e))
            return
        self._send(tx, _('Add {} to the fund of {}. This cannot be taken back.').format(
            self.window.format_amount_and_units(amount), self.vault_name), on_done=self.load)

    def do_vote(self, choice: int):
        prop = ((self.state or {}).get('proposal') or {}).get('proposal')
        if not prop:
            return
        try:
            snap = self.window.network.blockchain().get_hash(int(prop['snapshot_height']))
            tx = vv.make_vault_ballot_tx(self.wallet, self.vault_name, prop, snap, choice)
        except Exception as e:
            self.show_error(str(e))
            return
        word = {vv.BALLOT_YES: _('yes'), vv.BALLOT_NO: _('no'), vv.BALLOT_ABSTAIN: _('abstain')}[choice]
        self._send(tx, _('Vote {} on the proposal of {}.').format(word, self.vault_name), on_done=self.load)

    def update(self):
        super().update()
