'''Assets > Offers: decode, take and make asset trade offers (envelope v1), the wallet's offers,
and the HTLC swap dialog (offers-spec.md, the same checks as the node).'''
import json
from decimal import Decimal
from typing import TYPE_CHECKING, Optional

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMessageBox, QPushButton, QSpinBox, QTabWidget, QTextEdit, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from electrum.i18n import _
from electrum.logging import Logger
from electrum import offers as O

from .util import MessageBoxMixin, WWLabel, ColorScheme

if TYPE_CHECKING:
    from .asset_tab import AssetTab


def _leg_text(d: Optional[dict]) -> str:
    if not d:
        return '-'
    if 'asset' in d:
        s = f"{d['quantity']} {d['asset']}"
        if d.get('kind') and d['kind'] not in ('root', 'sub'):
            s += f" ({d['kind']})"
        if d.get('coins'):
            s += f" + {d['coins']} " + _('coins')
        return s
    return f"{d['coins']} " + _('coins')


class _SideEdit(QWidget):
    '''One side of a trade: coins, or an asset and a quantity.'''

    def __init__(self, parent=None):
        QWidget.__init__(self, parent)
        h = QHBoxLayout(self)
        h.setContentsMargins(0, 0, 0, 0)
        self.kind = QComboBox()
        self.kind.addItems([_('Asset'), _('Coins')])
        self.asset = QLineEdit()
        self.asset.setPlaceholderText(_('Asset name'))
        self.amount = QLineEdit()
        self.amount.setPlaceholderText(_('Quantity'))
        self.kind.currentIndexChanged.connect(lambda i: self.asset.setEnabled(i == 0))
        h.addWidget(self.kind)
        h.addWidget(self.asset, 2)
        h.addWidget(self.amount, 1)

    def leg(self) -> dict:
        q = self.amount.text().strip()
        Decimal(q)
        if self.kind.currentIndex() == 0:
            name = self.asset.text().strip()
            if not name:
                raise ValueError(_('Enter an asset name'))
            return {'asset': name, 'quantity': q}
        return {'coins': q}


class _Async:
    def _fetch(self, coro, timeout=60):
        return self.window.network.run_from_another_thread(coro, timeout=timeout)

    def _password(self):
        if self.wallet.has_keystore_encryption():
            pw = self.window.password_dialog(parent=self)
            if pw is None:
                raise UserCancelled()
            return pw
        return None


class UserCancelled(Exception):
    pass


class OffersPanel(QWidget, MessageBoxMixin, Logger, _Async):

    def __init__(self, parent: 'AssetTab'):
        QWidget.__init__(self, parent)
        Logger.__init__(self)
        self.parent = parent
        self.window = parent.window
        self.wallet = parent.wallet
        self.decoded = None
        vbox = QVBoxLayout(self)

        take = QGroupBox(_('Check or take an offer'))
        tl = QVBoxLayout(take)
        self.offer_in = QTextEdit()
        self.offer_in.setAcceptRichText(False)
        self.offer_in.setPlaceholderText(_('Paste an offer (cHNidP8...) or a signed partial order in hex'))
        self.offer_in.setMaximumHeight(70)
        tl.addWidget(self.offer_in)
        hb = QHBoxLayout()
        self.decode_b = QPushButton(_('Check'))
        self.decode_b.clicked.connect(self.decode)
        self.load_b = QPushButton(_('Load file...'))
        self.load_b.clicked.connect(self.load_file)
        self.take_b = QPushButton(_('Take'))
        self.take_b.setEnabled(False)
        self.take_b.clicked.connect(self.take)
        hb.addWidget(self.decode_b)
        hb.addWidget(self.load_b)
        hb.addStretch(1)
        hb.addWidget(self.take_b)
        tl.addLayout(hb)
        self.terms = WWLabel('')
        self.terms.setTextInteractionFlags(Qt.TextSelectableByMouse)
        tl.addWidget(self.terms)
        vbox.addWidget(take)

        make = QGroupBox(_('Make an offer'))
        g = QGridLayout(make)
        self.give = _SideEdit()
        self.want = _SideEdit()
        self.want.kind.setCurrentIndex(1)
        self.expiry = QSpinBox()
        self.expiry.setRange(0, 1_000_000)
        self.expiry.setValue(O.DEFAULT_EXPIRY_BLOCKS)
        self.expiry.setSuffix(' ' + _('blocks'))
        self.expiry.setSpecialValueText(_('no expiry'))
        self.parts = QSpinBox()
        self.parts.setRange(1, O.MAX_RUNGS)
        self.create_b = QPushButton(_('Create offer'))
        self.create_b.clicked.connect(self.create)
        g.addWidget(QLabel(_('You give') + ':'), 0, 0)
        g.addWidget(self.give, 0, 1, 1, 3)
        g.addWidget(QLabel(_('You want') + ':'), 1, 0)
        g.addWidget(self.want, 1, 1, 1, 3)
        g.addWidget(QLabel(_('Expires in') + ':'), 2, 0)
        g.addWidget(self.expiry, 2, 1)
        g.addWidget(QLabel(_('Parts (ladder)') + ':'), 2, 2)
        g.addWidget(self.parts, 2, 3)
        self.offer_out = QTextEdit()
        self.offer_out.setReadOnly(True)
        self.offer_out.setMaximumHeight(60)
        self.offer_out.setPlaceholderText(_('The offer text appears here: share it as text or as a .offer file'))
        g.addWidget(self.offer_out, 3, 0, 1, 4)
        hb = QHBoxLayout()
        self.copy_b = QPushButton(_('Copy'))
        self.copy_b.clicked.connect(lambda: QApplication.clipboard().setText(self.offer_out.toPlainText()))
        self.save_b = QPushButton(_('Save...'))
        self.save_b.clicked.connect(self.save_file)
        hb.addWidget(WWLabel(_('Signing is free; a setup transaction is sent when no output holds exactly the amount. '
                               'The offered output is frozen until the offer is taken or cancelled.')), 1)
        hb.addWidget(self.copy_b)
        hb.addWidget(self.save_b)
        hb.addWidget(self.create_b)
        g.addLayout(hb, 4, 0, 1, 4)
        vbox.addWidget(make)

        mine = QGroupBox(_('Your offers'))
        ml = QVBoxLayout(mine)
        self.list = QTreeWidget()
        self.list.setHeaderLabels([_('Outpoint'), _('State'), _('You give'), _('You want'), _('Expires at')])
        self.list.setRootIsDecorated(False)
        self.list.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.list.setMinimumHeight(90)
        ml.addWidget(self.list)
        hb = QHBoxLayout()
        self.closed_cb = QCheckBox(_('Show taken and cancelled'))
        self.closed_cb.stateChanged.connect(lambda _x: self.refresh())
        self.refresh_b = QPushButton(_('Refresh'))
        self.refresh_b.clicked.connect(self.refresh)
        self.cancel_b = QPushButton(_('Cancel selected'))
        self.cancel_b.clicked.connect(self.cancel_selected)
        self.cancel_exp_b = QPushButton(_('Cancel expired'))
        self.cancel_exp_b.clicked.connect(lambda: self._cancel('expired'))
        self.htlc_b = QPushButton(_('HTLC swap...'))
        self.htlc_b.clicked.connect(self.open_htlc)
        hb.addWidget(self.closed_cb)
        hb.addStretch(1)
        hb.addWidget(self.htlc_b)
        hb.addWidget(self.refresh_b)
        hb.addWidget(self.cancel_exp_b)
        hb.addWidget(self.cancel_b)
        ml.addLayout(hb)
        vbox.addWidget(mine, 1)

    # ---- take
    def decode(self):
        text = self.offer_in.toPlainText().strip()
        self.take_b.setEnabled(False)
        self.decoded = None
        if not text:
            return
        try:
            d = self._fetch(O.decode_offer(self.window.network, text, wallet=self.wallet)).to_dict()
        except Exception as e:
            self.terms.setText('<b>' + _('Not an offer') + ':</b> ' + str(e))
            return
        self.decoded = d
        lines = [f"<b>{_('Kind')}:</b> {d['kind'] or '-'} &nbsp; <b>{_('State')}:</b> {d['state']}"
                 + (f" &nbsp; <b>{_('Legacy order')}</b>" if d['legacy'] else ''),
                 f"<b>{_('You give')}:</b> {_leg_text(d['taker_gives'])} &nbsp; "
                 f"<b>{_('You receive')}:</b> {_leg_text(d['taker_receives'])}"
                 + (f" &nbsp; <b>{_('Price')}:</b> {d['price']} " + _('coins per unit') if d.get('price') else '')]
        if d.get('expiry_height'):
            lines.append(f"<b>{_('Expires at block')}:</b> {d['expiry_height']} ({d.get('blocks_left', 0)} {_('blocks left')})")
        elif not d['legacy']:
            lines.append(_('No expiry: the maker can end it only by spending the input'))
        lines.append(f"<b>{_('Confirmations of the offered input')}:</b> {d['confirmations']}")
        for e in d['errors']:
            lines.append(f"<span style='color:{ColorScheme.RED.as_color().name()}'>{_('Error')}: {e}</span>")
        for wn in d['warnings']:
            lines.append(f"{_('Warning')}: {wn}")
        self.terms.setText('<br>'.join(lines))
        self.take_b.setEnabled(d['valid'] and d['state'] == 'open' and not d['mine'])

    def take(self):
        d = self.decoded
        if not d:
            return
        text = self.offer_in.toPlainText().strip()
        try:
            prev = self._fetch(O.take_offer(self.wallet, self.window.network, text, dry_run=True))
        except Exception as e:
            self.show_error(str(e))
            return
        msg = (_('Take this offer?') + '\n\n' + _('You give') + ': ' + _leg_text(prev['you_give']) + '\n'
               + _('You receive') + ': ' + _leg_text(prev['you_receive']) + '\n' + _('Network fee') + ': '
               + prev['fee'] + ' ' + _('coins') + '\n' + _('Received at') + ': ' + prev['address'])
        if prev['warnings']:
            msg += '\n\n' + '\n'.join(prev['warnings'])
        if not self.question(msg):
            return
        try:
            res = self._fetch(O.take_offer(self.wallet, self.window.network, text, password=self._password(),
                                           address=prev['address']))
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        self.show_message(_('Offer taken') + f": {res['txid']}")
        self.decode()

    def load_file(self):
        fn, _f = QFileDialog.getOpenFileName(self, _('Load offer'), '', _('Offers') + ' (*.offer *.txt);;' + _('All files') + ' (*)')
        if fn:
            with open(fn, 'r') as f:
                self.offer_in.setPlainText(f.read().strip())
            self.decode()

    # ---- make
    def create(self):
        try:
            give, want = self.give.leg(), self.want.leg()
        except Exception as e:
            self.show_error(_('Check the amounts') + f': {e}')
            return
        exp = self.expiry.value()
        parts = self.parts.value()
        summary = (_('Offer') + f' {_leg_text(dict(give))} ' + _('for') + f' {_leg_text(dict(want))}'
                   + (f', {parts} ' + _('parts') if parts > 1 else '')
                   + ('\n' + _('Expires in {} blocks').format(exp) if exp else '\n' + _('No expiry')))
        if not self.question(summary + '\n\n' + _('Create it?')):
            return
        try:
            res = self._fetch(O.create_offer(self.wallet, self.window.network, O.leg_from_dict(give), O.leg_from_dict(want),
                                             password=self._password(), expiry_blocks=exp, parts=parts), timeout=120)
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        self.offer_out.setPlainText('\n'.join(res['offers']))
        if res.get('warnings'):
            self.show_warning('\n'.join(res['warnings']))
        self.refresh()

    def save_file(self):
        text = self.offer_out.toPlainText().strip()
        if not text:
            return
        fn, _f = QFileDialog.getSaveFileName(self, _('Save offer'), 'offer.offer', _('Offers') + ' (*.offer)')
        if fn:
            with open(fn, 'w') as f:
                f.write(text + '\n')

    # ---- the wallet's offers
    def refresh(self):
        self.list.clear()
        try:
            rows = self._fetch(O.offer_states(self.wallet, self.window.network, include_closed=self.closed_cb.isChecked()))
        except Exception as e:
            self.logger.info(f'offers: {e!r}')
            return
        for r in rows:
            it = QTreeWidgetItem([r['outpoint'], r['state'], _leg_text(r.get('give')), _leg_text(r.get('want')),
                                  str(r.get('expiry_height') or '-')])
            it.setData(0, Qt.UserRole, r['outpoint'])
            self.list.addTopLevelItem(it)

    def cancel_selected(self):
        it = self.list.currentItem()
        if it is None:
            return
        self._cancel(it.data(0, Qt.UserRole))

    def _cancel(self, what):
        if not self.question(_('Spend the offered output back to this wallet? Whoever holds the offer can no longer take it.')):
            return
        try:
            res = self._fetch(O.cancel_offer(self.wallet, self.window.network, what, password=self._password()))
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        if res.get('txid'):
            self.show_message(_('Cancelled') + f": {', '.join(res['cancelled'])}\n{res['txid']}")
        self.refresh()

    def open_htlc(self):
        HTLCDialog(self.window, self.wallet, parent=self).show()


class HTLCDialog(QDialog, MessageBoxMixin, _Async):
    '''Lock coins or an asset in an HTLC (evrlight or sisyphus), and claim, refund or watch one.'''

    def __init__(self, window, wallet, parent=None):
        QDialog.__init__(self, parent)
        self.window = window
        self.wallet = wallet
        self.setWindowTitle(_('HTLC swap'))
        self.setMinimumWidth(760)
        vbox = QVBoxLayout(self)
        tabs = QTabWidget()
        vbox.addWidget(tabs)

        lock = QWidget()
        g = QGridLayout(lock)
        self.recipient = QLineEdit()
        self.recipient.setPlaceholderText(_('The other side\'s public key (66 hex)'))
        self.hash_e = QLineEdit()
        self.hash_e.setPlaceholderText(_('Empty: a new secret (you start the swap); else the hash of the other side\'s contract'))
        self.blocks = QSpinBox()
        self.blocks.setRange(1, 100_000)
        self.blocks.setValue(O.HTLC_DEFAULT_BLOCKS)
        self.blocks.setSuffix(' ' + _('blocks'))
        self.template = QComboBox()
        self.template.addItems(list(O.HTLC_TEMPLATES))
        self.fund_asset = QLineEdit()
        self.fund_asset.setPlaceholderText(_('Asset (optional)'))
        self.fund_qty = QLineEdit()
        self.fund_qty.setPlaceholderText(_('Quantity'))
        self.fund_coins = QLineEdit()
        self.fund_coins.setPlaceholderText(_('Coins'))
        g.addWidget(QLabel(_('Recipient key') + ':'), 0, 0)
        g.addWidget(self.recipient, 0, 1, 1, 3)
        g.addWidget(QLabel(_('Hash') + ':'), 1, 0)
        g.addWidget(self.hash_e, 1, 1, 1, 3)
        g.addWidget(QLabel(_('Refund after') + ':'), 2, 0)
        g.addWidget(self.blocks, 2, 1)
        g.addWidget(QLabel(_('Template') + ':'), 2, 2)
        g.addWidget(self.template, 2, 3)
        g.addWidget(QLabel(_('Lock') + ':'), 3, 0)
        g.addWidget(self.fund_asset, 3, 1)
        g.addWidget(self.fund_qty, 3, 2)
        g.addWidget(self.fund_coins, 3, 3)
        g.addWidget(WWLabel(_('The side that makes the secret locks with the longer timeout (default 2880 blocks); the '
                              'other side with about half of it, using the same hash. An asset lock can bundle coins for '
                              'the claim\'s fee.')), 4, 0, 1, 4)
        self.lock_b = QPushButton(_('Create and fund'))
        self.lock_b.clicked.connect(self.create)
        g.addWidget(self.lock_b, 5, 3)
        self.lock_result = QTextEdit()
        self.lock_result.setReadOnly(True)
        g.addWidget(self.lock_result, 6, 0, 1, 4)
        self.backup_cb = QCheckBox(_('I have saved the secret (needed until the claim confirms)'))
        self.backup_cb.setVisible(False)
        g.addWidget(self.backup_cb, 7, 0, 1, 4)
        tabs.addTab(lock, _('Lock'))

        man = QWidget()
        m = QGridLayout(man)
        self.stored = QComboBox()
        self.stored.currentIndexChanged.connect(self._pick_stored)
        self.contract = QLineEdit()
        self.contract.setPlaceholderText(_('Contract script (hex), an HTLC address of this wallet, or a claim/refund txid'))
        self.funding = QLineEdit()
        self.funding.setPlaceholderText(_('Funding txid (optional)'))
        self.secret_e = QLineEdit()
        self.secret_e.setPlaceholderText(_('Secret (optional: else from the wallet or from the other side\'s claim)'))
        self.decode_b = QPushButton(_('Check'))
        self.decode_b.clicked.connect(self.decode)
        self.claim_b = QPushButton(_('Claim'))
        self.claim_b.clicked.connect(self.claim)
        self.refund_b = QPushButton(_('Refund'))
        self.refund_b.clicked.connect(self.refund)
        self.watch_cb = QCheckBox(_('Watch (every 10 s)'))
        self.watch_cb.stateChanged.connect(self._watch)
        m.addWidget(QLabel(_('Stored') + ':'), 0, 0)
        m.addWidget(self.stored, 0, 1, 1, 3)
        m.addWidget(QLabel(_('Contract') + ':'), 1, 0)
        m.addWidget(self.contract, 1, 1, 1, 3)
        m.addWidget(QLabel(_('Funding') + ':'), 2, 0)
        m.addWidget(self.funding, 2, 1, 1, 3)
        m.addWidget(QLabel(_('Secret') + ':'), 3, 0)
        m.addWidget(self.secret_e, 3, 1, 1, 3)
        hb = QHBoxLayout()
        hb.addWidget(self.watch_cb)
        hb.addStretch(1)
        hb.addWidget(self.decode_b)
        hb.addWidget(self.refund_b)
        hb.addWidget(self.claim_b)
        m.addLayout(hb, 4, 0, 1, 4)
        self.details = WWLabel('')
        self.details.setTextInteractionFlags(Qt.TextSelectableByMouse)
        m.addWidget(self.details, 5, 0, 1, 4)
        m.setRowStretch(6, 1)
        tabs.addTab(man, _('Claim, refund, watch'))
        self.tabs = tabs
        self.timer = QTimer(self)
        self.timer.setInterval(10_000)
        self.timer.timeout.connect(self.decode)
        self._fill_stored()

    def _fill_stored(self):
        self.stored.blockSignals(True)
        self.stored.clear()
        self.stored.addItem('-', None)
        for r in O.list_htlcs(self.wallet):
            self.stored.addItem(f"{r['address']}  {r.get('role', '')}  {r['template']}  lock {r['locktime']}", r['script'])
        self.stored.blockSignals(False)

    def _pick_stored(self, i):
        s = self.stored.itemData(i)
        if s:
            self.contract.setText(s)
            self.decode()

    def create(self):
        fund = {}
        try:
            if self.fund_asset.text().strip():
                fund['asset'] = self.fund_asset.text().strip()
                fund['quantity'] = str(Decimal(self.fund_qty.text().strip()))
            if self.fund_coins.text().strip():
                fund['coins'] = str(Decimal(self.fund_coins.text().strip()))
        except Exception:
            self.show_error(_('Check the amounts'))
            return
        if not fund:
            self.show_error(_('Lock coins, an asset, or both'))
            return
        what = (f"{fund.get('quantity', '')} {fund.get('asset', '')} " if fund.get('asset') else '') + \
               (f"{fund['coins']} " + _('coins') if fund.get('coins') else '')
        if not self.question(_('Lock {} in an HTLC for that key, refundable after {} blocks?').format(what.strip(), self.blocks.value())):
            return
        try:
            res = self._fetch(O.create_htlc(self.wallet, self.window.network, recipient_pubkey=self.recipient.text().strip(),
                                            hash_hex=self.hash_e.text().strip() or None, blocks=self.blocks.value(),
                                            template=self.template.currentText(), fund=fund, password=self._password()),
                              timeout=120)
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        text = (f"{_('Address')}: {res['address']}\n{_('Hash')}: {res['hash']}\n{_('Locktime')}: {res['locktime']} "
                f"({res['locktime_type']})\n{_('Funding')}: {res.get('txid')}\n{_('Script')}: {res['script']}")
        if res.get('secret'):
            text += f"\n\n{_('SECRET (keep it until your claim confirms; it is also stored in this wallet)')}:\n{res['secret']}"
            self.backup_cb.setVisible(True)
            self.backup_cb.setChecked(False)
        self.lock_result.setPlainText(text)
        self._fill_stored()

    def reject(self):
        if self.backup_cb.isVisible() and not self.backup_cb.isChecked():
            self.show_warning(_('Confirm that you saved the secret first.'))
            return
        self.timer.stop()
        super().reject()

    def _watch(self, state):
        if state:
            self.timer.start()
            self.decode()
        else:
            self.timer.stop()

    def decode(self):
        c = self.contract.text().strip()
        if not c:
            return
        try:
            d = self._fetch(O.decode_htlc(self.wallet, self.window.network, c, self.funding.text().strip() or None))
        except Exception as e:
            self.details.setText(_('Error') + f': {e}')
            return
        outs = ', '.join((f"{o['quantity']} {o['asset']}" if o.get('asset') else f"{o['coins']} " + _('coins'))
                         + f" ({o['confirmations']} {_('conf.')})" for o in d['outputs']) or _('none')
        lines = [f"<b>{_('State')}:</b> {d['state']} &nbsp; <b>{_('Template')}:</b> {d['template']} &nbsp; "
                 f"<b>{_('Address')}:</b> {d['address']}",
                 f"<b>{_('Locked')}:</b> {outs}",
                 f"<b>{_('Recipient')}:</b> {d['recipient_address']}{' (' + _('this wallet') + ')' if d['mine']['recipient'] else ''}"
                 f" &nbsp; <b>{_('Refund')}:</b> {d['refund_address']}{' (' + _('this wallet') + ')' if d['mine']['refund'] else ''}",
                 f"<b>{_('Locktime')}:</b> {d['locktime']} ({d['locktime_type']})"
                 + (f" &nbsp; {_('refund opens in')} {d['refund_opens_in']} {_('blocks')}" if 'refund_opens_in' in d else ''),
                 f"<b>{_('Hash')}:</b> {d['hash']}"]
        if d.get('secret'):
            lines.append(f"<b>{_('Secret')}:</b> {d['secret']}")
            if not self.secret_e.text().strip():
                self.secret_e.setText(d['secret'])
        if d.get('claim_txid'):
            lines.append(f"<b>{_('Claimed in')}:</b> {d['claim_txid']}")
        if d.get('refund_txid'):
            lines.append(f"<b>{_('Refunded in')}:</b> {d['refund_txid']}")
        self.details.setText('<br>'.join(lines))
        self.claim_b.setEnabled(d['mine']['recipient'] and bool(d['outputs']))
        self.refund_b.setEnabled(d['mine']['refund'] and bool(d['outputs']) and d.get('refund_opens_in', 0) == 0)

    def claim(self):
        try:
            res = self._fetch(O.claim_htlc(self.wallet, self.window.network, self.contract.text().strip(),
                                           self.secret_e.text().strip() or None, password=self._password()), timeout=120)
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        self.show_message(_('Claimed') + f": {res['txid']}")
        self.decode()

    def refund(self):
        try:
            res = self._fetch(O.refund_htlc(self.wallet, self.window.network, self.contract.text().strip(),
                                            password=self._password()), timeout=120)
        except UserCancelled:
            return
        except Exception as e:
            self.show_error(str(e))
            return
        self.show_message(_('Refunded') + f": {res['txid']}")
        self.decode()
