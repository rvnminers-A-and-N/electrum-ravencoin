"""Qt: Tools > Lightning swaps. Pick an offer, get a quote, confirm, pay the invoice, watch the swap."""
import asyncio
from decimal import Decimal, InvalidOperation
from functools import partial
from typing import TYPE_CHECKING, Dict, List, Optional

from PyQt5.QtCore import QObject, pyqtSignal, Qt
from PyQt5.QtWidgets import (QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                             QTreeWidget, QTreeWidgetItem, QVBoxLayout)

from electrum.i18n import _
from electrum.plugin import hook
from electrum.util import get_asyncio_loop

from electrum.gui.qt.qrcodewidget import QRCodeWidget
from electrum.gui.qt.util import (Buttons, CloseButton, EnterButton, WindowModalDialog, WWLabel)

from .rvnlight import (BuyerdError, RvnLightPlugin, STATE_TEXT, TERMINAL_STATES, chain_of_wallet, format_coin, toll_line)

if TYPE_CHECKING:
    from electrum.gui.qt.main_window import ElectrumWindow


class _Signals(QObject):
    done = pyqtSignal(object, object, object)  # callback, result, error


class SwapDialog(WindowModalDialog):
    """One dialog per window. Network calls run on the wallet's event loop; results come back by signal."""

    def __init__(self, window: 'ElectrumWindow', plugin: 'Plugin'):
        WindowModalDialog.__init__(self, window, _('Lightning swaps'))
        self.window, self.plugin, self.wallet = window, plugin, window.wallet
        self.sig = _Signals()
        self.sig.done.connect(self._on_done)
        self.offers: List[Dict] = []
        self.quote: Optional[Dict] = None
        self.swap: Optional[Dict] = None
        self._watch = None
        self.setMinimumWidth(640)

        vbox = QVBoxLayout(self)
        self.status = WWLabel('')
        vbox.addWidget(self.status)
        row = QHBoxLayout()
        row.addWidget(QLabel(_('Buy')))
        self.what = QComboBox()
        self.what.addItem(_('Coin and assets'), None)
        self.what.addItem(_('Coin only'), '')
        self.asset_edit = QLineEdit()
        self.asset_edit.setPlaceholderText(_('or an asset name'))
        row.addWidget(self.what)
        row.addWidget(self.asset_edit)
        self.refresh_button = QPushButton(_('Find offers'))
        self.refresh_button.clicked.connect(self.load_offers)
        row.addWidget(self.refresh_button)
        vbox.addLayout(row)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([_('Asset'), _('Rate (per bitcoin)'), _('Min'), _('Max'), _('Fee'), _('Service')])
        self.tree.setMinimumHeight(140)
        self.tree.itemSelectionChanged.connect(self._clear_quote)
        vbox.addWidget(self.tree)

        grid = QGridLayout()
        grid.addWidget(QLabel(_('Amount')), 0, 0)
        self.amount_edit = QLineEdit()
        self.amount_edit.textChanged.connect(self._clear_quote)
        grid.addWidget(self.amount_edit, 0, 1)
        self.quote_button = QPushButton(_('Quote'))
        self.quote_button.clicked.connect(self.get_quote)
        grid.addWidget(self.quote_button, 0, 2)
        self.quote_label = WWLabel('')
        grid.addWidget(self.quote_label, 1, 0, 1, 3)
        self.buy_button = QPushButton(_('Confirm and get the invoice'))
        self.buy_button.setEnabled(False)
        self.buy_button.clicked.connect(self.buy)
        grid.addWidget(self.buy_button, 2, 0, 1, 3)
        vbox.addLayout(grid)

        self.qr = QRCodeWidget()
        self.qr.setVisible(False)
        self.invoice_edit = QLineEdit()
        self.invoice_edit.setReadOnly(True)
        self.invoice_edit.setVisible(False)
        self.copy_button = QPushButton(_('Copy invoice'))
        self.copy_button.setVisible(False)
        self.copy_button.clicked.connect(lambda: self.window.do_copy(self.invoice_edit.text(), title=_('Invoice')))
        self.progress = WWLabel('')
        vbox.addWidget(self.qr, alignment=Qt.AlignHCenter)
        vbox.addWidget(self.invoice_edit)
        vbox.addWidget(self.copy_button)
        vbox.addWidget(self.progress)
        vbox.addLayout(Buttons(CloseButton(self)))
        self.load_offers()

    # ---- plumbing
    def _run(self, coro, callback):
        fut = asyncio.run_coroutine_threadsafe(coro, get_asyncio_loop())

        def done(f):
            try:
                self.sig.done.emit(callback, f.result(), None)
            except BaseException as e:
                self.sig.done.emit(callback, None, e)
        fut.add_done_callback(done)
        return fut

    def _on_done(self, callback, result, error):
        if error is not None:
            if isinstance(error, asyncio.CancelledError):
                return
            self.status.setText(_('Error') + ': ' + (error.message if isinstance(error, BuyerdError) else repr(error)))
            return
        callback(result)

    def _chain(self):
        return chain_of_wallet()

    # ---- offers and quote
    def load_offers(self):
        try:
            c = self._chain()
        except BuyerdError as e:
            self.status.setText(e.message)
            return
        asset = self.asset_edit.text().strip().upper() or self.what.currentData()
        self.status.setText(_('Asking rvnlight-buyerd at {}...').format(self.plugin.buyerd_url()))
        self._run(self.plugin.client().offers(c['chain'], c['network'], asset), self._show_offers)

    def _show_offers(self, offers):
        self.offers = offers
        self.tree.clear()
        for o in offers:
            fee = f"{o.get('fee')}{'%' if o.get('fee_type') == 'percentage' else ''}"
            it = QTreeWidgetItem([o.get('asset') or self.wallet_coin(), str(o.get('rate_per_btc')), str(o.get('min')),
                                  str(o.get('max')), fee, (o.get('swapservice') or '')[:16]])
            it.setData(0, Qt.UserRole, o['offer_id'])
            self.tree.addTopLevelItem(it)
        self.status.setText(_('{} offers. Quote right before buying: offers are replaced every few minutes.').format(len(offers)))

    def wallet_coin(self):
        return 'EVR' if self._chain()['chain'] == 'evrmore' else 'RVN'

    def selected_offer(self) -> Optional[Dict]:
        items = self.tree.selectedItems()
        if not items:
            return None
        oid = items[0].data(0, Qt.UserRole)
        return next((o for o in self.offers if o['offer_id'] == oid), None)

    def _amount(self):
        try:
            a = Decimal(self.amount_edit.text().strip())
        except InvalidOperation:
            return None
        return a if a > 0 else None

    def _clear_quote(self):
        self.quote = None
        self.buy_button.setEnabled(False)
        self.quote_label.setText('')

    def get_quote(self):
        o, a = self.selected_offer(), self._amount()
        if not o or a is None:
            self.status.setText(_('Select an offer and enter an amount'))
            return
        if not (Decimal(str(o['min'])) <= a <= Decimal(str(o['max']))):
            self.status.setText(_('The amount must be between {} and {}').format(o['min'], o['max']))
            return
        c = self._chain()
        self._run(self.plugin.client().quote(c['chain'], c['network'], o['offer_id'], float(a)), self._show_quote)

    def _show_quote(self, q):
        self.quote = q
        what = q.get('asset') or self.wallet_coin()
        toll, blocked = toll_line(q, self.wallet_coin())
        self.quote_label.setText(_('{amount} {what} for {sats} sats in total (swap service fee and sweep fee included).')
                                 .format(amount=q['amount'], what=what, sats=q['total_sats']) + ('\n' + toll if toll else ''))
        self.buy_button.setEnabled(not blocked)
        self.status.setText('')

    # ---- swap
    def buy(self):
        if not self.quote:
            return
        q = self.quote
        toll, blocked = toll_line(q, self.wallet_coin())
        if blocked:
            self.status.setText(toll)
            return
        if not self.question(_('Pay {} sats over Lightning for {} {}? The purchase goes to an address of this wallet.')
                             .format(q['total_sats'], q['amount'], q.get('asset') or self.wallet_coin())
                             + ('\n\n' + toll if toll else '')):
            return
        self.buy_button.setEnabled(False)
        self.status.setText(STATE_TEXT['taking'])
        self._run(self.plugin.buy(self.wallet, q['offer_id'], q['amount'], int(q['total_sats'])), self._show_swap)

    def _show_swap(self, rec):
        self.swap = rec
        self.status.setText('')
        if rec.get('bolt11'):
            self.qr.setData(rec['bolt11'].upper())
            self.qr.setVisible(True)
            self.invoice_edit.setText(rec['bolt11'])
            self.invoice_edit.setVisible(True)
            self.copy_button.setVisible(True)
        self._progress(rec)
        if rec.get('state') not in TERMINAL_STATES and self._watch is None:
            self._watch = self._run(self.plugin.client().wait_swap(rec['id'], on_change=self._changed), self._finished)

    def _changed(self, rec):
        # called on the event loop thread: hand over to Qt
        self.sig.done.emit(self._progress, rec, None)

    def _progress(self, rec):
        st = rec.get('state', '')
        text = STATE_TEXT.get(st, st)
        if rec.get('toll_sats'):
            text += ' ' + _('(toll {} {} to {})').format(format_coin(int(rec['toll_sats'])), self.wallet_coin(),
                                                         rec.get('toll_address') or '?')
        if rec.get('pay') == 'node' and rec.get('ln_payment'):
            text += ' ' + _('(Lightning payment: {})').format(rec['ln_payment'])
        if st == 'swept' and rec.get('sweep_txid'):
            text += f" ({rec['sweep_txid']})"
        if st == 'failed' and rec.get('error'):
            text += ': ' + rec['error']
        if st in ('funded', 'swept', 'completed') or st in TERMINAL_STATES:
            self.qr.setVisible(False)
        self.progress.setText(_('Swap {}').format(rec.get('id', '')[:8]) + ': ' + text)

    def _finished(self, rec):
        self._watch = None
        self._progress(rec)

    def closeEvent(self, event):
        if self._watch is not None:
            self._watch.cancel()
        super().closeEvent(event)


class Plugin(RvnLightPlugin):

    def __init__(self, *args):
        RvnLightPlugin.__init__(self, *args)
        self._dialogs = {}

    def requires_settings(self):
        return True

    def settings_widget(self, window):
        return EnterButton(_('Settings'), partial(self.settings_dialog, window))

    def settings_dialog(self, window):
        d = WindowModalDialog(window, _('Lightning swaps'))
        grid = QGridLayout(d)
        grid.addWidget(QLabel(_('rvnlight-buyerd URL')), 0, 0)
        url = QLineEdit(self.buyerd_url())
        grid.addWidget(url, 0, 1)
        grid.addWidget(QLabel(_('Daemon state dir (holds .cookie)')), 1, 0)
        sd = QLineEdit(self.state_dir())
        grid.addWidget(sd, 1, 1)
        grid.addWidget(WWLabel(_('Start the daemon with this wallet\'s own server as its chain backend '
                                 '("electrum": "host:port:s" in buyerd.json); it listens on localhost only.')), 2, 0, 1, 2)
        grid.addLayout(Buttons(CloseButton(d)), 3, 0, 1, 2)
        d.exec_()
        self.config.set_key('rvnlight_url', url.text().strip() or None)
        self.config.set_key('rvnlight_state_dir', sd.text().strip() or None)

    @hook
    def init_menubar_tools(self, window, tools_menu):
        tools_menu.addAction(_('&Lightning swaps'), partial(self.show_dialog, window))

    def show_dialog(self, window):
        d = SwapDialog(window, self)
        self._dialogs[id(window)] = d
        d.exec_()
        self._dialogs.pop(id(window), None)
