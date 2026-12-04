from electrum.i18n import _

fullname = _('Lightning swaps (RvnLight)')
description = ' '.join([
    _("Buy coins or assets with a Lightning payment through a local rvnlight-buyerd."),
    _("The daemon finds offers, locks the purchase in an on-chain contract and sweeps it to this wallet;"),
    _("an unpaid or unfunded swap returns the payment by itself (hold invoice)."),
])
available_for = ['qt', 'cmdline']
