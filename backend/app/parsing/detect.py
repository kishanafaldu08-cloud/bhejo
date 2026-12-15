from __future__ import annotations

from .common import compact
from .models import App


def detect_app(lines: list[str]) -> App:
    text = compact(" ".join(lines))
    if "credtransactionid" in text or "fasterthanbolt" in text or (
        "checkbalance" in text and "authenticatedbynpc" in text
    ) or ("transactiondetail" in text and "biller" in text):
        return App.CRED
    if "paytm" in text or "@pty" in text or (
        "rupees" in text and "only" in text and ("paidat" in text or "receivedat" in text)
    ):
        return App.PAYTM
    if "phonepe" in text or "@ybl" in text and "transactionsuccessful" in text:
        return App.PHONEPE
    if "googlepay" in text or "gooalepav" in text or "havingissues" in text or (
        "upitransactionid" in text and "payagain" in text
    ) or ("receiver'sbankhasconfirmed" in text):
        return App.GPAY
    return App.UNKNOWN
