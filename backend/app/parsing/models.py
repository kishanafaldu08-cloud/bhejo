from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class App(str, Enum):
    GPAY = "gpay"
    PHONEPE = "phonepe"
    PAYTM = "paytm"
    CRED = "cred"
    UNKNOWN = "unknown"


class Direction(str, Enum):
    DEBIT = "debit"    # money paid out: an expense
    CREDIT = "credit"  # money received: refund or incoming transfer


class Status(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    PENDING = "pending"
    UNKNOWN = "unknown"


class ParsedPayment(BaseModel):
    """What one screenshot tells us. Never holds the image itself."""

    app: App
    direction: Direction = Direction.DEBIT
    status: Status = Status.UNKNOWN
    amount_paise: int | None = None
    payee_name: str | None = None           # name shown on the screen (merchant or person)
    payee_legal_name: str | None = None     # bank-registered name, when shown
    payee_vpa: str | None = None            # UPI ID, often partly masked
    utr: str | None = None                  # 12-digit UPI reference, only when fully visible
    provider_ref: str | None = None         # app's own id (e.g. CRED transaction ID); not a UTR
    occurred_at: datetime | None = None
    category_hint: str | None = None        # e.g. Paytm's own label, or "Bills" for a biller
    is_refund: bool = False
    amount_confirmed: bool = False          # a second place on the screen agrees on the amount
    warnings: list[str] = Field(default_factory=list)

    @property
    def is_complete(self) -> bool:
        return self.amount_paise is not None and bool(self.payee_name) and self.occurred_at is not None
