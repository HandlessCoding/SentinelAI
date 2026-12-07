"""Fixed fixture identities; names alone never authorize scanning."""

from hashlib import sha256
from typing import Literal

Symbol = Literal["GetTickCount", "GetCurrentProcessId"]
TRACKED_SYMBOLS: tuple[Symbol, ...] = ("GetTickCount", "GetCurrentProcessId")
APPROVED_FIXTURES = {
    "9fabaf0ff153d099108cd7eb7ef206289c01d34ea72dfa6c5db412c705cee76f": "clock.pe.bin",
    "995371ac626ba410650fd2ed97a91cdc10d62c5024e53cf2f741db63520d508c": "process.pe.bin",
    "1b9d4e34419365460021855d4e078711d449097aec380f72cfe639935dd4b118": "constant.pe.bin",
}
UNKNOWN_FIXTURE = "Only the three supplied fixtures are accepted."


def approved_fixture(data: bytes | bytearray) -> str | None:
    return APPROVED_FIXTURES.get(sha256(data).hexdigest())
