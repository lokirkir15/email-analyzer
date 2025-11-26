from dataclasses import dataclass, field
from typing import List, Optional, Dict


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int  # w bajtach


@dataclass
class EmailMessageData:
    from_addr: str
    to_addrs: List[str]
    cc_addrs: List[str]
    subject: str
    date: Optional[str]

    text_body: str
    html_body: str

    attachments: List[Attachment] = field(default_factory=list)

    # wszystkie nagłówki w postaci słownika: nazwa -> wartość
    # nazwy nagłówków będziemy trzymać w lowercase, np. "from", "reply-to", "authentication-results"
    headers: Dict[str, str] = field(default_factory=dict)
