from __future__ import annotations

from pathlib import Path
from typing import Union, List
from email import policy
from email.parser import BytesParser

import extract_msg  # biblioteka do .msg

from email_model import EmailMessageData, Attachment


PathLike = Union[str, Path]


def parse_email(path: PathLike) -> EmailMessageData:
    """
    Główna funkcja – podajesz ścieżkę do pliku .eml albo .msg,
    dostajesz ujednolicony obiekt EmailMessageData.
    """
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Plik nie istnieje: {path}")

    suffix = path.suffix.lower()

    if suffix == ".eml":
        return _parse_eml(path)
    elif suffix == ".msg":
        return _parse_msg(path)
    else:
        raise ValueError(f"Nieobsługiwane rozszerzenie pliku: {suffix}")


def _parse_eml(path: Path) -> EmailMessageData:
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_addr = msg.get("From", "")
    to_addrs = _split_addresses(msg.get_all("To", []))
    cc_addrs = _split_addresses(msg.get_all("Cc", []))
    subject = msg.get("Subject", "")
    date = msg.get("Date")

    # zbieramy nagłówki do słownika: nazwa w lowercase -> wartość
    headers = {}
    for key, value in msg.items():
        headers[key.lower()] = value

    text_body = ""
    html_body = ""
    attachments: List[Attachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = part.get_content_disposition()
            content_type = part.get_content_type()

            # Załączniki
            if content_disposition == "attachment":
                filename = part.get_filename() or "unknown"
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    Attachment(
                        filename=filename,
                        content_type=content_type,
                        size=len(payload),
                    )
                )
            # Treść
            elif content_type == "text/plain":
                payload = part.get_payload(decode=True) or b""
                text_body += payload.decode(
                    part.get_content_charset() or "utf-8",
                    errors="replace",
                )
            elif content_type == "text/html":
                payload = part.get_payload(decode=True) or b""
                html_body += payload.decode(
                    part.get_content_charset() or "utf-8",
                    errors="replace",
                )
    else:
        # mail jednoczęściowy
        content_type = msg.get_content_type()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")

        if content_type == "text/html":
            html_body = text
        else:
            text_body = text

    return EmailMessageData(
        from_addr=from_addr,
        to_addrs=to_addrs,
        cc_addrs=cc_addrs,
        subject=subject,
        date=date,
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
        headers=headers,
    )


def _parse_msg(path: Path) -> EmailMessageData:
    msg = extract_msg.Message(path)

    from_addr = msg.sender or ""
    to_addrs = _split_addresses([msg.to] if msg.to else [])
    cc_addrs = _split_addresses([msg.cc] if msg.cc else [])
    subject = msg.subject or ""
    date = msg.date or None

    text_body = msg.body or ""
    html_body = msg.htmlBody or ""

    attachments: List[Attachment] = []
    for att in msg.attachments:
        filename = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or "unknown"
        data = att.data
        size = len(data) if data is not None else 0

        attachments.append(
            Attachment(
                filename=filename,
                content_type="application/octet-stream",  # na razie prosto
                size=size,
            )
        )

    # Biblioteka extract_msg nie daje pełnego dostępu do wszystkich nagłówków SMTP,
    # więc budujemy podstawowy słownik nagłówków z tego co mamy.
    headers = {
        "from": from_addr,
        "to": msg.to or "",
        "cc": msg.cc or "",
        "subject": subject,
        "date": date or "",
    }

    return EmailMessageData(
        from_addr=from_addr,
        to_addrs=to_addrs,
        cc_addrs=cc_addrs,
        subject=subject,
        date=date,
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
        headers=headers,
    )


def _split_addresses(values: List[str]) -> List[str]:
    """
    Bardzo proste rozbijanie adresów – później możemy to zastąpić czymś dokładniejszym.
    Na razie chodzi o to, żeby mieć listę e-maili w postaci stringów.
    """
    result: List[str] = []
    for value in values:
        if not value:
            continue
        # Rozdzielamy po przecinku i średniku
        parts = [p.strip() for p in value.replace(";", ",").split(",")]
        for p in parts:
            if p:
                result.append(p)
    return result
