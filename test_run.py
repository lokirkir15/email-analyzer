from email_parser import parse_email


def main():
    path = input("Podaj ścieżkę do pliku .eml albo .msg: ").strip()
    email_data = parse_email(path)

    print("\n=== Podstawowe dane ===")
    print("From: ", email_data.from_addr)
    print("To:   ", email_data.to_addrs)
    print("CC:   ", email_data.cc_addrs)
    print("Subject:", email_data.subject)
    print("Date:   ", email_data.date)

    print("\n=== Treść tekstowa (pierwsze 500 znaków) ===")
    print(email_data.text_body[:500])

    print("\n=== Liczba załączników ===")
    print(len(email_data.attachments))
    for att in email_data.attachments:
        print(f"- {att.filename} ({att.content_type}, {att.size} bajtów)")


if __name__ == "__main__":
    main()
