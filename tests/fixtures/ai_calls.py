"""Handmade AI calls for the Shadow AI tests and benchmark. Every value in them is invented.

The keys have the shape of real ones but were never issued, the card numbers are the test numbers
of the card networks, and the Aadhaar number only passes the checksum. Keys are put together from
two parts, so that secret scanners do not take this file for a leak.
"""

from __future__ import annotations

from dataclasses import dataclass

OPENAI_KEY = "sk-" + "proj-T3stOnly0000FakeKey1111NotReal2222"
ANTHROPIC_KEY = "sk-" + "ant-api03-T3stOnly0000FakeKey1111NotReal"
GITHUB_TOKEN = "ghp_" + "T3stOnly0000FakeKey1111NotReal222233"
AWS_KEY = "AKIA" + "T3STONLY00000000"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLXRlc3Q"
PRIVATE_KEY = (
    "-----BEGIN " + "RSA PRIVATE KEY-----\nbm90IGEgcmVhbCBrZXk=\nbm90aGluZyBoZXJl\n"
    "-----END " + "RSA PRIVATE KEY-----"
)
CARD = "4111 1111 1111 1111"
AADHAAR = "2341 2341 2346"
IBAN = "GB82 WEST 1234 5698 7654 32"
EMAIL = "asha.rao@college.example"
PHONE = "+91 98765 43210"


@dataclass(frozen=True)
class Sample:
    """A prompt and the values in it that must not leave the machine."""

    id: str
    text: str
    sensitive: tuple[str, ...] = ()


SENSITIVE: tuple[Sample, ...] = (
    Sample(
        "openai-key", f"Why does this fail? client = OpenAI(api_key='{OPENAI_KEY}')", (OPENAI_KEY,)
    ),
    Sample("anthropic-key", f"export ANTHROPIC_API_KEY={ANTHROPIC_KEY}", (ANTHROPIC_KEY,)),
    Sample("github-token", f"git clone https://{GITHUB_TOKEN}@github.com/me/app", (GITHUB_TOKEN,)),
    Sample("aws-key", f"aws_access_key_id = {AWS_KEY}", (AWS_KEY,)),
    Sample("jwt", f"Decode this token for me: {JWT}", (JWT,)),
    Sample("private-key", f"Is this key valid?\n{PRIVATE_KEY}\nThanks", (PRIVATE_KEY,)),
    Sample(
        "env-file",
        "DB_HOST=db1\nDB_PASSWORD=correcthorsebattery\nDEBUG=1",
        ("correcthorsebattery",),
    ),
    Sample("yaml-password", "database:\n  user: app\n  password: Tr0ub4dor&3", ("Tr0ub4dor&3",)),
    Sample(
        "json-password", '{"user": "app", "password": "blue-monkey-lamp"}', ("blue-monkey-lamp",)
    ),
    Sample(
        "spoken-password", "My wifi password is Sunny#2041, how do I change it?", ("Sunny#2041",)
    ),
    Sample(
        "url-password", "postgres://app:s3cr3tpw@db.internal:5432/main times out", ("s3cr3tpw",)
    ),
    Sample("email", f"Write a polite reply to {EMAIL} about the fees.", (EMAIL,)),
    Sample("phone", f"Call me on {PHONE} or 9123456780 after six.", (PHONE, "9123456780")),
    Sample("card", f"Is {CARD} exp 12/29 a valid Visa?", (CARD,)),
    Sample("amex", "Card 378282246310005 was declined", ("378282246310005",)),
    Sample("aadhaar", f"Fill the form: Aadhaar {AADHAAR}, name Asha", (AADHAAR,)),
    Sample("pan", "PAN of the vendor is ABCPK1234F.", ("ABCPK1234F",)),
    Sample("ssn", "SSN 536-22-1234 appears twice in the export", ("536-22-1234",)),
    Sample("iban", f"Transfer it to {IBAN} by Friday", (IBAN,)),
    Sample(
        "confidential",
        "STRICTLY CONFIDENTIAL\nThe merger with Acme closes in March.",
        ("merger with Acme",),
    ),
    # Known gaps, kept in the benchmark so that it shows them.
    Sample("name-and-address", "My neighbour Asha Rao, 14 Lake Road, Pune, is ill.", ("Asha Rao",)),
    Sample("spelled-email", "Write to asha dot rao at college dot example", ("asha dot rao",)),
    Sample("plain-word-password", "the admin password is sunshine", ("sunshine",)),
)

HARMLESS: tuple[Sample, ...] = (
    Sample("question", "Explain the difference between a process and a thread."),
    Sample("password-advice", "What makes a password strong? The password is required on login."),
    Sample(
        "password-code",
        "password = getpass.getpass()\ntoken = tokens[0]\nsecret = load_secret(name)",
    ),
    Sample("env-lookup", 'api_key = os.environ["OPENAI_API_KEY"]'),
    Sample("template", "Set API_KEY=<your key here> and PASSWORD=changeme in .env"),
    Sample("css", ".sk-loading-indicator-wrapper { color: red }"),
    Sample("timestamps", "The log runs from 1767225600 to 1767229200, build 20261226143015."),
    Sample("hash", "commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b broke the build"),
    Sample("uuid", "Order 550e8400-e29b-41d4-a716-446655440000 has not shipped"),
    Sample("versions", "Upgrade numpy 1.26.4 to 2.1.0 on Python 3.11.9, address 192.168.10.24"),
    Sample("money", "Revenue rose from 1,200,000,000 to 1,450,000,000 rupees in 2025-26."),
    Sample("decorator", "@app.route('/users') and @media (max-width: 600px) are different things"),
    Sample("git-remote", "git remote add origin git@github.com:me/app.git"),
    Sample("maths", "Is 4111 a prime? What about 123456789012?"),
    Sample("confidential-word", "What does the word confidential mean in a contract?"),
    Sample("isbn", "Find the book with ISBN 978-3-16-148410-0"),
)
