"""
Gmail Inbox Cleaner
Permanently deletes junk/promotional emails while protecting important ones.

Usage:
    python gmail_cleaner.py --dry-run        # preview only, no deletions
    python gmail_cleaner.py --confirm        # live delete run
    python gmail_cleaner.py --confirm --max 100   # limit to first 100 emails
"""

import argparse
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

SCOPES = [
    "https://mail.google.com/",
    "https://www.googleapis.com/auth/contacts.readonly",
]

CONTACT_EMAILS: set = set()  # populated at runtime from Google Contacts

_DIR = Path(__file__).parent
TOKEN_FILE = _DIR / "token.json"
CREDENTIALS_FILE = _DIR / "credentials.json"
LOG_FILE = _DIR / "deleted_log.txt"

WHITELIST_DOMAINS = [
    "amazonaws.com",
    "aws.amazon.com",
    "amazon.com",
    "desertfirst.com",
    "usu.edu",
    "github.com",
    "noreply.github.com",
    "porkbun.com",
    "studentaid.gov",
    "aidvantage.studentaid.gov",
    "googleone.com",
    "alpaca.markets",
    "churchofjesuschrist.org",
    "ups.com",
    "id.me",
    "instascreen.net",
    "clearcompany.com",
    "adp.com",
    "creorevops.com",
    "intuit.com",
    "alaskaair.com",
    "registermyathlete.com",
    "notifications-aktivate.com",
    "thegroundedcompany.com",
    "skithebeav.com",
    "googlemail.com",
    "byu.edu",
    "utah.gov",
]

DELETE_DOMAINS = [
    "venmo.com",
    "email.venmo.com",
    "parkcity.gov",
    "parkcity.org",
    "missionary.org",
    "mymission.com",
    "managebuilding.com",
    "costco.com",
    "proxyvote.com",
    "mail.anthropic.com",
    "strava.com",
    "reply.nsls.org",
    "tpusa.com",
    "lopezvoiceassistantsettlement.com",
    "updates.onresonant.com",
    "mail.hinge.co",
    "updates.ubisoft.com",
    "vanguard.com",
    "e-vanguard.com",
    "update.geocaching.com",
    "obsidian.md",
    "sheerid.com",
    "mail.coinbase.com",
    "huggingface.co",
    "anaconda.cloud",
    "tenantturnermail.com",
    "ebay.com",
    "nike.com",
]

DELETE_EMAILS = {
    "photos@onedrive.com",
    "quinnkunz.30@gmail.com",
    "eprodge@gmail.com",
}

KEEP_KEYWORDS = [
    "invoice",
    "receipt",
    "payment",
    "statement",
    "order",
    "confirmation",
    "refund",
    "subscription charge",
    "billing",
    "due",
    "balance",
    "transaction",
    "shipped",
    "tracking",
    "verify your",
    "verification code",
    "sign-in attempt",
    "subscription payment",
    "payment gone through",
    "payment received",
    "payment failed",
    "two-factor",
    "2fa",
    "security alert",
    "password reset",
    "reset your password",
    "rent",
    "fafsa",
    "student aid",
    "student loan",
]

DELETE_SENDER_PATTERNS = re.compile(
    r"(no.?reply|newsletter|noreply|notifications?|updates?|marketing|promo|offers?|deals?|digest|mailer|bulk|auto.?reply)@",
    re.IGNORECASE,
)

CHRIS_WILLIAMSON_PATTERN = re.compile(r"chris\s+williamson", re.IGNORECASE)
KEEP_3MM_PATTERN = re.compile(r"3\s*mm", re.IGNORECASE)

# Emails received before this date that are already read → always keep
# Value is milliseconds since epoch (Gmail internalDate format)
NOV_2024_MS = 1730419200000  # 2024-11-01 00:00:00 UTC


def authenticate():
    creds = None
    if TOKEN_FILE.exists():
        creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            try:
                creds.refresh(Request())
            except Exception:
                creds = None
        if not creds or not creds.valid:
            if not CREDENTIALS_FILE.exists():
                print(f"ERROR: {CREDENTIALS_FILE} not found.")
                print("Place credentials.json in the same folder as this script.")
                sys.exit(1)
            flow = InstalledAppFlow.from_client_secrets_file(str(CREDENTIALS_FILE), SCOPES)
            creds = flow.run_local_server(port=0)
        TOKEN_FILE.write_text(creds.to_json())
    gmail = build("gmail", "v1", credentials=creds)
    people = build("people", "v1", credentials=creds)
    return gmail, people


def load_contact_emails(people_service):
    global CONTACT_EMAILS
    emails = set()
    page_token = None
    print("Loading Google Contacts...")
    while True:
        kwargs = {
            "resourceName": "people/me",
            "pageSize": 1000,
            "personFields": "emailAddresses",
        }
        if page_token:
            kwargs["pageToken"] = page_token
        result = people_service.people().connections().list(**kwargs).execute()
        for person in result.get("connections", []):
            for addr in person.get("emailAddresses", []):
                val = addr.get("value", "").lower().strip()
                if val:
                    emails.add(val)
        page_token = result.get("nextPageToken")
        if not page_token:
            break
    CONTACT_EMAILS = emails
    print(f"  {len(CONTACT_EMAILS)} contacts loaded.")


def get_header(headers, name):
    for h in headers:
        if h["name"].lower() == name.lower():
            return h["value"]
    return ""


def sender_domain(from_header):
    match = re.search(r"@([\w.\-]+)", from_header)
    return match.group(1).lower() if match else ""


def is_whitelisted(from_header):
    domain = sender_domain(from_header)
    return any(domain == d or domain.endswith("." + d) for d in WHITELIST_DOMAINS)


def is_delete_listed(from_header):
    email_match = re.search(r"[\w.+\-]+@[\w.\-]+", from_header.lower())
    if email_match and email_match.group(0) in DELETE_EMAILS:
        return True
    domain = sender_domain(from_header)
    return any(domain == d or domain.endswith("." + d) for d in DELETE_DOMAINS)


def classify_message(msg):
    """
    Returns ("DELETE"|"KEEP"|"REVIEW", reason_string)
    KEEP always wins over DELETE.
    """
    headers = msg.get("payload", {}).get("headers", [])
    labels = msg.get("labelIds", [])
    from_header = get_header(headers, "From")
    subject = get_header(headers, "Subject")
    list_unsub = get_header(headers, "List-Unsubscribe")

    subject_lower = subject.lower()
    from_lower = from_header.lower()

    # --- Pre-November 2024 read emails: always keep ---
    internal_date = int(msg.get("internalDate", 0))
    is_read = "UNREAD" not in labels
    if internal_date < NOV_2024_MS and is_read:
        return "KEEP", "pre-Nov 2024 and already read"

    # --- Google Contacts: always keep ---
    if CONTACT_EMAILS:
        email_match = re.search(r"[\w.+\-]+@[\w.\-]+", from_header.lower())
        if email_match and email_match.group(0) in CONTACT_EMAILS:
            return "KEEP", "sender in Google Contacts"

    # --- Chris Williamson special rule ---
    if CHRIS_WILLIAMSON_PATTERN.search(from_header):
        if KEEP_3MM_PATTERN.search(subject):
            return "KEEP", "Chris Williamson - 3MM subject"
        return "DELETE", "Chris Williamson - not 3MM"

    # --- Whitelisted domains always kept ---
    if is_whitelisted(from_header):
        return "KEEP", f"whitelisted domain ({sender_domain(from_header)})"

    # --- Explicit delete-listed domains/emails ---
    if is_delete_listed(from_header):
        return "DELETE", f"delete-listed ({sender_domain(from_header)})"

    # --- Protected keywords in subject (checked before delete logic) ---
    for kw in KEEP_KEYWORDS:
        if kw in subject_lower:
            return "KEEP", f"keyword '{kw}' in subject"

    # --- Gmail Promotions / Social category labels ---
    if "CATEGORY_PROMOTIONS" in labels:
        return "DELETE", "Gmail Promotions category"
    if "CATEGORY_SOCIAL" in labels:
        return "DELETE", "Gmail Social category"

    # --- List-Unsubscribe header present ---
    if list_unsub:
        return "DELETE", "has List-Unsubscribe header"

    # --- Bulk sender pattern in From address ---
    if DELETE_SENDER_PATTERNS.search(from_lower):
        return "DELETE", f"bulk sender pattern in From"

    return "REVIEW", "no clear rule matched"


def fetch_messages(service, max_results=None):
    messages = []
    page_token = None
    fetched = 0
    print("Fetching inbox messages...")
    while True:
        kwargs = {
            "userId": "me",
            "labelIds": ["INBOX"],
            "maxResults": min(500, max_results - fetched) if max_results else 500,
        }
        if page_token:
            kwargs["pageToken"] = page_token
        result = service.users().messages().list(**kwargs).execute()
        batch = result.get("messages", [])
        messages.extend(batch)
        fetched += len(batch)
        print(f"  fetched {fetched} message IDs...", end="\r")
        page_token = result.get("nextPageToken")
        if not page_token or (max_results and fetched >= max_results):
            break
    print(f"\nTotal message IDs fetched: {fetched}")
    return messages


def get_message_metadata(service, msg_id):
    # internalDate and labelIds are always returned alongside metadata headers
    return service.users().messages().get(
        userId="me",
        id=msg_id,
        format="metadata",
        metadataHeaders=["From", "Subject", "List-Unsubscribe"],
    ).execute()


def batch_delete(service, msg_ids):
    if not msg_ids:
        return
    # Gmail batchDelete accepts up to 1000 IDs at a time
    for i in range(0, len(msg_ids), 1000):
        chunk = msg_ids[i : i + 1000]
        service.users().messages().batchDelete(
            userId="me", body={"ids": chunk}
        ).execute()


def write_log(entries, label):
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(f"\n=== {label} | {datetime.now().isoformat()} ===\n")
        for e in entries:
            f.write(f"  [{e['classification']}] From: {e['from']} | Subject: {e['subject']} | Reason: {e['reason']}\n")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Gmail Inbox Cleaner")
    parser.add_argument("--dry-run", action="store_true", help="Preview only, no deletions (default behavior)")
    parser.add_argument("--confirm", action="store_true", help="Actually delete emails")
    parser.add_argument("--max", type=int, default=None, help="Limit number of emails to process")
    args = parser.parse_args()

    dry_run = not args.confirm

    if dry_run:
        print("--- DRY RUN MODE: no emails will be deleted ---")
        print("--- Use --confirm to actually delete ---\n")

    service, people_service = authenticate()
    load_contact_emails(people_service)
    messages = fetch_messages(service, max_results=args.max)

    to_delete = []
    to_keep = []
    to_review = []

    total = len(messages)
    for i, m in enumerate(messages):
        print(f"  Classifying {i+1}/{total}...", end="\r")
        try:
            full_msg = get_message_metadata(service, m["id"])
        except HttpError as e:
            print(f"\nWarning: could not fetch message {m['id']}: {e}")
            continue

        headers = full_msg.get("payload", {}).get("headers", [])
        from_h = get_header(headers, "From")
        subject_h = get_header(headers, "Subject")
        classification, reason = classify_message(full_msg)

        entry = {
            "id": m["id"],
            "from": from_h,
            "subject": subject_h,
            "classification": classification,
            "reason": reason,
        }
        if classification == "DELETE":
            to_delete.append(entry)
        elif classification == "KEEP":
            to_keep.append(entry)
        else:
            to_review.append(entry)

    print(f"\n\nClassification complete:")
    print(f"  DELETE : {len(to_delete)}")
    print(f"  KEEP   : {len(to_keep)}")
    print(f"  REVIEW : {len(to_review)}")

    if to_delete:
        print(f"\n--- Emails marked for deletion ({len(to_delete)}) ---")
        for e in to_delete[:20]:
            print(f"  From: {e['from'][:50]:<50} | Subject: {e['subject'][:60]}")
        if len(to_delete) > 20:
            print(f"  ... and {len(to_delete) - 20} more (see {LOG_FILE})")

    if to_review:
        print(f"\n--- Emails flagged for manual review ({len(to_review)}) ---")
        for e in to_review:
            print(f"  From: {e['from'][:50]:<50} | Subject: {e['subject'][:60]}")
            print(f"    Reason: {e['reason']}")

    write_log(to_delete + to_review, "DRY RUN" if dry_run else "LIVE RUN")

    if dry_run:
        print(f"\nDry run complete. {len(to_delete)} emails would be permanently deleted.")
        print(f"Run with --confirm to execute deletions.")
    else:
        if not to_delete:
            print("\nNothing to delete.")
            return
        print(f"\nDeleting {len(to_delete)} emails permanently...")
        batch_delete(service, [e["id"] for e in to_delete])
        write_log(to_delete, "DELETED")
        print(f"Done. {len(to_delete)} emails permanently deleted. Log written to {LOG_FILE}.")


if __name__ == "__main__":
    main()
