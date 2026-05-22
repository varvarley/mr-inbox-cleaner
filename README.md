# Gmail Inbox Cleaner

A Python script that automatically clears junk and promotional emails from your Gmail Primary inbox while protecting anything important.

## What it does

Classifies every email in your inbox as **DELETE**, **KEEP**, or **REVIEW** using a layered ruleset, then permanently deletes the junk in a single batch. Nothing is moved to Trash — deletions are permanent.

### Classification priority (top wins)

| Priority | Rule | Result |
|---|---|---|
| 1 | Email is from before Nov 2024 and already read | KEEP |
| 2 | Sender is in your Google Contacts | KEEP |
| 3 | Sender domain is in the whitelist | KEEP |
| 4 | Sender domain/address is in the delete list | DELETE |
| 5 | Subject contains a financial/security keyword | KEEP |
| 6 | Gmail categorizes it as Promotions or Social | DELETE |
| 7 | Email has a `List-Unsubscribe` header | DELETE |
| 8 | Sender matches a bulk-sender pattern | DELETE |
| 9 | No rule matched | REVIEW |

REVIEW emails are never deleted — they're printed for manual inspection.

---

## Setup

### 1. Install dependencies

```bash
pip install google-auth-oauthlib google-auth-httplib2 google-api-python-client
```

### 2. Google Cloud credentials (one-time)

1. Go to [console.cloud.google.com](https://console.cloud.google.com) and create a project
2. Enable the **Gmail API** and the **Google People API**
3. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**
4. Choose **Desktop App**, download the JSON, rename it `credentials.json`
5. Place `credentials.json` in the same folder as this script

### 3. First run

The first run opens a browser for Google OAuth login. After you approve, a `token.json` is saved and future runs skip the browser step.

> **Note:** If you update the script's OAuth scopes, delete `token.json` and re-authenticate.

---

## Usage

```bash
# Preview what would be deleted — no changes made
python gmail_cleaner.py --dry-run

# Live run — permanently delete junk, print REVIEW list
python gmail_cleaner.py --confirm

# Limit to first 100 emails (good for testing)
python gmail_cleaner.py --confirm --max 100
```

A `deleted_log.txt` is written to the script folder after every run, logging every DELETE and REVIEW decision.

---

## Configuration

All rules live at the top of `gmail_cleaner.py`.

**Add a sender you always want to keep:**
```python
WHITELIST_DOMAINS = [
    ...
    "yourbank.com",
]
```

**Add a sender you always want to delete:**
```python
DELETE_DOMAINS = [
    ...
    "annoyingsite.com",
]
```

**Add a specific email address to delete:**
```python
DELETE_EMAILS = {
    ...
    "specific@gmail.com",
}
```

**The easiest way to protect a sender going forward:** add them to your Google Contacts. The script loads your full contact list on every run and automatically keeps any email from someone in your contacts.

---

## Files

| File | Purpose |
|---|---|
| `gmail_cleaner.py` | Main script |
| `credentials.json` | OAuth client secrets — **never commit this** |
| `token.json` | Saved auth token — **never commit this** |
| `deleted_log.txt` | Audit log of every run — **never commit this** |

`credentials.json`, `token.json`, and `deleted_log.txt` are excluded via `.gitignore`.
