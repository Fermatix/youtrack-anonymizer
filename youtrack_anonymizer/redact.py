"""One registry for the entire snapshot; never merge on display names."""

import html
import re
from collections import defaultdict
from urllib.parse import unquote

from .inventory import FILES, records, require

NEUTRAL = {
    "DEV",
    "OPS",
    "QA",
    "TEST",
    "DEMO",
    "API",
    "DOC",
    "DOCS",
    "BUG",
    "TASK",
    "WEB",
    "APP",
    "UI",
    "UX",
    "BACK",
    "FRONT",
    "KB",
    "ENG",
    "IT",
    "SUPPORT",
    "MOBILE",
    "ANDROID",
    "IOS",
}
PEOPLE = {
    "author",
    "reporter",
    "updater",
    "updatedBy",
    "createdBy",
    "leader",
    "draftOwner",
    "user",
    "assignee",
    "owner",
}
IDENTITY = {
    "login",
    "name",
    "fullName",
    "email",
    "id",
    "ringId",
    "presentation",
    "displayName",
}
PRIVATE = {
    "avatarurl",
    "iconurl",
    "url",
    "thumbnailurl",
    "buildlink",
    "metadata",
    "base64content",
    "wikifieddescription",
    "fromemail",
    "replytoemail",
    "password",
    "token",
    "secret",
    "apikey",
    "authorization",
    "cookie",
    "phone",
    "address",
    "download",
    "download_error",
    "ringid",
    "email",
    "signature",
    "privatekey",
    "accesskey",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "passphrase",
    "passwd",
    "mobile",
    "telephone",
    "телефон",
    "почта",
    "пароль",
    "адрес",
    "инн",
    "огрн",
    "токен",
}


def sensitive(key):
    return re.sub(r"[\s_-]", "", key.lower()) in PRIVATE


# Protect only the technical role of a name, not identifying project or user fields.
SAFE_WORDS = {
    "open",
    "closed",
    "fixed",
    "done",
    "new",
    "high",
    "normal",
    "low",
    "in progress",
    "state",
    "priority",
    "bug",
    "task",
    "issue",
    "user",
    "project",
    "article",
    "admin",
    "type",
    "name",
    "id",
    "true",
    "false",
    "git",
    "python",
    "java",
    "json",
    "http",
    "https",
}
SECRET = re.compile(r"""(?ix)
    -----BEGIN\s++[\w ]*PRIVATE\s+KEY-----[\s\S]*?(?:-----END\s++[\w ]*PRIVATE\s+KEY-----|\Z)
    |(?<![^\W_])(?:pass(?:word|wd|phrase)?|pwd|(?:client[\s_-]?)?secret|(?:api|access|private|secret)[\s_-]?key|(?:(?:access|auth|bot|refresh)[\s_-]?)?token|sessionid|cookie|authorization|пароль|токен)["']?\s*[:=]\s*(?:(?:bearer|basic)\s+)?(?:"[^"\n]*"|'[^'\n]*'|[^\s,;]+)
    |\b(?:glpat-[\w-]{15,}|AIza[\w-]{35}|sk_(?:live|test)_[\w]{16,}|\d{7,12}:[\w-]{32,40}\b|ya29\.[\w-]{20,}|ASIA[A-Z0-9]{16}\b)
    |\b(?:bearer|basic)\s+[\w./+~=-]+|\bperm[:-][\w.+/:~=-]+|\b(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-)[\w.+/=-]{5,}
    |(?:[?&](?:signature|sig|auth|key|token|x-amz-signature)=)[^\s<>"']+
    |\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b
    # The street class also accepts spaces. Only up to two leading spaces
    # can be needed to meet its minimum; handle space-only names separately.
    |\b(?:ул(?:ица)?\.?|проспект|переулок|пер\.)
        (?:\s+(?=[ ]{0,2}(?!\s))[А-ЯЁа-яё -]{2,64},?\s*+|(?>\s+[ ]{2}\s*))
        (?:д(?:ом)?\.?\s*)?\d+[\w/-]*
    |\b\d{1,5}(?:\s+(?=[ ]{0,2}(?!\s))[a-z -]{2,60}\s++|(?>\s+[ ]{2}\s+))
        (?:street|st|avenue|ave|road|rd|drive|lane)\b
    |\beyJ[\w-]+\.[\w-]+\.[\w-]+|\bAKIA[A-Z0-9]{16}\b
    |data:[^\s,]{0,120};base64,[\w+/=]+|[A-Za-z0-9+/=_-]{80,}
""")
URL = re.compile(r'(?i)\b(?:[a-z][a-z0-9+.-]{0,63}://|mailto:|www\.)[^\s<>"\']*')
OBSCURED = re.compile(
    r"(?i)(?<!\S)[^\s@]{1,120}@[^\s@]{1,200}\.[a-z]+"
    r"|\b(?:[a-f0-9]{1,4}:){5,7}[a-f0-9]{1,4}\b|\bperm[:-]"
)
ESCAPED = re.compile(r"%[A-Fa-f0-9]{2}")
EMAIL = re.compile(r"(?i)(?<![\w.+-])[\w.+-]+@[\w.-]+")
_CONTACT_START = re.compile(r"""(?ix)
    (?<!\w)@[\w.-]+|(?<!\w)(?:\d{1,3}\.){3}\d{1,3}(?!\w)
    |(?<![\w-])\+?\d(?:[ ().-]{0,3}\d){9,18}(?!\w)
    |\b(?:инн|огрн|кпп|iban)[:\s]*[\w-]{6,34}
    |\b(?P<label>[a-z0-9][-a-z0-9]{0,62}\.)
    |(?:/Users/|/home/|[A-Z]:\\Users\\)[^/\\\s]+""")
_LABELS = re.compile(r"(?i)(?:[a-z0-9][-a-z0-9]{0,62}\.)+")
_DOMAIN = re.compile(
    _LABELS.pattern
    + r"(?:cloud|local|internal|corp|com|net|org|io|dev|ru|рф|tech|ai|invalid|example|biz|co|me|app|site)\b"
    + r"""(?:[/?:][^\s<>"']*)?"""
)
KEY = re.compile(r"(?<![\w-])([\w]+(?:-[\w]+)*)-(\d+)(?!\w)")


def contacts(text):
    pos = failed_until = 0
    while match := _CONTACT_START.search(text, pos):
        if match.lastgroup == "label":
            start = match.start()
            pos = start + 1
            # A failed run of labels has no valid domain suffix. Still scan
            # inside it for other contacts, e.g. IPv4 addresses.
            if start < failed_until:
                continue
            match = _DOMAIN.match(text, start)
            if not match:
                failed_until = _LABELS.match(text, start).end()
                continue
        yield match
        pos = match.end()


def redact_contacts(text):
    parts = []
    pos = 0
    for match in contacts(text):
        if not re.fullmatch(r"@user[0-9]+", match[0]):
            parts.extend((text[pos : match.start()], "REDACTED"))
            pos = match.end()
    if not parts:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def objects(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from objects(x)
    elif isinstance(v, list):
        for x in v:
            yield from objects(x)


def person(d):
    return (
        d.get("$type") == "User"
        or bool(d.get("login"))
        or ("fullName" in d and "email" in d)
    )


def normalize(s):
    return s.strip().lower()


def new_id(table, key, label):
    return table.setdefault(key, f"{label}{len(table) + 1}")


class Registry:
    def __init__(self):
        self.users = {}
        self.logins = defaultdict(set)
        self.prefixes = {}
        self.projects = {}
        self.ids = {}
        self.names = defaultdict(set)
        self.errors = set()
        self.terms = {}
        self.overrides = {}

    def register(self, d):
        # A scoped snapshot can contain references without project objects.
        # Mask these project codes too; do not treat a reference as a local issue.
        key = d.get("idReadable")
        if isinstance(key, str) and d.get("id") and KEY.fullmatch(key):
            code = key.rsplit("-", 1)[0].upper()
            if not (code.endswith("-A") and code[:-2] in self.prefixes):
                self.prefixes.setdefault(code, f"PRJ{len(self.prefixes) + 1}")
        if d.get("shortName"):
            prefix = d["shortName"].upper()
            self.prefixes.setdefault(
                prefix, prefix if prefix in NEUTRAL else f"PRJ{len(self.prefixes) + 1}"
            )
            name = d.get("name")
            if name:
                self.projects[normalize(name)] = new_id(
                    self.projects, normalize(name), "Acme"
                )
        if person(d):
            login = normalize(d.get("login") or "")
            uid = d.get("id") or d.get("ringId")
            if uid:
                new_id(self.users, "id:" + uid, "user")
                if login:
                    self.logins[login].add(uid)
        if d.get("id"):
            new_id(self.ids, str(d["id"]), "ref")

    def user(self, d):
        uid = d.get("id") or d.get("ringId")
        login = normalize(d.get("login") or "")
        if not uid and login and len(self.logins[login]) == 1:
            uid = next(iter(self.logins[login]))
        if uid:
            return new_id(self.users, "id:" + str(uid), "user")
        if login and not self.logins[login]:
            return new_id(self.users, "login:" + login, "user")
        if d.get("email") and not login:
            return new_id(self.users, "email:" + normalize(d["email"]), "user")
        self.errors.add("ambiguous_user")
        return "REDACTED"

    def aliases(self, d):
        if not person(d):
            return
        replacement = self.user(d)
        for field in ("login", "name", "fullName", "email", "displayName"):
            s = normalize(d.get(field) or "")
            if not s:
                continue
            if field == "login":
                self.names["@" + s].add("@" + replacement)
            if len(s) >= 3 and s not in SAFE_WORDS:
                self.names[s].add(replacement)
            if field in ("name", "fullName", "displayName"):
                for part in s.split():
                    if len(part) >= 3 and part not in SAFE_WORDS:
                        self.names[part].add(replacement)

    def compile(self, rules):
        for text, values in self.names.items():
            self.terms[text] = next(iter(values)) if len(values) == 1 else "REDACTED"
        self.terms.update(
            {
                k: v
                for k, v in self.projects.items()
                if k not in SAFE_WORDS and k.upper() not in NEUTRAL
            }
        )
        self.terms.update({k.lower(): v for k, v in self.prefixes.items() if k != v})
        require(isinstance(rules, dict), "bad_rules")
        for term, replacement in rules.items():
            require(
                isinstance(term, str)
                and term.strip()
                and isinstance(replacement, str)
                and re.fullmatch(
                    r"(?:REDACTED|(?:Acme|City|user|PRJ)[1-9]\d*)", replacement
                ),
                "bad_rules",
            )
            self.overrides[normalize(term)] = replacement
        self.terms.update(self.overrides)
        # Longest matching alias wins, independent of dictionary insertion order.
        self.index = {}
        for term in self.terms:
            node = self.index
            for char in term:
                node = node.setdefault(char, {})
            if term:
                node[None] = term

    def replace_terms(self, text):
        result = []
        i = 0
        lower = text.lower()
        if len(lower) != len(text):
            lower = "".join(c.lower()[0] for c in text)
        while i < len(text):
            node = self.index
            best = None
            end = i
            while end < len(text) and lower[end] in node:
                node = node[lower[end]]
                end += 1
                term = node.get(None)
                if not term:
                    continue
                if len(term) < 5 and (
                    (i and text[i - 1].isalnum())
                    or (end < len(text) and text[end].isalnum())
                ):
                    continue
                best = term
            if best:
                result.append(self.terms[best])
                i += len(best)
            else:
                result.append(text[i])
                i += 1
        return "".join(result)

    def readable(self, value):
        head, _, n = value.rpartition("-")
        if n.isdigit() and head.upper() in self.prefixes:
            return self.prefixes[head.upper()] + "-" + n
        return self.replace_terms(value)

    def text(self, value):
        def link(match):
            path = unquote(match[0].split("?", 1)[0].split("#", 1)[0])
            keys = [
                self.readable(m[0])
                for m in KEY.finditer(path)
                if m[1].upper() in self.prefixes
            ]
            tail = match[0][len(match[0].rstrip(").,;]")) :]
            return (" ".join(keys) or "REDACTED") + tail

        value = html.unescape(value)
        if "%" in value and ESCAPED.search(value):
            # Decode escaped contacts without silently changing unrelated formatting.
            decoded = unquote(value)
            if (
                URL.search(decoded)
                or EMAIL.search(decoded)
                or SECRET.search(decoded)
                or OBSCURED.search(decoded)
                or next(contacts(decoded), None)
                or self.replace_terms(decoded) != decoded
            ):
                value = decoded
        value = SECRET.sub("REDACTED", value)
        value = URL.sub(link, value)
        value = EMAIL.sub("REDACTED", value)
        value = KEY.sub(
            lambda m: self.readable(m[0]) if m[1].upper() in self.prefixes else m[0],
            value,
        )
        value = self.replace_terms(value)
        value = redact_contacts(value)
        # Removing markup or replacing an identity can expose another token at
        # the new boundary. Re-scan changed free text without altering IDs.
        if "REDACTED" in value or "@" in value or ":" in value or "user" in value:
            value = SECRET.sub("REDACTED", value)
            value = EMAIL.sub("REDACTED", value)
            value = OBSCURED.sub("REDACTED", value)
            value = redact_contacts(self.replace_terms(value))
        if "@" in value:
            value = redact_contacts(value)
        return value

    def transform(self, v, role=""):
        if isinstance(v, list):
            return [self.transform(x, role) for x in v]
        if not isinstance(v, dict):
            return self.text(v) if isinstance(v, str) else v
        is_user = person(v) or (role in PEOPLE and any(v.get(k) for k in IDENTITY))
        label = self.user(v) if is_user else None
        result = {}
        for k, item in v.items():
            if item is None or k in ("$type", "entity", "exported_at"):
                result[k] = item
            elif sensitive(k) or (k == "value" and sensitive(str(v.get("name", "")))):
                result[k] = "REDACTED"
            elif is_user and k in IDENTITY:
                result[k] = label
            elif k == "id":
                result[k] = self.ids[str(item)]
            elif k == "shortName":
                result[k] = self.prefixes[item.upper()]
            elif k == "name" and v.get("shortName"):
                result[k] = self.projects[normalize(item)] if item else ""
            elif k == "idReadable":
                result[k] = self.readable(item)
            elif k == "name" and (
                role in ("attachments", "team") or "Attachment" in str(v.get("$type"))
            ):
                result[k] = "REDACTED"
            elif k in ("login", "fullName", "displayName", "externalId"):
                result[k] = "REDACTED"
            else:
                result[k] = self.transform(item, k)
        return result


def discover(raw, rules):
    reg = Registry()
    for visit in (reg.register, reg.aliases):
        for kind in FILES:
            for row in records(raw, kind):
                for obj in objects(row["payload"]):
                    visit(obj)
    reg.compile(rules)
    return reg
