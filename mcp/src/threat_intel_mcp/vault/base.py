from __future__ import annotations

import re
import unicodedata
from typing import Protocol, runtime_checkable


class CredentialError(Exception):
    """Raised when a credential cannot be retrieved.

    Messages must never contain secret values or tokens.
    """


class CredentialUnusableError(CredentialError):
    """The credential is there, and cannot be used as it stands.

    It holds a character that cannot be sent at all (``clean_credential``) or
    one an HTTP header cannot carry (``header_credential``). The message names
    the setting and the kind of character, never the value, and a tool shows it
    as it is: "not configured, set X" sends the operator to set a key that is
    set. A provider that failed stays a plain :class:`CredentialError`.
    """


class CredentialNotFoundError(CredentialError, KeyError):
    """The credential is definitively absent (unset env var, missing Vault path).

    Distinct from a provider *failure* (Vault outage, auth error), which raises
    plain :class:`CredentialError`: optional-field lookups may default on
    not-found but must propagate a failure — otherwise a transient outage
    silently downgrades a feed to unauthenticated/default settings.

    Subclasses ``KeyError`` too so existing ``except (CredentialError, KeyError)``
    sites keep working unchanged.
    """

    def __str__(self) -> str:  # KeyError.__str__ repr()s the message; undo that.
        return Exception.__str__(self)


def clean_credential(value: str, where: str) -> str:
    """``value`` without the white space around it, or an error that names ``where``.

    A key saved with a line break after it is the usual result of writing it to a
    file or pasting it into a secret store. Sent as it stands, the HTTP library
    refuses the header and quotes the whole value in its message, and a key that
    rides in an address is sent with the line break in it and refused upstream.
    Both providers therefore hand out the value stripped, and refuse one that
    still holds what no credential holds on purpose (``unsendable``): a line
    break, a control character other than a tab, or an invisible formatting
    character. A tab, a no-break space and any other visible text are kept: a
    password may hold them, and refusing them refused valid passwords.

    Empty after stripping is *absent* (``CredentialNotFoundError``): an unset
    Actions secret reads as the empty string. Anything else refused here is a
    ``CredentialUnusableError``, which is not that one, so a feed whose key is
    optional does not carry on without it. ``where`` names the variable or the path and never the value.

    One kind of value is several lines by definition: PEM material, which is how
    ``protocols.py`` holds the certificates and the key of an mTLS connection. A
    value that holds a ``-----BEGIN`` marker keeps its line breaks and may hold
    any printable text and tabs around and inside its blocks: the ``Proc-Type``
    and ``DEK-Info`` lines of an encrypted key, the comment lines of a CA
    bundle, what ``openssl`` prints before a certificate, a space at the end of
    a line. A NUL, another control character or an invisible one is refused
    there too.

    That a value passes here does not mean it fits every place: an HTTP header
    carries plain ASCII only, and ``header_credential`` checks that where a
    credential is put in one.
    """
    cleaned = value.strip()
    if not cleaned:
        raise CredentialNotFoundError(f"Credential not found: {where} is empty.")
    problem = unsendable(cleaned)
    if problem is not None:
        raise CredentialUnusableError(f"The credential in {where} {problem}")
    return cleaned


PEM_MARKER = "-----BEGIN"

# What ``str.splitlines`` ends a line at.
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")

_IN_PEM = (
    "is PEM material (it holds a -----BEGIN marker) with a character in it other than "
    "printable text, tabs and line breaks: a NUL, another control character or an "
    "invisible one. Save the block again as plain text."
)
_LINE_BREAK = (
    "holds a line break inside it. Save it again as one line; only PEM material "
    "(a -----BEGIN block) may span lines."
)
_CONTROL = "holds a control character other than a tab. Save it again as plain text."
_FORMAT = (
    "holds an invisible formatting character, such as a zero-width space or joiner, a "
    "direction mark or a byte-order mark. Save it again as plain text."
)
_NOT_TEXT = "holds bytes that are not text. Save it again as UTF-8 text."


def unsendable(value: str) -> str | None:
    """Why ``value`` cannot be used as a credential, or None when it can.

    The answer is the end of a sentence that begins "The credential in X", in
    fixed words: the kind of character, never the character or its place.
    """
    if PEM_MARKER in value:
        if all(char.isprintable() or char in "\t\r\n" for char in value):
            return None
        return _IN_PEM
    for char in value:
        if char == "\t":
            continue
        if char in _LINE_BREAKS:
            return _LINE_BREAK
        category = unicodedata.category(char)
        if category == "Cc":
            return _CONTROL
        if category == "Cf":
            return _FORMAT
        if category == "Cs":  # a byte of the environment that is not UTF-8
            return _NOT_TEXT
    return None


# What an HTTP header carries: visible ASCII, with spaces and tabs only inside.
_HEADER_VALUE_RE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?")


def header_value_problem(value: str) -> str | None:
    """Why ``value`` cannot ride in an HTTP header, in fixed words; None when it can."""
    if _HEADER_VALUE_RE.fullmatch(value):
        return None
    if PEM_MARKER in value or any(char in _LINE_BREAKS for char in value):
        return "holds a line break, which an HTTP header cannot carry. Save it again as one line."
    return (
        "holds a character that an HTTP header cannot carry: one outside plain ASCII, such as "
        "a curly quote, an ellipsis or an accented letter pasted along with the key, or a "
        "control character. Save the key again exactly as its provider shows it."
    )


def header_credential(value: str, adapter_name: str, key: str) -> str:
    """``value``, the credential ``(adapter_name, key)``, for a place in an HTTP header.

    A key pasted with a curly quote or an ellipsis passes ``clean_credential``:
    both are visible text, and a password sent another way may hold them. In a
    header the HTTP library refuses them with a ``UnicodeEncodeError``, which is
    a ``ValueError``: the tool told the *caller* that an ASCII codec could not
    encode a character. Here it is what it is, a credential that cannot be used
    (``CredentialError``: the feed is reported ``unverified`` and not retried),
    and the message names the setting and never the value.

    It takes the value and not the provider, so that an adapter still writes
    ``self._credentials.get("abuseipdb", "api_key")`` in full. Several checks
    read the adapters for that call to know which credentials the code uses:
    the ``.env.example`` and README counts, the cassette recorder's scan, the
    test that every feed is registered with the server's provider. The names
    are therefore written twice at each place, and
    ``tests/test_credential_hygiene.py`` holds the two to each other.
    """
    if isinstance(value, str) and value:
        problem = header_value_problem(value)
        if problem is not None:
            raise CredentialUnusableError(
                f"The credential {adapter_name}/{key} (environment variable "
                f"{adapter_name.upper()}_{key.upper()}) {problem}"
            )
    return value


@runtime_checkable
class CredentialProvider(Protocol):
    """Retrieves secrets for a named adapter and key.

    Implementations must never log, print, or otherwise expose the returned value.
    """

    def get(self, adapter_name: str, key: str) -> str:
        """Return the secret value for (adapter_name, key).

        Raises CredentialNotFoundError if the secret is definitively absent.
        Raises CredentialError for provider failures (auth, connectivity).
        """
        ...
