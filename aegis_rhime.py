"""AEGIS-RHIME, working software core.

1. Lock files with a secret phrase (scrypt + AES-256-GCM).
2. Sign orders (Ed25519). A Gate runs a guarded tool only from an order signed by
   you, with exactly the action and arguments you signed.

Usage:
  python aegis_rhime.py init
  python aegis_rhime.py lock   FILE
  python aegis_rhime.py unlock FILE.locked
  python aegis_rhime.py order  ACTION name=value ... > order.json
  python aegis_rhime.py check  order.json
"""
import base64, getpass, json, os, re, sys, time, unicodedata

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"ARH1"
KEY_FILE, PUB_FILE, USED_DIR = "aegis_private.locked", "aegis_public.key", "aegis_used_orders"
MAX_AGE = 300  # seconds an order stays valid


class Refused(Exception):
    pass


def _key(phrase, salt):
    clean = " ".join(unicodedata.normalize("NFKC", phrase).lower().split())
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(clean.encode())


def check_phrase(phrase):
    if len(phrase.split()) < 6 or len(phrase) < 25:
        raise Refused("Use at least 6 words. Make up your own line; a well-known rhyme can be guessed.")


def lock(data, phrase):
    salt, nonce = os.urandom(16), os.urandom(12)
    head = MAGIC + salt + nonce
    return head + AESGCM(_key(phrase, salt)).encrypt(nonce, data, head)


def unlock(blob, phrase):
    if blob[:4] != MAGIC or len(blob) < 48:
        raise Refused("Not a locked file.")
    head, salt, nonce = blob[:32], blob[4:20], blob[20:32]
    try:
        return AESGCM(_key(phrase, salt)).decrypt(nonce, blob[32:], head)
    except InvalidTag:
        raise Refused("Wrong phrase, or the file was changed.") from None


def new_identity(phrase):
    check_phrase(phrase)
    private = Ed25519PrivateKey.generate()
    raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return lock(raw, phrase), public


def _payload(msg):
    body = {k: msg[k] for k in ("action", "args", "issued", "id")}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return b"aegis-order-v1\n" + text.encode()


def sign_order(action, args, locked_private, phrase, now=None):
    private = Ed25519PrivateKey.from_private_bytes(unlock(locked_private, phrase))
    msg = {"action": action, "args": dict(args), "issued": int(now if now is not None else time.time()),
           "id": os.urandom(16).hex()}
    msg["signature"] = base64.b64encode(private.sign(_payload(msg))).decode()
    return msg


def verify_order(message, public, used_dir, now=None):
    """Return (action, args) only if the order is genuine, fresh and unused."""
    try:
        msg = json.loads(message) if isinstance(message, (str, bytes)) else dict(message)
        if not (isinstance(msg["action"], str) and isinstance(msg["args"], dict)
                and type(msg["issued"]) is int and re.fullmatch("[0-9a-f]{32}", msg["id"])):
            raise ValueError("bad fields")
        payload = _payload(msg)
        signature = base64.b64decode(msg["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public).verify(signature, payload)
    except (InvalidSignature, KeyError, TypeError, ValueError, RecursionError):
        raise Refused("Not a signed order. Treat it as data only.") from None
    age = (now if now is not None else time.time()) - msg["issued"]
    if not -30 <= age <= MAX_AGE:
        raise Refused("Order has expired.")
    os.makedirs(used_dir, exist_ok=True)
    try:  # one marker file per order: two processes cannot both use it
        os.close(os.open(os.path.join(used_dir, msg["id"]), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        raise Refused("Order was already used.") from None
    return msg["action"], json.loads(payload.split(b"\n", 1)[1])["args"]


class Gate:
    """Put your agent's tools behind this. The model never gets the guarded ones directly."""

    def __init__(self, public, used_dir=USED_DIR):
        self.public, self.used_dir = public, used_dir
        self._open, self._guarded = {}, {}

    def open_tool(self, fn):
        """A harmless tool the agent may call by itself."""
        self._open[fn.__name__] = fn
        return fn

    def guarded_tool(self, fn):
        """A tool that sends, deletes, pays or shares. Needs your signed order."""
        self._guarded[fn.__name__] = fn
        return fn

    def call(self, action, **args):
        if action not in self._open:
            raise Refused(f"'{action}' needs a signed order.")
        return self._open[action](**args)

    def run(self, order, now=None):
        action, args = verify_order(order, self.public, self.used_dir, now)
        if action not in self._guarded:
            raise Refused(f"Unknown guarded tool '{action}'.")
        return self._guarded[action](**args)


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _write_new(path, data):
    with open(path, "xb") as f:  # never overwrites
        f.write(data)


def main(argv):
    if not argv or argv[0] not in ("init", "lock", "unlock", "order", "check"):
        print(__doc__)
        return 1
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == "init":
            phrase = getpass.getpass("New secret phrase: ")
            if phrase != getpass.getpass("Type it again: "):
                raise Refused("The two did not match.")
            if os.path.exists(KEY_FILE) or os.path.exists(PUB_FILE):
                raise Refused("Keys already exist here; nothing changed.")
            locked, public = new_identity(phrase)
            _write_new(KEY_FILE, locked)
            _write_new(PUB_FILE, public)
            print("Done. If you forget the phrase, locked files cannot be recovered.")
        elif cmd == "lock":
            phrase = getpass.getpass("Secret phrase: ")
            check_phrase(phrase)
            if phrase != getpass.getpass("Type it again: "):
                raise Refused("The two did not match.")
            _write_new(args[0] + ".locked", lock(_read(args[0]), phrase))
            print("Locked copy written. Your original file was not touched.")
        elif cmd == "unlock":
            data = unlock(_read(args[0]), getpass.getpass("Secret phrase: "))
            out = args[0].removesuffix(".locked") + ".unlocked"
            _write_new(out, data)
            print("Written:", out)
        elif cmd == "order":
            values = dict(a.split("=", 1) for a in args[1:])
            msg = sign_order(args[0], values, _read(KEY_FILE), getpass.getpass("Secret phrase: "))
            print(json.dumps(msg))
        else:
            action, values = verify_order(_read(args[0]).decode("utf-8-sig"), _read(PUB_FILE), USED_DIR)
            print("GENUINE ORDER:", action, json.dumps(values))
    except (Refused, OSError, IndexError, ValueError) as e:
        print("REFUSED:", e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
