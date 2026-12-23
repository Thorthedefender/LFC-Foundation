"""Local operator QR presentation: verified vendored encoder and no external service."""
from hashlib import sha256
from pathlib import Path

from lfc_foundation.connector.pairing_envelope import PairingEnvelope

# Same tagged MIT upstream generator as the already reviewed LFC badge encoder.
SOURCE_SHA256 = "b089855caf16185c61421ea4927c1b213cf9468940d71fa8ab11ef83662dcc84"


def matrix(envelope):
    if type(envelope) is not PairingEnvelope:
        raise ValueError("Verified synthetic pairing envelope required.")
    path = Path(__file__).resolve().parent / "vendor/qrcodegen.py"
    if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise ValueError("Unreviewed QR encoder source.")
    from .vendor.qrcodegen import QrCode
    qr = QrCode.encode_text(envelope.text(), QrCode.Ecc.MEDIUM)
    size = qr.get_size()
    if not 21 <= size <= 77:
        raise ValueError("Pairing QR size limit.")
    # Four-module quiet zone, with exact dark/light booleans.
    return tuple(tuple(qr.get_module(x, y) for x in range(-4, size + 4))
                 for y in range(-4, size + 4))


def svg(envelope):
    rows = matrix(envelope); size = len(rows)
    # Payload is never inserted into HTML text, a URL, or a DOM attribute;
    # only matrix coordinates are emitted. No scripts, resources or requests.
    path = "".join(f"M{x} {y}h1v1h-1z" for y, row in enumerate(rows)
                   for x, dark in enumerate(row) if dark)
    return (f"<svg xmlns='http://www.w3.org/2000/svg' role='img' "
            f"aria-label='One-use local test pairing QR' viewBox='0 0 {size} {size}' "
            f"width='340' height='340' style='max-width:100%;height:auto' shape-rendering='crispEdges'>"
            f"<rect width='{size}' height='{size}' fill='white'/><path d='{path}' fill='black'/></svg>")


def terminal(envelope):
    rows = matrix(envelope)
    blank = (False,) * len(rows)
    # Black foreground, white background, one cell per module; preserve the
    # quiet zone without assuming the terminal's theme. Pair two vertical cells.
    def cell(a,b):
        return "█" if a and b else "▀" if a else "▄" if b else " "
    return "\n".join("\x1b[30;47m" + "".join(cell(a,b) for a,b in zip(
            rows[i],rows[i+1] if i+1<len(rows) else blank)) + "\x1b[0m"
                     for i in range(0,len(rows),2))
