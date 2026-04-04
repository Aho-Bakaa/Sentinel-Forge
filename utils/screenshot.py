import base64


def png_to_b64(png_bytes: bytes) -> str:
    return base64.b64encode(png_bytes).decode("utf-8")


def b64_to_png(b64_str: str) -> bytes:
    return base64.b64decode(b64_str)
