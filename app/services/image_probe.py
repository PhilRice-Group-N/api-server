"""Bounded streaming upload spooled probe and Pillow image validation (OD-07)."""

from __future__ import annotations

import hashlib
import tempfile
import threading
import warnings
from dataclasses import dataclass
from types import TracebackType
from typing import BinaryIO, Final, Literal, cast

from PIL import Image, UnidentifiedImageError

_SPOOL_MAX_BYTES: Final[int] = 8 * 1024 * 1024
_READ_CHUNK_SIZE: Final[int] = 64 * 1024
_PIL_PIXEL_LIMIT_LOCK = threading.Lock()

ImageRole = Literal["rgb", "nir"]

_FORMAT_MEDIA_TYPES: Final[dict[str, str]] = {
    "PNG": "image/png",
    "TIFF": "image/tiff",
    "JPEG": "image/jpeg",
}

_RGB_MODES: Final[frozenset[str]] = frozenset({"RGB"})
_NIR_MODES: Final[frozenset[str]] = frozenset({"L", "I;16", "I;16B", "I;16L", "I", "RGB"})


@dataclass(slots=True)
class ImageProbeError(Exception):
    """Typed image/upload probe error mapped by PairIngestService."""

    code: str
    status_code: int
    message: str
    details: dict[str, object]


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Server-probed image attributes (dimensions, format, mode, size, and SHA-256)."""

    media_type: str
    format_name: str
    mode: str
    width_px: int
    height_px: int
    byte_size: int
    sha256: str


@dataclass(slots=True)
class SpooledUpload:
    """Bounded spooled temporary upload paired with its computed SHA-256 and byte length."""

    spool: tempfile.SpooledTemporaryFile[bytes]
    sha256: str
    byte_size: int

    def rewind(self) -> BinaryIO:
        self.spool.seek(0)
        return cast(BinaryIO, self.spool)

    def close(self) -> None:
        self.spool.close()

    def __enter__(self) -> SpooledUpload:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
        /,
    ) -> None:
        self.close()


def _probe_error(code: str, status: int, message: str, **details: object) -> ImageProbeError:
    return ImageProbeError(code, status, message, details)


class _NonClosingReader:
    """Delegate BinaryIO methods to a SpooledTemporaryFile without letting Pillow close it."""

    def __init__(self, fp: BinaryIO) -> None:
        self._fp = fp

    def read(self, size: int = -1) -> bytes:
        return self._fp.read(size)

    def readline(self, size: int = -1) -> bytes:
        return self._fp.readline(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._fp.seek(offset, whence)

    def tell(self) -> int:
        return self._fp.tell()

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        return None


def _looks_like_accepted_container_magic(prefix: bytes, *, allow_jpeg: bool) -> bool:
    if prefix.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if prefix.startswith((b"II*\x00", b"MM\x00*")):
        return True
    if allow_jpeg and prefix.startswith(b"\xff\xd8\xff"):
        return True
    return False


def _looks_like_jpeg_magic(prefix: bytes) -> bool:
    return prefix.startswith(b"\xff\xd8\xff")


def stream_to_spool(source: BinaryIO, *, max_upload_bytes: int) -> SpooledUpload:
    """Stream an upload part to a SpooledTemporaryFile while hashing and enforcing byte cap."""
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(
        max_size=_SPOOL_MAX_BYTES,
        mode="w+b",
    )
    try:
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = source.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_upload_bytes:
                raise _probe_error(
                    "payload_too_large",
                    413,
                    "Uploaded part exceeds maximum allowed byte size.",
                )
            spool.write(chunk)
            hasher.update(chunk)
        spool.seek(0)
        return SpooledUpload(spool=spool, sha256=hasher.hexdigest(), byte_size=total)
    except BaseException:
        spool.close()
        raise


def probe_spooled_image(
    upload: SpooledUpload,
    *,
    role: ImageRole,
    capture_source: str,
    max_image_pixels: int,
) -> ProbeResult:
    """Sniff and decode a spooled image via Pillow (open -> format -> verify -> reopen -> load)."""
    if upload.byte_size == 0:
        raise _probe_error("unreadable_image", 400, "Uploaded image could not be decoded.")

    allow_jpeg = capture_source == "dataset_replay"
    raw_stream = upload.rewind()
    prefix = raw_stream.read(16)
    raw_stream.seek(0)
    stream = cast(BinaryIO, _NonClosingReader(raw_stream))

    if not allow_jpeg and _looks_like_jpeg_magic(prefix):
        raise _probe_error(
            "unsupported_media_type",
            415,
            "JPEG images are accepted only for dataset_replay sessions.",
        )

    with _PIL_PIXEL_LIMIT_LOCK:
        previous_max = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = max_image_pixels
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                try:
                    img = Image.open(stream)
                except (Image.DecompressionBombError, Image.DecompressionBombWarning):
                    raise _probe_error(
                        "payload_too_large",
                        413,
                        "Image dimensions exceed maximum allowed pixel count.",
                    ) from None
                except UnidentifiedImageError:
                    if _looks_like_accepted_container_magic(prefix, allow_jpeg=allow_jpeg):
                        raise _probe_error(
                            "unreadable_image",
                            400,
                            "Uploaded image could not be decoded.",
                        ) from None
                    raise _probe_error(
                        "unsupported_media_type",
                        415,
                        "Unsupported image media type.",
                    ) from None
                except Exception:
                    raise _probe_error(
                        "unreadable_image",
                        400,
                        "Uploaded image could not be decoded.",
                    ) from None

                format_name = (img.format or "").upper()
                media_type = _FORMAT_MEDIA_TYPES.get(format_name)
                if media_type is None or (format_name == "JPEG" and not allow_jpeg):
                    img.close()
                    raise _probe_error(
                        "unsupported_media_type",
                        415,
                        "Unsupported image media type.",
                    )

                width_px, height_px = img.size
                if width_px <= 0 or height_px <= 0:
                    img.close()
                    raise _probe_error(
                        "unreadable_image",
                        400,
                        "Uploaded image could not be decoded.",
                    )
                if width_px * height_px > max_image_pixels:
                    img.close()
                    raise _probe_error(
                        "payload_too_large",
                        413,
                        "Image dimensions exceed maximum allowed pixel count.",
                    )

                allowed_modes = _RGB_MODES if role == "rgb" else _NIR_MODES
                if img.mode not in allowed_modes:
                    img.close()
                    raise _probe_error(
                        "unsupported_media_type",
                        415,
                        "Unsupported image color mode or bit depth.",
                    )

                try:
                    img.verify()
                except (Image.DecompressionBombError, Image.DecompressionBombWarning):
                    raise _probe_error(
                        "payload_too_large",
                        413,
                        "Image dimensions exceed maximum allowed pixel count.",
                    ) from None
                except Exception:
                    raise _probe_error(
                        "unreadable_image",
                        400,
                        "Uploaded image could not be decoded.",
                    ) from None

                stream.seek(0)
                reopened = None
                try:
                    reopened = Image.open(stream)
                    reopened_w, reopened_h = reopened.size
                    if reopened_w * reopened_h > max_image_pixels:
                        raise _probe_error(
                            "payload_too_large",
                            413,
                            "Image dimensions exceed maximum allowed pixel count.",
                        )
                    reopened.load()
                    mode = reopened.mode
                    if mode not in allowed_modes:
                        raise _probe_error(
                            "unsupported_media_type",
                            415,
                            "Unsupported image color mode or bit depth.",
                        )
                except ImageProbeError:
                    raise
                except (Image.DecompressionBombError, Image.DecompressionBombWarning):
                    raise _probe_error(
                        "payload_too_large",
                        413,
                        "Image dimensions exceed maximum allowed pixel count.",
                    ) from None
                except Exception:
                    raise _probe_error(
                        "unreadable_image",
                        400,
                        "Uploaded image could not be decoded.",
                    ) from None
                finally:
                    if reopened is not None:
                        reopened.close()
        finally:
            Image.MAX_IMAGE_PIXELS = previous_max

    stream.seek(0)
    return ProbeResult(
        media_type=media_type,
        format_name=format_name,
        mode=mode,
        width_px=width_px,
        height_px=height_px,
        byte_size=upload.byte_size,
        sha256=upload.sha256,
    )
