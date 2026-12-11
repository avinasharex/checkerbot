from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hydrogram.types import Message


@dataclass(frozen=True, slots=True)
class MediaFingerprint:
    stat_category: str  # photo | video | document | audio | sticker_gif
    check_duplicate: bool
    file_unique_id: str
    fingerprint: str


def extract_media_fingerprint(message: Message) -> MediaFingerprint | None:
    """Extract Telegram file_unique_id + size + mime_type composite fingerprint."""
    if message.photo is not None:
        photo = message.photo
        size = getattr(photo, "file_size", 0) or 0
        fp = f"{photo.file_unique_id}:{size}:image/jpeg"
        return MediaFingerprint(
            stat_category="photo",
            check_duplicate=True,
            file_unique_id=photo.file_unique_id,
            fingerprint=fp,
        )

    if message.video is not None:
        vid = message.video
        size = getattr(vid, "file_size", 0) or 0
        mime = getattr(vid, "mime_type", None) or "video/mp4"
        fp = f"{vid.file_unique_id}:{size}:{mime}"
        return MediaFingerprint(
            stat_category="video",
            check_duplicate=True,
            file_unique_id=vid.file_unique_id,
            fingerprint=fp,
        )

    if message.animation is not None:
        anim = message.animation
        size = getattr(anim, "file_size", 0) or 0
        mime = getattr(anim, "mime_type", None) or "video/mp4"
        fp = f"{anim.file_unique_id}:{size}:{mime}"
        return MediaFingerprint(
            stat_category="sticker_gif",
            check_duplicate=True,
            file_unique_id=anim.file_unique_id,
            fingerprint=fp,
        )

    if message.document is not None:
        doc = message.document
        size = getattr(doc, "file_size", 0) or 0
        mime = getattr(doc, "mime_type", None) or "application/octet-stream"
        fp = f"{doc.file_unique_id}:{size}:{mime}"
        return MediaFingerprint(
            stat_category="document",
            check_duplicate=True,
            file_unique_id=doc.file_unique_id,
            fingerprint=fp,
        )

    if message.audio is not None:
        aud = message.audio
        size = getattr(aud, "file_size", 0) or 0
        mime = getattr(aud, "mime_type", None) or "audio/mpeg"
        fp = f"{aud.file_unique_id}:{size}:{mime}"
        return MediaFingerprint(
            stat_category="audio",
            check_duplicate=True,
            file_unique_id=aud.file_unique_id,
            fingerprint=fp,
        )

    if message.voice is not None:
        voice = message.voice
        size = getattr(voice, "file_size", 0) or 0
        mime = getattr(voice, "mime_type", None) or "audio/ogg"
        fp = f"{voice.file_unique_id}:{size}:{mime}"
        return MediaFingerprint(
            stat_category="audio",
            check_duplicate=True,
            file_unique_id=voice.file_unique_id,
            fingerprint=fp,
        )

    if message.video_note is not None:
        vnote = message.video_note
        size = getattr(vnote, "file_size", 0) or 0
        fp = f"{vnote.file_unique_id}:{size}:video/mp4"
        return MediaFingerprint(
            stat_category="video",
            check_duplicate=True,
            file_unique_id=vnote.file_unique_id,
            fingerprint=fp,
        )

    if message.sticker is not None:
        stk = message.sticker
        size = getattr(stk, "file_size", 0) or 0
        fp = f"{stk.file_unique_id}:{size}:sticker"
        return MediaFingerprint(
            stat_category="sticker_gif",
            check_duplicate=False,
            file_unique_id=stk.file_unique_id,
            fingerprint=fp,
        )

    return None
