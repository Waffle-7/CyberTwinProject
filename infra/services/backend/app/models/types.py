"""Custom SQLAlchemy types used by the privacy module.

`EncryptedJSON` transparently AES-GCM-encrypts a JSON column at rest. Existing
plaintext rows are passed through unchanged on read so the migration to
encryption is non-breaking. New writes always produce an `_enc=v1` envelope.
"""

from sqlalchemy.types import JSON, TypeDecorator

from app.utils.crypto import decrypt_dict, encrypt_dict


class EncryptedJSON(TypeDecorator):
    impl = JSON
    cache_ok = True

    def __init__(self, *args, key_id: str = "default", **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._key_id = key_id

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return encrypt_dict(value, key_id=self._key_id)

    def process_result_value(self, value, dialect):
        return decrypt_dict(value)
