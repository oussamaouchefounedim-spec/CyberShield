"""Inspect the embedded RFC3161 countersignature after SignTool validates trust."""

import hashlib
import struct
import sys
from pathlib import Path

import olefile
import pefile
from asn1crypto import cms, tsp


def timestamp(path):
    if path.suffix.lower() == ".msi":
        with olefile.OleFileIO(str(path)) as db:
            data = db.openstream("\x05DigitalSignature").read()
    else:
        with pefile.PE(str(path), fast_load=True) as image:
            location = image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if not location.Size:
                raise ValueError("No embedded signature")
            record = image.__data__[
                location.VirtualAddress : location.VirtualAddress + location.Size
            ]
        size, revision, kind = struct.unpack_from("<IHH", record)
        if revision != 512 or kind != 2 or size > len(record) or size < 9:
            raise ValueError("Malformed WIN_CERTIFICATE")
        data = record[8:size]
    signers = cms.ContentInfo.load(data)["content"]["signer_infos"]
    if (
        len(signers) != 1
        or signers[0]["digest_algorithm"]["algorithm"].native != "sha256"
    ):
        raise ValueError("Unexpected signing digest or signer count")
    signer = signers[0]
    for attr in signer["unsigned_attrs"]:
        if attr["type"].dotted not in (
            "1.3.6.1.4.1.311.3.3.1",
            "1.2.840.113549.1.9.16.2.14",
        ):
            continue
        token = cms.ContentInfo.load(attr["values"][0].dump())["content"][
            "encap_content_info"
        ]
        if token["content_type"].dotted != "1.2.840.113549.1.9.16.1.4":
            raise ValueError("Wrong timestamp content")
        info = tsp.TSTInfo.load(token["content"].contents)
        imprint = info["message_imprint"]
        if (
            imprint["hash_algorithm"]["algorithm"].native != "sha256"
            or imprint["hashed_message"].native
            != hashlib.sha256(signer["signature"].native).digest()
        ):
            raise ValueError("Unbound timestamp")
        return info["gen_time"].native.isoformat()
    raise ValueError("RFC3161 token missing")


if __name__ == "__main__":
    print(timestamp(Path(sys.argv[1])))
