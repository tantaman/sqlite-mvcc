Version 2 of the container format is now in use, and `tlv_parse` must accept both
version 1 and version 2.

Version 2 is identical to version 1 except for one thing: a record whose type byte has its
high bit set (type 0x80 to 0xFF) has a **4-byte** (u32, little-endian) value length instead of
the 2-byte one. Records with types 0x00 to 0x7F keep the 2-byte length. In version 1
containers, every type still has a 2-byte length.

Everything else is unchanged: the header, flags and checksum, the output, the error codes
and the order in which they are checked. Versions other than 1 and 2 still return -2. A
4-byte length can be anything up to 0xFFFFFFFF, whatever the actual buffer size; a record
whose value does not fit in the record area is still `-3`.
