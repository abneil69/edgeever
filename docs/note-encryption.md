# Encrypted notes

Create encrypted notes using **New encrypted note** while online. The client first allocates an empty server note, then seals its empty body using the server note ID. Local mirrors receive the ciphertext after sealing succeeds. Titles and tags remain unencrypted.

Existing ordinary notes cannot be converted to encrypted notes. The API only allows initial sealing of an untouched blank note at revision 0, with no body, history, active attachments, upload records or shares. Local edits, revision restoration and backup overwrite of the same note ID also reject plaintext-to-encrypted conversion. Restoring into a new instance or over an already encrypted note remains available.

An unlocked encrypted note can be decrypted in place with explicit confirmation. It is then saved as an ordinary plaintext note, with search, sharing and AI features restored. This is one-way: clearing its body or restoring encrypted history cannot turn it back into an encrypted note. Create a new encrypted note if encryption is needed again.

This change does not erase plaintext previously stored in SQLite free pages, WAL files, exports or backups. Existing encrypted notes continue to support editing, locking, unlocking and restoration of encrypted revisions. Receiving legacy ciphertext still clears obsolete local plaintext drafts and cached history.
