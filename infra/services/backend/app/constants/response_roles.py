"""Incident response role values stored in `users.role`.

`admin` is always combined with these at the route layer so full administrators
keep full control without assigning duplicate roles.

Assign by setting `User.role` to one of the `RESPONDER_*` strings (or `admin` /
`analyst` / `device` as today). Example (SQLite or your DB UI):

    UPDATE users SET role = 'responder_network' WHERE email = 'net@local.dev';
    UPDATE users SET role = 'responder_contain' WHERE email = 'soc@local.dev';
"""

RESPONDER_NETWORK = "responder_network"
RESPONDER_CONTAIN = "responder_contain"
