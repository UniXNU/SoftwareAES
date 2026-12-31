# SoftwareAES

Software AES-CBC, AES-ECB, and AES-CTR through IOAESAccelerator.

Built into the kernel and used by the UniXNU crypto path.

A request is processed in 4096-byte pieces through a kernel buffer, each piece
with its own key schedule, by the kernel's `aes_encrypt_cbc` and
`aes_decrypt_cbc` (the registered corecrypto). `getSupportedOptions()`
advertises `5` (CBC ops 0/1, ECB ops 2/3, CTR ops 4/5) and `IOAESIV *` is
nullable (treated as an all-zero IV).

`native_aes_completed`, `native_aes_bytes`, and `native_aes_ticks` count the
completed requests, their bytes, and the time spent in them.
`native_aes_nonce_key_uses`, `native_aes_fairplay_key_uses`,
`native_aes_fairplay_89c_uses`, `native_aes_local_hw_key_uses`,
`native_aes_key_queries`, `native_aes_refused_queries`,
`native_aes_last_refused_query`, `native_aes_unsupported_key`,
`native_aes_last_unsupported_selector`, `native_aes_last_unsupported_bits`, and
`native_aes_bad_requests` record per-device `0x8a4`/`0x899`/`0x89b`/`0x89c`/
`0x89d`/`0x8a0`/`0x8a3`/`0xbb8` key derivations, optional local hardware
selector emulation, refused queries, and malformed requests.

Per-device keys derive from `/chosen/unique-chip-id`, with optional weak-linked
fallback to persistent AKS identity (`native_aks_device_id()`). Broad local
UID-derived hardware selector emulation (`isLocalHardwareSelector`) can be
opted into via the weak `native_aes_local_hardware_selectors()` hook or
`/chosen/fairplay-local-selectors`.

Run host tests with `python3 test_software_aes.py`.

Build and interface details: [documentation](https://unixnu.com/drivers/software-aes). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
