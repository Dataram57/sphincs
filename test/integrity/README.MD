# Testing integrity using [NIST ACVP project](https://github.com/usnistgov/ACVP-Server) data sets

> **Note:** All commands in this document should be executed from the directory containing this file.

This package downloads [NIST ACVP project](https://github.com/usnistgov/ACVP-Server) test vectors for SLH-DSA.

## Requirements

- curl
- *sha256sum - optional*

## Setup

To download test vectors, run:

```sh
./setup.sh
```

## Test Vectors checksums *(2/12/2026)*

```sh
20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6  keygen_prompt.json
d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092  keygen_result.json
b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a  sign_prompt.json
4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf  sign_result.json
42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad  verify_prompt.json
f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe  verify_result.json
```

### Final Results

```
================================================================
                            VERIFY
----------------------------------------------------------------
Skipped:	 168 	34%
Errors:	 0 	0% ✅
Total:	 504

================================================================
                            KEYGEN
----------------------------------------------------------------
Skipped:	 0 	0%
Errors:	 0 	0% ✅
Total:	 120

================================================================
                             SIGN
----------------------------------------------------------------
Skipped:	 288 	47%
Errors:	 0 	0% ✅
Total:	 624

```