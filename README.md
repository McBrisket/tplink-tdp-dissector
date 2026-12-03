# TP-Link TDP Wireshark Dissector

An experimental, single-file Lua dissector for the observed **OneMesh version 1 / type `0xF0`** format of TP-Link Discovery Protocol traffic. It parses the 16-byte header, checks lengths and CRC-32, and can decode the documented XOR-obfuscated probe body into JSON.

Default UDP port: **20002**. Display-filter prefix: **`tdp`**.

This implements a specific observed format. It does not claim to support all TP-Link, Tapo, Tether, Deco, OneMesh, or EasyMesh traffic.

## What it adds

- Header fields remain visible even when the body is binary or the capture is incomplete.
- The original header and body are preserved as byte fields.
- Capture truncation, inconsistent lengths, extra bytes, and CRC mismatches have distinct filterable diagnostics.
- CRC-32 verification follows the documented OneMesh calculation, with an option to disable it.
- For opcode `0x0001`, the documented chained-XOR transform with initial byte `0xFA` is attempted. The result is accepted only as a complete JSON object passing the bounded validator.
- Plaintext JSON objects are also supported. Wireshark's JSON dissector supplies the expanded tree when available.
- Selected advertised values, including method, model, MAC/IP strings, product type, and OneMesh role, have dedicated display filters.
- Configurable UDP ports and **Decode As** support allow manual selection without editing the script.
- No external Lua modules, network access, or credentials are required by the dissector.

## Installation

1. Move earlier copies of `tplink_tdp.lua` and any competing UDP/20002 Lua dissector outside Wireshark's plugin directories. Loading two files that both define `tdp` causes duplicate-protocol registration; two different dissectors binding the same port can select the wrong decoder.
2. In Wireshark, open **About Wireshark > Folders** and locate **Personal Lua Plugins**. The About dialog is under Help on Windows/Linux and the application menu on macOS.
3. Copy only **`tplink_tdp.lua`** into that directory.
4. Restart Wireshark and open the capture.
5. Apply `tdp`, or use `udp.port == 20002` to include packets this implementation does not recognize.

The tests, documentation, and development tools are not plugins and should remain outside the Lua plugin directory.

### Load without installing

From the directory containing the script:

```bash
tshark -X lua_script:tplink_tdp.lua -r capture.pcapng -Y tdp
```

Use either an installed copy or `-X lua_script`, not both for the same script. Commands assume `tshark` is on PATH; on Windows, use the executable's full path if needed.

### Decode As on another port

In Wireshark, select a UDP packet and open **Analyze > Decode As**. Choose this TDP dissector for the relevant UDP port. The version/type signature checks still apply.

```bash
tshark -X lua_script:tplink_tdp.lua -r capture.pcapng \
  -d udp.port==54321,tdp -Y tdp
```

## Preferences

Open **Preferences > Protocols > TDP**. On macOS, Preferences may be called Settings.

| Preference | Default | Behavior |
|---|---|---|
| UDP ports | `20002` | Accepts a port/range list. An empty value disables automatic port binding and retains Decode As. |
| Verify documented CRC-32 scheme | Enabled | Check complete, length-consistent messages. |
| Try OneMesh probe XOR decoding | Enabled | Attempt the documented transform only for opcode `0x0001`. |
| Interpret JSON bodies | Enabled | Validate/expose plaintext and decoded JSON. Disabling also suppresses XOR interpretation. |

Example preference override:

```bash
tshark -X lua_script:tplink_tdp.lua -r capture.pcapng \
  -o tdp.verify_checksum:FALSE -Y tdp
```

## Header and interpretation boundaries

Offsets are relative to the start of the UDP payload. Multi-byte integers in this supported variant use big-endian encoding.

| Offset | Bytes | Field | Interpretation |
|---:|---:|---|---|
| 0 | 1 | `tdp.version` | Accepted value: `1`. |
| 1 | 1 | `tdp.type` | Accepted value: `0xF0`, associated with OneMesh. |
| 2 | 2 | `tdp.opcode` | Raw operation code. The documented probe transform is attempted for `0x0001`. |
| 4 | 2 | `tdp.length` | Declared body length, excluding the 16-byte header. |
| 6 | 1 | `tdp.flags` | Raw flags and individually filterable bits. Bit meanings are not assumed. |
| 7 | 1 | `tdp.reserved` | Compatibility field name; displayed as **Byte 7 (variant-dependent)**. Not asserted to be unused padding. |
| 8 | 4 | `tdp.serial` | Message serial field. Its wider semantics remain unconfirmed; not a hardware serial-number field. |
| 12 | 4 | `tdp.checksum` | Stored checksum. |
| 16 | Declared length | `tdp.payload` | Captured original body bytes. |

Unknown versions/types are rejected even when they use UDP/20002. With at least the two-byte supported signature, partial headers are shown as candidates with explicit diagnostics. Identification from a short signature alone is provisional.

### Checksum

The documented calculation replaces the checksum field at offsets 12–15 with `5a 6b 7c 8d`, computes reflected IEEE CRC-32 over the complete header and body, and compares it with the stored big-endian checksum. The replacement value is **not** the initial CRC accumulator. This independently implemented calculation matches Python's `binascii.crc32` on the substituted message.

| `tdp.checksum.status` | Meaning |
|---:|---|
| `0` | Verification disabled. |
| `1` | Matches the documented CRC scheme. |
| `2` | Does not match the documented CRC scheme. |
| `3` | Not checked because the header/body is incomplete or lengths disagree. |

A checksum match is not authentication. A mismatch can reflect capture corruption, a different implementation, or an incorrect format assumption. It is not proof of malicious activity. No checksum is invented for missing bytes.

### Body decoding

For supported probe messages, each decoded byte is the corresponding captured byte XORed with the previous captured byte, beginning with `0xFA`. This is a documented reversible obfuscation scheme; it does not provide general AES decryption.

The original body stays in `tdp.payload`. A successful transform is exposed in `tdp.decoded_payload`, a separate decoded byte view, and `tdp.payload_text`. `tdp.payload_encoding` identifies the interpretation. A CRC mismatch remains visible even if the body forms valid JSON.

To limit false interpretation, the validator accepts only complete object roots, rejects duplicate keys and invalid UTF-8, and limits nesting to 64 containers and input to 65,535 bytes. It also rejects numbers outside the finite Lua numeric range. These are conservative decoder limits; rejection does not establish that the device sent an invalid packet. Incomplete or length-inconsistent bodies are preserved without JSON interpretation.

Selected device fields come only from string values inside the top-level `data` object. Values containing ASCII control characters are kept in the full JSON but omitted from the selected aliases to prevent misleading display truncation. These values are self-reported, not authenticated identification. Missing fields are not inferred from the source IP, port, serial field, or ciphertext. MAC and IP values are exposed as strings to preserve their advertised form.

## Display filters

| Filter | Purpose |
|---|---|
| `tdp` | Recognized messages and supported-signature partial headers. |
| `tdp.opcode == 0x0001` | Opcode 1 messages. |
| `tdp.method == "probe"` | Validated JSON explicitly advertises the `probe` method. |
| `tdp.device.model` | A model string was present in decoded JSON. |
| `tdp.device.mac` | An advertised MAC string was present. |
| `tdp.device.group_id` | An advertised group identifier was present. |
| `tdp.serial == 33` | Header serial value 33; not a device serial number. |
| `tdp.flags.bit4 == 1` | Flag bit 4 is set; no semantic meaning assumed. |
| `tdp.checksum.status == 2` | CRC-scheme mismatches. |
| `tdp.truncated == 1` | Fewer captured bytes than reported by the UDP payload buffer. |
| `tdp.length_valid == 0` | Header-declared length disagrees with reported UDP payload length. |
| `tdp.trailing_data` | Captured data extends beyond the declared message. |
| `tdp.decoded_payload` | Successful accepted XOR-to-JSON interpretation. |
| `tdp.expert.json` | Candidate body did not pass JSON interpretation. |

Additional fields: `tdp.header`, `tdp.captured_length`, `tdp.reported_length`, `tdp.expected_length`, `tdp.checksum.calculated`, `tdp.payload_encoding`, `tdp.payload_text`, `tdp.json_error`, `tdp.device.ip`, `tdp.device.product_type`, `tdp.device.onemesh_role`, and `tdp.device.operation_mode`.

Right-click a field and select **Apply as Column** to compare packets. Display filters such as `tdp` are applied after capture; they are not capture-filter expressions.

### CSV export

```bash
tshark -X lua_script:tplink_tdp.lua -r capture.pcapng -Y tdp \
  -T fields -E header=y -E separator=, -E quote=d \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
  -e tdp.opcode -e tdp.serial -e tdp.checksum.status \
  -e tdp.method -e tdp.device.model -e tdp.device.mac
```

## Tests

The test harness creates synthetic Ethernet/IPv4/UDP captures locally and reads them with TShark. It sends no network traffic and does not include a user's capture. Python standard-library code supplies independent CRC-32 values and packet construction.

```bash
python3 tests/run_tests.py
```

Tested scenarios include supported and rejected signatures, raw binary preservation, plaintext/XOR JSON, valid and mismatching CRCs, partial headers, capture truncation, inconsistent lengths, trailing bytes, alternate ports, preferences, and repeat dissection. See **docs/validation.md** for the actual runtime and results; synthetic fixtures do not establish compatibility with every device or firmware.

## Current limits

- Support is limited to the observed OneMesh v1/type `0xF0` format. Other TDP/Tapo variants and response types may remain undecoded.
- Body transformation is limited to the documented opcode-1 XOR format and plaintext JSON. No AES payload decryption.
- Flags, byte 7, and serial semantics remain intentionally provisional.
- No automatic request/response matching, inferred response time, operating-system identification, or hardware serial extraction.
- No active probing, packet transmission, or editing of capture files.
- The plugin does not resolve conflicts with another plugin claiming the same protocol name or UDP port.

## Research references

This is a new implementation informed by protocol descriptions and the earlier minimal script. No upstream Tapo dissector or exploit code is bundled.

1. [NCC Group / Fox-IT, MeshyJSON: A TP-Link tdpServer JSON Stack Overflow](https://www.fox-it.com/be-en/meshyjson-a-tp-link-tdpserver-json-stack-overflow/) — observed OneMesh probe path, header layout, and XOR body handling.
2. [Original research author's packet-construction reference](https://gist.github.com/McCaulay/b87d56907a1d09c8e4afa95325ba9f1b) — header byte order, checksum-field substitution, CRC-32 calculation, and chained XOR. Used as a protocol reference; not executed or copied into this project.
3. [ZDI, Exploiting the TP-Link Archer A7 at Pwn2Own Tokyo](https://www.zerodayinitiative.com/blog/2020/4/6/exploiting-the-tp-link-archer-c7-at-pwn2own-tokyo) — independent description of type `0xF0`, the 16-byte header, and checksum substitution.
4. [Kostas Ereksonas, Tapo protocol analysis](https://github.com/KostasEreksonas/Tapo_protocol_analysis) — related Tapo research and the original port-specific dissector discussed during development. Its source carries its own license and is not included here.
5. [Wireshark Lua protocol API](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Proto.html), [packet buffers](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tvb.html), and [tree/expert information](https://www.wireshark.org/docs/wsdg_html_chunked/lua_module_Tree.html).

This is an independent project with no affiliation with TP-Link or Wireshark. See `LICENSE` for the license covering this implementation.
